package secretfetch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultIMDSBase = "http://169.254.169.254"
const maxIMDSBody = 256 << 10

// IMDSClient queries cloud instance metadata services (GCP, Azure, AWS IMDSv2).
type IMDSClient struct {
	BaseURL string
	Client  *http.Client
}

// AWSCredentials holds temporary IAM role credentials fetched from EC2 IMDSv2.
type AWSCredentials struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	Token           string `json:"Token"`
}

// AzureInstanceMetadata holds the fields Vault's Azure auth backend validates.
type AzureInstanceMetadata struct {
	SubscriptionID    string
	ResourceGroupName string
	VMName            string
}

func (c *IMDSClient) base() string {
	if c != nil && c.BaseURL != "" {
		return trimTrailingSlash(c.BaseURL)
	}
	return defaultIMDSBase
}

func (c *IMDSClient) client(timeout time.Duration) *http.Client {
	if c != nil && c.Client != nil {
		return c.Client
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *IMDSClient) do(ctx context.Context, method, path string, headers map[string]string, timeout time.Duration) ([]byte, int, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, nil)
	if err != nil {
		return nil, 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client(timeout).Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIMDSBody))
	if err != nil {
		return nil, resp.StatusCode, resp.Header, err
	}
	return body, resp.StatusCode, resp.Header, nil
}

// DetectPlatform probes IMDS with a short timeout and returns "gcp", "azure", "aws", or "".
func (c *IMDSClient) DetectPlatform(ctx context.Context) string {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	// GCP returns header Metadata-Flavor: Google.
	if _, status, hdr, err := c.do(probeCtx, http.MethodGet, "/computeMetadata/v1/project/project-id", map[string]string{"Metadata-Flavor": "Google"}, 1500*time.Millisecond); err == nil && status == http.StatusOK && hdr.Get("Metadata-Flavor") == "Google" {
		return "gcp"
	}
	// Azure IMDS returns 200 on /metadata/instance with Metadata: true.
	if _, status, _, err := c.do(probeCtx, http.MethodGet, "/metadata/instance/compute/vmId?api-version=2021-02-01&format=text", map[string]string{"Metadata": "true"}, 1500*time.Millisecond); err == nil && status == http.StatusOK {
		return "azure"
	}
	// AWS IMDSv2 accepts PUT /latest/api/token.
	if body, status, _, err := c.do(probeCtx, http.MethodPut, "/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"}, 1500*time.Millisecond); err == nil && status == http.StatusOK && len(strings.TrimSpace(string(body))) > 0 {
		return "aws"
	}
	return ""
}

// GCPAccessToken returns an OAuth2 access token from GCP IMDS.
func (c *IMDSClient) GCPAccessToken(ctx context.Context) (string, error) {
	body, status, _, err := c.do(ctx, http.MethodGet, "/computeMetadata/v1/instance/service-accounts/default/token", map[string]string{"Metadata-Flavor": "Google"}, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("%w: gcp imds token: %v", ErrSourceUnavailable, err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("gcp imds token: HTTP %d", status)
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.AccessToken == "" {
		return "", fmt.Errorf("gcp imds token: missing access_token")
	}
	return resp.AccessToken, nil
}

// GCPProjectID returns the GCP project ID from IMDS.
func (c *IMDSClient) GCPProjectID(ctx context.Context) (string, error) {
	body, status, _, err := c.do(ctx, http.MethodGet, "/computeMetadata/v1/project/project-id", map[string]string{"Metadata-Flavor": "Google"}, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("%w: gcp imds project: %v", ErrSourceUnavailable, err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("gcp imds project: HTTP %d", status)
	}
	project := strings.TrimSpace(string(body))
	if project == "" {
		return "", fmt.Errorf("gcp imds project: empty response")
	}
	return project, nil
}

// GCPIdentityJWT returns a GCP instance identity JWT scoped to audience (for Vault GCP auth).
func (c *IMDSClient) GCPIdentityJWT(ctx context.Context, audience string) (string, error) {
	path := "/computeMetadata/v1/instance/service-accounts/default/identity?format=full&audience=" + url.QueryEscape(audience)
	body, status, _, err := c.do(ctx, http.MethodGet, path, map[string]string{"Metadata-Flavor": "Google"}, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("%w: gcp imds identity jwt: %v", ErrSourceUnavailable, err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("gcp imds identity jwt: HTTP %d", status)
	}
	jwt := strings.TrimSpace(string(body))
	if jwt == "" {
		return "", fmt.Errorf("gcp imds identity jwt: empty response")
	}
	return jwt, nil
}

// AzureAccessToken returns a managed-identity bearer token for resource (e.g. https://vault.azure.net).
func (c *IMDSClient) AzureAccessToken(ctx context.Context, resource string) (string, error) {
	path := "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=" + url.QueryEscape(resource)
	body, status, _, err := c.do(ctx, http.MethodGet, path, map[string]string{"Metadata": "true"}, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("%w: azure imds token: %v", ErrSourceUnavailable, err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("azure imds token: HTTP %d", status)
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.AccessToken == "" {
		return "", fmt.Errorf("azure imds token: missing access_token")
	}
	return resp.AccessToken, nil
}

// AzureInstance returns subscription, resource group, and VM name from Azure IMDS.
func (c *IMDSClient) AzureInstance(ctx context.Context) (AzureInstanceMetadata, error) {
	body, status, _, err := c.do(ctx, http.MethodGet, "/metadata/instance/compute?api-version=2021-02-01", map[string]string{"Metadata": "true"}, 5*time.Second)
	if err != nil {
		return AzureInstanceMetadata{}, fmt.Errorf("%w: azure imds instance: %v", ErrSourceUnavailable, err)
	}
	if status != http.StatusOK {
		return AzureInstanceMetadata{}, fmt.Errorf("azure imds instance: HTTP %d", status)
	}
	var resp struct {
		SubscriptionID    string `json:"subscriptionId"`
		ResourceGroupName string `json:"resourceGroupName"`
		Name              string `json:"name"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return AzureInstanceMetadata{}, fmt.Errorf("azure imds instance: %w", err)
	}
	return AzureInstanceMetadata{
		SubscriptionID:    resp.SubscriptionID,
		ResourceGroupName: resp.ResourceGroupName,
		VMName:            resp.Name,
	}, nil
}

// AWSRoleCredentials fetches temporary IAM role credentials via EC2 IMDSv2.
func (c *IMDSClient) AWSRoleCredentials(ctx context.Context) (AWSCredentials, error) {
	tokBody, status, _, err := c.do(ctx, http.MethodPut, "/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"}, 5*time.Second)
	if err != nil {
		return AWSCredentials{}, fmt.Errorf("%w: aws imdsv2 token: %v", ErrSourceUnavailable, err)
	}
	if status != http.StatusOK {
		return AWSCredentials{}, fmt.Errorf("aws imdsv2 token: HTTP %d", status)
	}
	imdsToken := strings.TrimSpace(string(tokBody))
	hdr := map[string]string{"X-aws-ec2-metadata-token": imdsToken}

	roleBody, status, _, err := c.do(ctx, http.MethodGet, "/latest/meta-data/iam/security-credentials/", hdr, 5*time.Second)
	if err != nil {
		return AWSCredentials{}, fmt.Errorf("aws imds role list: %w", err)
	}
	if status != http.StatusOK {
		return AWSCredentials{}, fmt.Errorf("aws imds role list: HTTP %d", status)
	}
	role := strings.TrimSpace(strings.Split(strings.TrimSpace(string(roleBody)), "\n")[0])
	if role == "" {
		return AWSCredentials{}, fmt.Errorf("aws imds: no IAM role attached")
	}

	credBody, status, _, err := c.do(ctx, http.MethodGet, "/latest/meta-data/iam/security-credentials/"+url.PathEscape(role), hdr, 5*time.Second)
	if err != nil {
		return AWSCredentials{}, fmt.Errorf("aws imds credentials: %w", err)
	}
	if status != http.StatusOK {
		return AWSCredentials{}, fmt.Errorf("aws imds credentials: HTTP %d", status)
	}
	var creds AWSCredentials
	if err := json.Unmarshal(credBody, &creds); err != nil {
		return AWSCredentials{}, fmt.Errorf("aws imds credentials: %w", err)
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return AWSCredentials{}, fmt.Errorf("aws imds credentials: incomplete response")
	}
	return creds, nil
}
