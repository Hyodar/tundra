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

const (
	defaultIMDSBase = "http://169.254.169.254"
	maxIMDSBody     = 256 << 10
	imdsTimeout     = 5 * time.Second
)

var (
	gcpHeaders   = map[string]string{"Metadata-Flavor": "Google"}
	azureHeaders = map[string]string{"Metadata": "true"}
)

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
	return body, resp.StatusCode, resp.Header, err
}

func (c *IMDSClient) get(ctx context.Context, label, method, path string, headers map[string]string) ([]byte, error) {
	body, status, _, err := c.do(ctx, method, path, headers, imdsTimeout)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrSourceUnavailable, label, err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", label, status)
	}
	return body, nil
}

func (c *IMDSClient) getText(ctx context.Context, label, path string, headers map[string]string) (string, error) {
	body, err := c.get(ctx, label, http.MethodGet, path, headers)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(body))
	if text == "" {
		return "", fmt.Errorf("%s: empty response", label)
	}
	return text, nil
}

func (c *IMDSClient) getJSON(ctx context.Context, label, path string, headers map[string]string, dst any) error {
	body, err := c.get(ctx, label, http.MethodGet, path, headers)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return nil
}

// DetectPlatform probes IMDS with a short timeout and returns "gcp", "azure", "aws", or "".
func (c *IMDSClient) DetectPlatform(ctx context.Context) string {
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	if _, status, hdr, err := c.do(probeCtx, http.MethodGet, "/computeMetadata/v1/project/project-id", gcpHeaders, 1500*time.Millisecond); err == nil && status == http.StatusOK && hdr.Get("Metadata-Flavor") == "Google" {
		return "gcp"
	}
	if _, status, _, err := c.do(probeCtx, http.MethodGet, "/metadata/instance/compute/vmId?api-version=2021-02-01&format=text", azureHeaders, 1500*time.Millisecond); err == nil && status == http.StatusOK {
		return "azure"
	}
	if body, status, _, err := c.do(probeCtx, http.MethodPut, "/latest/api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"}, 1500*time.Millisecond); err == nil && status == http.StatusOK && len(strings.TrimSpace(string(body))) > 0 {
		return "aws"
	}
	return ""
}

// GCPAccessToken returns an OAuth2 access token from GCP IMDS.
func (c *IMDSClient) GCPAccessToken(ctx context.Context) (string, error) {
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if err := c.getJSON(ctx, "gcp imds token", "/computeMetadata/v1/instance/service-accounts/default/token", gcpHeaders, &resp); err != nil {
		return "", err
	}
	if resp.AccessToken == "" {
		return "", fmt.Errorf("gcp imds token: missing access_token")
	}
	return resp.AccessToken, nil
}

// GCPProjectID returns the GCP project ID from IMDS.
func (c *IMDSClient) GCPProjectID(ctx context.Context) (string, error) {
	return c.getText(ctx, "gcp imds project", "/computeMetadata/v1/project/project-id", gcpHeaders)
}

// GCPIdentityJWT returns a GCP instance identity JWT scoped to audience (for Vault GCP auth).
func (c *IMDSClient) GCPIdentityJWT(ctx context.Context, audience string) (string, error) {
	path := "/computeMetadata/v1/instance/service-accounts/default/identity?format=full&audience=" + url.QueryEscape(audience)
	return c.getText(ctx, "gcp imds identity jwt", path, gcpHeaders)
}

// AzureAccessToken returns a managed-identity bearer token for resource (e.g. https://vault.azure.net).
func (c *IMDSClient) AzureAccessToken(ctx context.Context, resource string) (string, error) {
	path := "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=" + url.QueryEscape(resource)
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if err := c.getJSON(ctx, "azure imds token", path, azureHeaders, &resp); err != nil {
		return "", err
	}
	if resp.AccessToken == "" {
		return "", fmt.Errorf("azure imds token: missing access_token")
	}
	return resp.AccessToken, nil
}

// AzureInstance returns subscription, resource group, and VM name from Azure IMDS.
func (c *IMDSClient) AzureInstance(ctx context.Context) (AzureInstanceMetadata, error) {
	var resp struct {
		SubscriptionID    string `json:"subscriptionId"`
		ResourceGroupName string `json:"resourceGroupName"`
		Name              string `json:"name"`
	}
	if err := c.getJSON(ctx, "azure imds instance", "/metadata/instance/compute?api-version=2021-02-01", azureHeaders, &resp); err != nil {
		return AzureInstanceMetadata{}, err
	}
	return AzureInstanceMetadata{
		SubscriptionID:    resp.SubscriptionID,
		ResourceGroupName: resp.ResourceGroupName,
		VMName:            resp.Name,
	}, nil
}

// AWSRoleCredentials fetches temporary IAM role credentials via EC2 IMDSv2.
func (c *IMDSClient) AWSRoleCredentials(ctx context.Context) (AWSCredentials, error) {
	tokBody, err := c.get(ctx, "aws imdsv2 token", http.MethodPut, "/latest/api/token", map[string]string{
		"X-aws-ec2-metadata-token-ttl-seconds": "60",
	})
	if err != nil {
		return AWSCredentials{}, err
	}
	hdr := map[string]string{"X-aws-ec2-metadata-token": strings.TrimSpace(string(tokBody))}
	roleList, err := c.getText(ctx, "aws imds role list", "/latest/meta-data/iam/security-credentials/", hdr)
	if err != nil {
		return AWSCredentials{}, err
	}
	role := strings.TrimSpace(strings.Split(roleList, "\n")[0])
	var creds AWSCredentials
	if err := c.getJSON(ctx, "aws imds credentials", "/latest/meta-data/iam/security-credentials/"+url.PathEscape(role), hdr, &creds); err != nil {
		return AWSCredentials{}, err
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return AWSCredentials{}, fmt.Errorf("aws imds credentials: incomplete response")
	}
	return creds, nil
}
