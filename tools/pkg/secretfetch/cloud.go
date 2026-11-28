package secretfetch

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// fetchGCP fetches a secret from Google Cloud Secret Manager using GCP IMDS credentials.
func (r *Runner) fetchGCP(ctx context.Context, client *http.Client, spec SourceSpec, guestName string) ([]byte, error) {
	token, err := r.IMDS.GCPAccessToken(ctx)
	if err != nil {
		return nil, err
	}
	project := spec.Project
	if project == "" {
		project, err = r.IMDS.GCPProjectID(ctx)
		if err != nil {
			return nil, err
		}
	}
	version := spec.Version
	if version == "" {
		version = "latest"
	}
	remote := spec.RemoteName(guestName)
	base := r.GCPBaseURL
	if base == "" {
		base = "https://secretmanager.googleapis.com"
	}
	endpoint := fmt.Sprintf(
		"%s/v1/projects/%s/secrets/%s/versions/%s:access",
		trimTrailingSlash(base),
		url.PathEscape(project),
		url.PathEscape(remote),
		url.PathEscape(version),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gcp secret manager: %w", err)
	}
	body, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("gcp secret manager read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("gcp secret manager %q: HTTP %d", remote, resp.StatusCode)
	}
	var out struct {
		Payload struct {
			Data string `json:"data"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("gcp secret manager JSON: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(out.Payload.Data)
	if err != nil {
		return nil, fmt.Errorf("gcp secret manager base64: %w", err)
	}
	return extractField(raw, spec.Field)
}

// fetchAzure fetches a secret from Azure Key Vault using Azure IMDS managed identity.
func (r *Runner) fetchAzure(ctx context.Context, client *http.Client, spec SourceSpec, guestName string) ([]byte, error) {
	token, err := r.IMDS.AzureAccessToken(ctx, "https://vault.azure.net")
	if err != nil {
		return nil, err
	}
	remote := spec.RemoteName(guestName)
	endpoint := fmt.Sprintf("%s/secrets/%s?api-version=7.4", trimTrailingSlash(spec.URL), url.PathEscape(remote))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("azure key vault: %w", err)
	}
	body, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("azure key vault read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("azure key vault %q: HTTP %d", remote, resp.StatusCode)
	}
	var out struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("azure key vault JSON: %w", err)
	}
	return extractField([]byte(out.Value), spec.Field)
}

// fetchAWS fetches a secret from AWS Secrets Manager using EC2 IMDSv2 credentials + SigV4.
func (r *Runner) fetchAWS(ctx context.Context, client *http.Client, spec SourceSpec, guestName string) ([]byte, error) {
	creds, err := r.IMDS.AWSRoleCredentials(ctx)
	if err != nil {
		return nil, err
	}
	remote := spec.RemoteName(guestName)
	endpoint := r.AWSBaseURL
	if endpoint == "" {
		endpoint = fmt.Sprintf("https://secretsmanager.%s.amazonaws.com/", spec.Region)
	}
	payload, err := json.Marshal(map[string]string{"SecretId": remote})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "secretsmanager.GetSecretValue")
	signAWSV4(req, payload, creds, spec.Region, "secretsmanager", r.now())

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("aws secrets manager: %w", err)
	}
	body, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("aws secrets manager read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aws secrets manager %q: HTTP %d", remote, resp.StatusCode)
	}
	var out struct {
		SecretString *string `json:"SecretString"`
		SecretBinary *string `json:"SecretBinary"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("aws secrets manager JSON: %w", err)
	}
	var raw []byte
	switch {
	case out.SecretString != nil:
		raw = []byte(*out.SecretString)
	case out.SecretBinary != nil:
		raw, err = base64.StdEncoding.DecodeString(*out.SecretBinary)
		if err != nil {
			return nil, fmt.Errorf("aws secrets manager base64: %w", err)
		}
	default:
		return nil, fmt.Errorf("aws secrets manager %q: empty secret value", remote)
	}
	return extractField(raw, spec.Field)
}

// signAWSV4 signs an AWS HTTP request using Signature Version 4 (AWS4-HMAC-SHA256).
func signAWSV4(req *http.Request, payload []byte, creds AWSCredentials, region, service string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if creds.Token != "" {
		req.Header.Set("X-Amz-Security-Token", creds.Token)
	}

	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req.Header, req.URL.Host)
	canonicalPath := req.URL.EscapedPath()
	if canonicalPath == "" {
		canonicalPath = "/"
	}
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalPath,
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+creds.SecretAccessKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.AccessKeyID,
		credentialScope,
		signedHeaders,
		signature,
	)
	req.Header.Set("Authorization", authHeader)
}

func buildCanonicalHeaders(h http.Header, host string) (string, string) {
	lower := map[string]string{"host": strings.TrimSpace(host)}
	for k, vals := range h {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "user-agent" {
			continue
		}
		cleaned := make([]string, len(vals))
		for i, v := range vals {
			cleaned[i] = strings.Join(strings.Fields(v), " ")
		}
		lower[lk] = strings.Join(cleaned, ",")
	}
	keys := make([]string, 0, len(lower))
	for k := range lower {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(lower[k])
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(keys, ";")
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
