package secretfetch

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// fetchVault authenticates against HashiCorp Vault / OpenBao using TDX attestation or
// cloud IMDS identity (gcp, azure, aws) and reads the secret from KV v2 (falling back to v1).
func (r *Runner) fetchVault(ctx context.Context, client *http.Client, spec SourceSpec, guestName string) ([]byte, error) {
	base := trimTrailingSlash(spec.URL)
	auth := spec.Auth
	if auth == "" {
		auth = "tdx"
	}
	authMount := spec.AuthMount
	if authMount == "" {
		authMount = auth
	}
	token, err := r.vaultLogin(ctx, client, base, auth, authMount, spec.Role)
	if err != nil {
		return nil, err
	}

	mount := spec.Mount
	if mount == "" {
		mount = "secret"
	}
	remote := strings.TrimLeft(spec.RemoteName(guestName), "/")

	// Try KV v2 first (<base>/v1/<mount>/data/<remote>), fall back to KV v1 on 404.
	kvData, status, err := vaultGetKV(ctx, client, base+"/v1/"+mount+"/data/"+remote, token, true)
	if err != nil && status == http.StatusNotFound {
		kvData, _, err = vaultGetKV(ctx, client, base+"/v1/"+mount+"/"+remote, token, false)
	}
	if err != nil {
		return nil, err
	}
	return selectVaultValue(kvData, spec.Field)
}

func (r *Runner) vaultLogin(ctx context.Context, client *http.Client, base, auth, authMount, role string) (string, error) {
	loginURL := base + "/v1/auth/" + strings.Trim(authMount, "/") + "/login"
	var payload map[string]any

	switch auth {
	case "tdx":
		if r.Quoter == nil {
			return "", fmt.Errorf("vault tdx auth: no TDX quoter configured")
		}
		nonce := make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return "", err
		}
		h := sha256.New()
		h.Write([]byte("tundravm-vault-tdx-v1\x00"))
		h.Write([]byte(base))
		h.Write([]byte{0})
		h.Write([]byte(role))
		userData := h.Sum(nil)

		doc, err := r.Quoter.Issue(ctx, userData, nonce)
		if err != nil {
			return "", fmt.Errorf("vault tdx quote: %w", err)
		}
		meta, err := r.Quoter.Metadata(ctx)
		if err != nil {
			return "", fmt.Errorf("vault tdx metadata: %w", err)
		}
		payload = map[string]any{
			"role":      role,
			"nonce":     hex.EncodeToString(nonce),
			"user_data": hex.EncodeToString(userData),
			"document":  doc,
			"metadata":  meta,
		}
	case "gcp":
		jwt, err := r.IMDS.GCPIdentityJWT(ctx, "vault/"+role)
		if err != nil {
			return "", err
		}
		payload = map[string]any{"role": role, "jwt": jwt}
	case "azure":
		jwt, err := r.IMDS.AzureAccessToken(ctx, "https://management.azure.com/")
		if err != nil {
			return "", err
		}
		meta, err := r.IMDS.AzureInstance(ctx)
		if err != nil {
			return "", err
		}
		payload = map[string]any{
			"role":                role,
			"jwt":                 jwt,
			"subscription_id":     meta.SubscriptionID,
			"resource_group_name": meta.ResourceGroupName,
			"vm_name":             meta.VMName,
		}
	case "aws":
		creds, err := r.IMDS.AWSRoleCredentials(ctx)
		if err != nil {
			return "", err
		}
		stsBody := []byte("Action=GetCallerIdentity&Version=2011-06-15")
		stsURL := "https://sts.amazonaws.com/"
		stsReq, err := http.NewRequestWithContext(ctx, http.MethodPost, stsURL, bytes.NewReader(stsBody))
		if err != nil {
			return "", err
		}
		stsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		signAWSV4(stsReq, stsBody, creds, "us-east-1", "sts", r.now())
		headersJSON, err := json.Marshal(stsReq.Header)
		if err != nil {
			return "", err
		}
		payload = map[string]any{
			"role":                    role,
			"iam_http_request_method": http.MethodPost,
			"iam_request_url":         base64.StdEncoding.EncodeToString([]byte(stsURL)),
			"iam_request_body":        base64.StdEncoding.EncodeToString(stsBody),
			"iam_request_headers":     base64.StdEncoding.EncodeToString(headersJSON),
		}
	default:
		return "", fmt.Errorf("vault: unsupported auth method %q", auth)
	}

	reqBody, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, loginURL, bytes.NewReader(reqBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("vault login: %w", err)
	}
	body, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return "", fmt.Errorf("vault login read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vault login (%s): HTTP %d", auth, resp.StatusCode)
	}
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Auth.ClientToken == "" {
		return "", fmt.Errorf("vault login (%s): missing client_token", auth)
	}
	return out.Auth.ClientToken, nil
}

func vaultGetKV(ctx context.Context, client *http.Client, endpoint, token string, v2 bool) (map[string]any, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("vault read: %w", err)
	}
	body, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("vault read body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, fmt.Errorf("vault read: HTTP %d", resp.StatusCode)
	}
	if v2 {
		var out struct {
			Data struct {
				Data map[string]any `json:"data"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &out); err != nil || out.Data.Data == nil {
			return nil, resp.StatusCode, fmt.Errorf("vault kv2: missing data.data object")
		}
		return out.Data.Data, resp.StatusCode, nil
	}
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Data == nil {
		return nil, resp.StatusCode, fmt.Errorf("vault kv1: missing data object")
	}
	return out.Data, resp.StatusCode, nil
}

func selectVaultValue(data map[string]any, field string) ([]byte, error) {
	if field != "" {
		val, ok := data[field]
		if !ok {
			return nil, fmt.Errorf("vault secret missing field %q", field)
		}
		return vaultValueBytes(val, field)
	}
	if val, ok := data["value"]; ok && len(data) == 1 {
		return vaultValueBytes(val, "value")
	}
	if len(data) == 1 {
		for k, v := range data {
			return vaultValueBytes(v, k)
		}
	}
	return json.Marshal(data)
}

func vaultValueBytes(val any, field string) ([]byte, error) {
	switch v := val.(type) {
	case string:
		return []byte(v), nil
	case nil:
		return nil, fmt.Errorf("vault field %q is null", field)
	default:
		return json.Marshal(v)
	}
}
