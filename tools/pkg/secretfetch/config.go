// Package secretfetch implements the in-guest pull client for tundravm secrets and
// attested-pull volume unlock keys. It reads /etc/tundravm/secrets-pull.json, queries
// configured sources in priority order, and writes credentials atomically to tmpfs.
package secretfetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// DefaultConfigPath is where tundravm ships the declarative pull configuration.
const DefaultConfigPath = "/etc/tundravm/secrets-pull.json"

// DefaultQuoteSocket is the tdxs Unix domain socket path.
const DefaultQuoteSocket = "/var/tdxs.sock"

// Config mirrors /etc/tundravm/secrets-pull.json (schema 1).
type Config struct {
	Schema  int          `json:"schema"`
	Secrets []SecretSpec `json:"secrets"`
	Volumes []VolumeSpec `json:"volumes,omitempty"`
}

// SecretSpec describes one guest secret and its ordered pull sources.
type SecretSpec struct {
	Name           string       `json:"name"`
	Required       bool         `json:"required"`
	Location       string       `json:"location"`
	AllowsPush     bool         `json:"allows_push"`
	KeyFiles       []string     `json:"key_files,omitempty"`
	RefreshSeconds int          `json:"refresh_seconds,omitempty"`
	OnChange       string       `json:"on_change,omitempty"`
	Units          []string     `json:"units,omitempty"`
	Sources        []SourceSpec `json:"sources"`
}

// VolumeSpec describes one volume unlocked via AttestedPull.
type VolumeSpec struct {
	Name   string     `json:"name"`
	Pipe   string     `json:"pipe"`
	Source SourceSpec `json:"source"`
}

// ProxySpec describes an optional fixed-address HTTP/HTTPS or TCP passthrough proxy.
type ProxySpec struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	TLSName string `json:"tls_name,omitempty"`
	Relay   bool   `json:"relay,omitempty"`
}

// SourceSpec describes one configured secret source entry.
type SourceSpec struct {
	Kind      string     `json:"kind"`
	URL       string     `json:"url,omitempty"`
	Audience  string     `json:"audience,omitempty"`
	Protocol  string     `json:"protocol,omitempty"`
	Auth      string     `json:"auth,omitempty"`
	Role      string     `json:"role,omitempty"`
	Mount     string     `json:"mount,omitempty"`
	AuthMount string     `json:"auth_mount,omitempty"`
	Project   string     `json:"project,omitempty"`
	Version   string     `json:"version,omitempty"`
	Region    string     `json:"region,omitempty"`
	Remote    string     `json:"remote,omitempty"`
	Field     string     `json:"field,omitempty"`
	Proxy     *ProxySpec `json:"proxy,omitempty"`
}

// RemoteName returns the explicit remote path/name or falls back to the guest secret name.
func (s SourceSpec) RemoteName(guestName string) string {
	if s.Remote != "" {
		return s.Remote
	}
	return guestName
}

// Platform returns the cloud platform required by this source ("gcp", "azure", "aws"),
// or "" if the source is cloud-agnostic.
func (s SourceSpec) Platform() string {
	switch s.Kind {
	case "gcp-secret-manager":
		return "gcp"
	case "azure-key-vault":
		return "azure"
	case "aws-secrets-manager":
		return "aws"
	case "vault":
		if s.Auth != "" && s.Auth != "tdx" {
			return s.Auth
		}
		return ""
	default:
		return ""
	}
}

// LoadConfig reads and validates a secrets-pull.json file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	if cfg.Schema != 1 {
		return nil, fmt.Errorf("%s: unsupported schema %d (expected 1)", path, cfg.Schema)
	}
	for i, sec := range cfg.Secrets {
		if sec.Name == "" || sec.Location == "" {
			return nil, fmt.Errorf("%s: secrets[%d] missing name or location", path, i)
		}
		if len(sec.Sources) == 0 {
			return nil, fmt.Errorf("%s: secret %q declares no pull sources", path, sec.Name)
		}
		if sec.RefreshSeconds < 0 {
			return nil, fmt.Errorf("%s: secret %q has negative refresh_seconds", path, sec.Name)
		}
		switch sec.OnChange {
		case "", "none", "reload", "restart":
		default:
			return nil, fmt.Errorf("%s: secret %q has unsupported on_change %q", path, sec.Name, sec.OnChange)
		}
		for j, src := range sec.Sources {
			if err := validateSource(src); err != nil {
				return nil, fmt.Errorf("%s: secret %q sources[%d]: %w", path, sec.Name, j, err)
			}
		}
	}
	for i, vol := range cfg.Volumes {
		if vol.Name == "" || vol.Pipe == "" {
			return nil, fmt.Errorf("%s: volumes[%d] missing name or pipe", path, i)
		}
		if vol.Source.Kind != "attested-pull" {
			return nil, fmt.Errorf("%s: volume %q requires kind attested-pull, got %q", path, vol.Name, vol.Source.Kind)
		}
		if err := validateSource(vol.Source); err != nil {
			return nil, fmt.Errorf("%s: volume %q: %w", path, vol.Name, err)
		}
	}
	return &cfg, nil
}

func validateSource(src SourceSpec) error {
	switch src.Kind {
	case "attested-pull":
		if src.URL == "" || src.Audience == "" {
			return errors.New("attested-pull requires url and audience")
		}
		if src.Protocol != "" && src.Protocol != "tundravm" && src.Protocol != "kbs" {
			return fmt.Errorf("unsupported attested-pull protocol %q", src.Protocol)
		}
	case "vault":
		if src.URL == "" {
			return errors.New("vault requires url")
		}
		switch src.Auth {
		case "", "tdx":
		case "gcp", "azure", "aws":
			if src.Role == "" {
				return fmt.Errorf("vault auth %q requires role", src.Auth)
			}
		default:
			return fmt.Errorf("unsupported vault auth %q", src.Auth)
		}
	case "gcp-secret-manager":
	case "azure-key-vault":
		if src.URL == "" {
			return errors.New("azure-key-vault requires url")
		}
	case "aws-secrets-manager":
		if src.Region == "" {
			return errors.New("aws-secrets-manager requires region")
		}
	default:
		return fmt.Errorf("unsupported source kind %q", src.Kind)
	}
	return nil
}

// HTTPClientFor constructs an HTTP client enforcing TLS 1.2+, timeouts, no cross-host
// redirect leaks, and optional explicit proxy configuration.
func HTTPClientFor(proxy *ProxySpec, timeout time.Duration, baseTransport *http.Transport) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	var tr *http.Transport
	if baseTransport != nil {
		tr = baseTransport.Clone()
	} else {
		tr = &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
	if proxy != nil && !proxy.Relay {
		scheme := "http"
		host := net.JoinHostPort(proxy.Address, strconv.Itoa(proxy.Port))
		if proxy.TLSName != "" {
			scheme = "https"
			host = net.JoinHostPort(proxy.TLSName, strconv.Itoa(proxy.Port))
		}
		proxyURL, err := url.Parse(scheme + "://" + host)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %w", err)
		}
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// extractField extracts a JSON key when field is non-empty, or returns raw unchanged.
func extractField(raw []byte, field string) ([]byte, error) {
	if field == "" {
		return raw, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("secret payload is not a JSON object (requested field %q): %w", field, err)
	}
	val, ok := obj[field]
	if !ok {
		return nil, fmt.Errorf("field %q not found in secret JSON object", field)
	}
	switch v := val.(type) {
	case string:
		return []byte(v), nil
	case nil:
		return nil, fmt.Errorf("field %q is null", field)
	default:
		encoded, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		return encoded, nil
	}
}

// ErrSourceUnavailable indicates a source does not apply to the current runtime environment
// (for example, a GCP source when running outside GCP), so the caller should immediately
// try the next configured source.
var ErrSourceUnavailable = errors.New("secret source unavailable in this environment")

func trimTrailingSlash(u string) string {
	return strings.TrimRight(u, "/")
}

// doRequest executes an HTTP request with an optional JSON payload, headers, and cookies,
// returning the bounded response body, HTTP status code, and response cookies.
func doRequest(
	ctx context.Context,
	client *http.Client,
	method, targetURL string,
	headers map[string]string,
	cookies []*http.Cookie,
	jsonBody any,
) ([]byte, int, []*http.Cookie, error) {
	var bodyReader io.Reader
	if jsonBody != nil {
		raw, err := json.Marshal(jsonBody)
		if err != nil {
			return nil, 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, 0, nil, err
	}
	if jsonBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer resp.Body.Close()
	body, err := readBounded(resp.Body, maxSecretBody)
	if err != nil {
		return nil, resp.StatusCode, resp.Cookies(), err
	}
	return body, resp.StatusCode, resp.Cookies(), nil
}

// doJSON performs an HTTP request, asserts HTTP 200, and decodes the JSON body into dst.
func doJSON(
	ctx context.Context,
	client *http.Client,
	label, method, targetURL string,
	headers map[string]string,
	jsonBody, dst any,
) error {
	body, status, _, err := doRequest(ctx, client, method, targetURL, headers, nil, jsonBody)
	if err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", label, status)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("%s: invalid JSON: %w", label, err)
	}
	return nil
}
