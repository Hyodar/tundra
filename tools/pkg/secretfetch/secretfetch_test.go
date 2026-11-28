package secretfetch

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type fakeQuoter struct {
	doc  string
	meta json.RawMessage
	last struct {
		userData []byte
		nonce    []byte
	}
}

func (f *fakeQuoter) Issue(_ context.Context, userData, nonce []byte) (string, error) {
	f.last.userData = append([]byte(nil), userData...)
	f.last.nonce = append([]byte(nil), nonce...)
	if f.doc == "" {
		return hex.EncodeToString([]byte(`{"platform":"tdx","quote":"ok"}`)), nil
	}
	return f.doc, nil
}

func (f *fakeQuoter) Metadata(_ context.Context) (json.RawMessage, error) {
	if len(f.meta) == 0 {
		return json.RawMessage(`{"mode":"tdx"}`), nil
	}
	return f.meta, nil
}

func TestLoadConfigValidation(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "valid.json")
	content := `{
		"schema": 1,
		"secrets": [{
			"name": "api-token",
			"required": true,
			"location": "/run/tundravm/credentials/api-token",
			"allows_push": false,
			"sources": [{"kind": "attested-pull", "url": "https://kbs.example", "audience": "node", "protocol": "kbs"}]
		}]
	}`
	if err := os.WriteFile(valid, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(valid)
	if err != nil {
		t.Fatalf("LoadConfig valid: %v", err)
	}
	if len(cfg.Secrets) != 1 || cfg.Secrets[0].Sources[0].Protocol != "kbs" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}

	badSchema := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badSchema, []byte(`{"schema": 2, "secrets": []}`), 0o600)
	if _, err := LoadConfig(badSchema); err == nil {
		t.Fatal("expected schema error")
	}

	badVault := filepath.Join(dir, "bad-vault.json")
	_ = os.WriteFile(badVault, []byte(`{"schema": 1, "secrets": [{"name": "x", "location": "/tmp/x", "sources": [{"kind": "vault", "url": "https://v", "auth": "gcp"}]}]}`), 0o600)
	if _, err := LoadConfig(badVault); err == nil {
		t.Fatal("expected missing vault role error")
	}
}

func TestAttestedPullTundravmProtocol(t *testing.T) {
	nonceHex := hex.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/challenge":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["audience"] != "prover" || req["resource"] != "prod/token" {
				http.Error(w, "bad challenge", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"nonce":      nonceHex,
				"session_id": "sess-1",
			})
		case "/v1/secret":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["session_id"] != "sess-1" || req["nonce"] != nonceHex || req["document"] == "" {
				http.Error(w, "bad secret req", http.StatusForbidden)
				return
			}
			payload := `{"api_key":"super-secret-value"}`
			_ = json.NewEncoder(w).Encode(map[string]string{
				"value": base64.StdEncoding.EncodeToString([]byte(payload)),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	loc := filepath.Join(dir, "credentials", "api-token")
	keyFile := filepath.Join(dir, "keys", "api-token")
	quoter := &fakeQuoter{}
	runner := &Runner{
		Config: &Config{
			Schema: 1,
			Secrets: []SecretSpec{{
				Name:     "api-token",
				Required: true,
				Location: loc,
				KeyFiles: []string{keyFile},
				Sources: []SourceSpec{{
					Kind:     "attested-pull",
					URL:      srv.URL,
					Audience: "prover",
					Protocol: "tundravm",
					Remote:   "prod/token",
					Field:    "api_key",
				}},
			}},
		},
		Quoter:        quoter,
		BaseTransport: srv.Client().Transport.(*http.Transport),
	}

	pending, err := runner.RunOnce(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("RunOnce: pending=%d err=%v", pending, err)
	}
	got, err := os.ReadFile(loc)
	if err != nil || string(got) != "super-secret-value" {
		t.Fatalf("credential got=%q err=%v", string(got), err)
	}
	info, _ := os.Stat(loc)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode=%o, want 0600", info.Mode().Perm())
	}
	kfData, err := os.ReadFile(keyFile)
	if err != nil || string(kfData) != "super-secret-value" {
		t.Fatalf("key_file got=%q err=%v", string(kfData), err)
	}
}

func TestAttestedPullCoCoKBSProtocolWithJWE(t *testing.T) {
	var clientPub *rsa.PublicKey
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kbs/v0/auth":
			http.SetCookie(w, &http.Cookie{Name: "kbs-session-id", Value: "kbs-42"})
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "kbs-nonce-123"})
		case "/kbs/v0/attest":
			c, err := r.Cookie("kbs-session-id")
			if err != nil || c.Value != "kbs-42" {
				http.Error(w, "missing cookie", http.StatusUnauthorized)
				return
			}
			var req struct {
				TeePubKey struct {
					N string `json:"n"`
					E string `json:"e"`
				} `json:"tee-pubkey"`
				TeeEvidence map[string]any `json:"tee-evidence"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			nBytes, _ := base64.RawURLEncoding.DecodeString(req.TeePubKey.N)
			eBytes, _ := base64.RawURLEncoding.DecodeString(req.TeePubKey.E)
			clientPub = &rsa.PublicKey{
				N: new(big.Int).SetBytes(nBytes),
				E: int(new(big.Int).SetBytes(eBytes).Int64()),
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "kbs-jwt-token"})
		case "/kbs/v0/resource/default/keys/jwt":
			if r.Header.Get("Authorization") != "Bearer kbs-jwt-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			cek := make([]byte, 32)
			_, _ = rand.Read(cek)
			encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, clientPub, cek, nil)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			block, _ := aes.NewCipher(cek)
			gcm, _ := cipher.NewGCM(block)
			iv := make([]byte, gcm.NonceSize())
			_, _ = rand.Read(iv)
			protected := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RSA-OAEP-256","enc":"A256GCM"}`))
			sealed := gcm.Seal(nil, iv, []byte("kbs-decrypted-secret"), []byte(protected))
			ct := sealed[:len(sealed)-gcm.Overhead()]
			tag := sealed[len(sealed)-gcm.Overhead():]
			_ = json.NewEncoder(w).Encode(map[string]string{
				"protected":     protected,
				"encrypted_key": base64.RawURLEncoding.EncodeToString(encKey),
				"iv":            base64.RawURLEncoding.EncodeToString(iv),
				"ciphertext":    base64.RawURLEncoding.EncodeToString(ct),
				"tag":           base64.RawURLEncoding.EncodeToString(tag),
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	loc := filepath.Join(t.TempDir(), "jwt")
	runner := &Runner{
		Config: &Config{
			Schema: 1,
			Secrets: []SecretSpec{{
				Name:     "jwt",
				Required: true,
				Location: loc,
				Sources: []SourceSpec{{
					Kind:     "attested-pull",
					URL:      srv.URL,
					Audience: "builder",
					Protocol: "kbs",
					Remote:   "default/keys/jwt",
				}},
			}},
		},
		Quoter:        &fakeQuoter{},
		BaseTransport: srv.Client().Transport.(*http.Transport),
	}
	pending, err := runner.RunOnce(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("KBS RunOnce: pending=%d err=%v", pending, err)
	}
	got, _ := os.ReadFile(loc)
	if string(got) != "kbs-decrypted-secret" {
		t.Fatalf("got %q, want kbs-decrypted-secret", string(got))
	}
}

func TestCloudAdaptersAndPlatformFallback(t *testing.T) {
	// Fake IMDS simulating GCP, Azure, and AWS in separate subtests.
	t.Run("gcp_with_auto_project_and_multi_source_skip", func(t *testing.T) {
		imdsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Metadata-Flavor") != "Google" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Metadata-Flavor", "Google")
			switch r.URL.Path {
			case "/computeMetadata/v1/project/project-id":
				_, _ = w.Write([]byte("my-gcp-proj"))
			case "/computeMetadata/v1/instance/service-accounts/default/token":
				_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "gcp-tok"})
			default:
				http.NotFound(w, r)
			}
		}))
		defer imdsSrv.Close()

		gcpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer gcp-tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if r.URL.Path != "/v1/projects/my-gcp-proj/secrets/db-url/versions/latest:access" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"payload": map[string]string{
					"data": base64.StdEncoding.EncodeToString([]byte(`{"url":"postgres://gcp"}`)),
				},
			})
		}))
		defer gcpSrv.Close()

		loc := filepath.Join(t.TempDir(), "db-url")
		runner := &Runner{
			Config: &Config{
				Schema: 1,
				Secrets: []SecretSpec{{
					Name:     "db-url",
					Required: true,
					Location: loc,
					Sources: []SourceSpec{
						// Azure comes first, should be skipped immediately once GCP is detected!
						{Kind: "azure-key-vault", URL: "https://unreachable.invalid"},
						{Kind: "gcp-secret-manager", Version: "latest", Field: "url"},
					},
				}},
			},
			IMDS:          &IMDSClient{BaseURL: imdsSrv.URL, Client: imdsSrv.Client()},
			GCPBaseURL:    gcpSrv.URL,
			BaseTransport: gcpSrv.Client().Transport.(*http.Transport),
		}
		pending, err := runner.RunOnce(context.Background())
		if err != nil || pending != 0 {
			t.Fatalf("GCP RunOnce: pending=%d err=%v", pending, err)
		}
		got, _ := os.ReadFile(loc)
		if string(got) != "postgres://gcp" {
			t.Fatalf("got %q, want postgres://gcp", string(got))
		}
	})

	t.Run("azure_key_vault", func(t *testing.T) {
		imdsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Metadata") != "true" {
				http.NotFound(w, r)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/metadata/instance") {
				_, _ = w.Write([]byte("vm-123"))
				return
			}
			if r.URL.Path == "/metadata/identity/oauth2/token" {
				_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "az-tok"})
				return
			}
			http.NotFound(w, r)
		}))
		defer imdsSrv.Close()

		kvSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer az-tok" || r.URL.Path != "/secrets/api-key" {
				http.Error(w, "bad req", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"value": "azure-secret-val"})
		}))
		defer kvSrv.Close()

		loc := filepath.Join(t.TempDir(), "api-key")
		runner := &Runner{
			Config: &Config{
				Schema: 1,
				Secrets: []SecretSpec{{
					Name:     "api-key",
					Required: true,
					Location: loc,
					Sources:  []SourceSpec{{Kind: "azure-key-vault", URL: kvSrv.URL}},
				}},
			},
			IMDS:          &IMDSClient{BaseURL: imdsSrv.URL, Client: imdsSrv.Client()},
			BaseTransport: kvSrv.Client().Transport.(*http.Transport),
		}
		pending, err := runner.RunOnce(context.Background())
		if err != nil || pending != 0 {
			t.Fatalf("Azure RunOnce: pending=%d err=%v", pending, err)
		}
		got, _ := os.ReadFile(loc)
		if string(got) != "azure-secret-val" {
			t.Fatalf("got %q, want azure-secret-val", string(got))
		}
	})

	t.Run("aws_secrets_manager_sigv4", func(t *testing.T) {
		imdsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
				_, _ = w.Write([]byte("imdsv2-token"))
			case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
				if r.Header.Get("X-aws-ec2-metadata-token") != "imdsv2-token" {
					http.Error(w, "missing imdsv2 token", http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte("builder-role\n"))
			case r.URL.Path == "/latest/meta-data/iam/security-credentials/builder-role":
				_ = json.NewEncoder(w).Encode(AWSCredentials{
					AccessKeyID:     "AKIAEXAMPLE",
					SecretAccessKey: "secret-key-example",
					Token:           "session-tok",
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer imdsSrv.Close()

		awsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261128/us-east-1/secretsmanager/aws4_request,") {
				http.Error(w, "bad sigv4: "+auth, http.StatusForbidden)
				return
			}
			if r.Header.Get("X-Amz-Security-Token") != "session-tok" || r.Header.Get("X-Amz-Target") != "secretsmanager.GetSecretValue" {
				http.Error(w, "missing headers", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"SecretString": "aws-secret-val",
			})
		}))
		defer awsSrv.Close()

		loc := filepath.Join(t.TempDir(), "aws-sec")
		fixedTime := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
		runner := &Runner{
			Config: &Config{
				Schema: 1,
				Secrets: []SecretSpec{{
					Name:     "aws-sec",
					Required: true,
					Location: loc,
					Sources:  []SourceSpec{{Kind: "aws-secrets-manager", Region: "us-east-1"}},
				}},
			},
			IMDS:          &IMDSClient{BaseURL: imdsSrv.URL, Client: imdsSrv.Client()},
			AWSBaseURL:    awsSrv.URL,
			Clock:         func() time.Time { return fixedTime },
			BaseTransport: awsSrv.Client().Transport.(*http.Transport),
		}
		pending, err := runner.RunOnce(context.Background())
		if err != nil || pending != 0 {
			t.Fatalf("AWS RunOnce: pending=%d err=%v", pending, err)
		}
		got, _ := os.ReadFile(loc)
		if string(got) != "aws-secret-val" {
			t.Fatalf("got %q, want aws-secret-val", string(got))
		}
	})
}

func TestVaultTDXAndKVFallback(t *testing.T) {
	vaultSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/tdx/login":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["document"] == "" || req["nonce"] == "" {
				http.Error(w, "missing tdx quote", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]string{"client_token": "hvs.tdx-token"},
			})
		case "/v1/secret/data/prod/db":
			// Simulate KV v1 mount: return 404 on v2 data path.
			http.NotFound(w, r)
		case "/v1/secret/prod/db":
			if r.Header.Get("X-Vault-Token") != "hvs.tdx-token" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]string{"password": "vault-kv1-password"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer vaultSrv.Close()

	loc := filepath.Join(t.TempDir(), "db-pass")
	runner := &Runner{
		Config: &Config{
			Schema: 1,
			Secrets: []SecretSpec{{
				Name:     "db-pass",
				Required: true,
				Location: loc,
				Sources: []SourceSpec{{
					Kind:   "vault",
					URL:    vaultSrv.URL,
					Auth:   "tdx",
					Mount:  "secret",
					Remote: "prod/db",
					Field:  "password",
				}},
			}},
		},
		Quoter:        &fakeQuoter{},
		BaseTransport: vaultSrv.Client().Transport.(*http.Transport),
	}
	pending, err := runner.RunOnce(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("Vault RunOnce: pending=%d err=%v", pending, err)
	}
	got, _ := os.ReadFile(loc)
	if string(got) != "vault-kv1-password" {
		t.Fatalf("got %q, want vault-kv1-password", string(got))
	}
}

func TestVaultGCPGCEAuth(t *testing.T) {
	imdsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Metadata-Flavor", "Google")
		switch r.URL.Path {
		case "/computeMetadata/v1/project/project-id":
			_, _ = w.Write([]byte("flashbox-proj"))
		case "/computeMetadata/v1/instance/service-accounts/default/identity":
			if r.URL.Query().Get("audience") != "http://vault/flashbox" || r.URL.Query().Get("format") != "full" {
				http.Error(w, "unexpected identity query: "+r.URL.RawQuery, http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte("gce-signed-jwt"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer imdsSrv.Close()

	vaultSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/gcp/login":
			var req map[string]string
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["role"] != "flashbox" || req["jwt"] != "gce-signed-jwt" {
				http.Error(w, "bad gcp login", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]string{"client_token": "hvs.gcp-token"},
			})
		case "/v1/secret/data/node/metrics":
			if r.Header.Get("X-Vault-Token") != "hvs.gcp-token" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data": map[string]string{
						"value": "[default]\naws_access_key_id = AKIA...\n",
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer vaultSrv.Close()

	loc := filepath.Join(t.TempDir(), "metrics-aws")
	runner := &Runner{
		Config: &Config{
			Schema: 1,
			Secrets: []SecretSpec{{
				Name:     "metrics-aws",
				Required: true,
				Location: loc,
				Sources: []SourceSpec{{
					Kind:   "vault",
					URL:    vaultSrv.URL,
					Auth:   "gcp",
					Role:   "flashbox",
					Mount:  "secret",
					Remote: "node/metrics",
				}},
			}},
		},
		IMDS:          &IMDSClient{BaseURL: imdsSrv.URL, Client: imdsSrv.Client()},
		BaseTransport: vaultSrv.Client().Transport.(*http.Transport),
	}
	pending, err := runner.RunOnce(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("Vault GCP RunOnce: pending=%d err=%v", pending, err)
	}
	got, _ := os.ReadFile(loc)
	if !strings.Contains(string(got), "aws_access_key_id = AKIA...") {
		t.Fatalf("got %q", string(got))
	}
}

func TestAlreadyPushedSecretIsNotOverwritten(t *testing.T) {
	loc := filepath.Join(t.TempDir(), "pushed")
	if err := os.WriteFile(loc, []byte("operator-value"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &Runner{
		Config: &Config{
			Schema: 1,
			Secrets: []SecretSpec{{
				Name:       "pushed",
				Required:   true,
				Location:   loc,
				AllowsPush: true,
				Sources:    []SourceSpec{{Kind: "attested-pull", URL: "https://unreachable.invalid", Audience: "x"}},
			}},
		},
	}
	pending, err := runner.RunOnce(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("expected skip for already-pushed secret: pending=%d err=%v", pending, err)
	}
	got, _ := os.ReadFile(loc)
	if string(got) != "operator-value" {
		t.Fatalf("overwrote existing secret: %q", string(got))
	}
}

func TestVolumeUnlockOverFIFO(t *testing.T) {
	nonceHex := hex.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/challenge":
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": nonceHex, "session_id": "v1"})
		case "/v1/secret":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"value": base64.StdEncoding.EncodeToString([]byte("luks-passphrase-123")),
			})
		}
	}))
	defer srv.Close()

	pipePath := filepath.Join(t.TempDir(), "data")
	if err := syscall.Mkfifo(pipePath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	received := make(chan string, 1)
	go func() {
		data, _ := os.ReadFile(pipePath)
		received <- string(data)
	}()
	// Give the reader goroutine a moment to open the read end of the FIFO.
	time.Sleep(20 * time.Millisecond)

	runner := &Runner{
		Config: &Config{
			Schema: 1,
			Volumes: []VolumeSpec{{
				Name: "data",
				Pipe: pipePath,
				Source: SourceSpec{
					Kind:     "attested-pull",
					URL:      srv.URL,
					Audience: "vol",
				},
			}},
		},
		Quoter:        &fakeQuoter{},
		BaseTransport: srv.Client().Transport.(*http.Transport),
	}
	pending, err := runner.RunOnce(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("volume unlock RunOnce: pending=%d err=%v", pending, err)
	}
	select {
	case got := <-received:
		if got != "luks-passphrase-123" {
			t.Fatalf("FIFO got %q, want luks-passphrase-123", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for FIFO passphrase")
	}
}

func TestSocketQuoterLeavesCallerUnclaimed(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "tdxs.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotCaller := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadBytes('\n')
		var req struct {
			Method string            `json:"method"`
			Data   map[string]string `json:"data"`
		}
		_ = json.Unmarshal(line, &req)
		gotCaller <- req.Data["caller"]
		_, _ = conn.Write([]byte(`{"data":{"document":"deadbeef"}}` + "\n"))
	}()

	doc, err := (SocketQuoter{Path: sockPath}).Issue(context.Background(), []byte("ud"), []byte("nc"))
	if err != nil || doc != "deadbeef" {
		t.Fatalf("SocketQuoter.Issue: doc=%q err=%v", doc, err)
	}
	if caller := <-gotCaller; caller != "" {
		t.Fatalf("SocketQuoter claimed caller %q; must leave empty so tdxs stamps peer username", caller)
	}
}

func TestSecretRefreshWritesMarkerOnlyOnChange(t *testing.T) {
	current := "token-v1"
	vaultSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/tdx/login":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]string{"client_token": "hvs.tok"},
			})
		case "/v1/secret/data/api-token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"data": map[string]string{"value": current}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer vaultSrv.Close()

	dir := t.TempDir()
	loc := filepath.Join(dir, "api-token")
	marker := filepath.Join(dir, ".changed-api-token")
	runner := &Runner{
		Config: &Config{
			Schema: 1,
			Secrets: []SecretSpec{{
				Name:           "api-token",
				Required:       true,
				Location:       loc,
				RefreshSeconds: 60,
				OnChange:       "restart",
				Units:          []string{"app.service"},
				Sources: []SourceSpec{{
					Kind:  "vault",
					URL:   vaultSrv.URL,
					Auth:  "tdx",
					Mount: "secret",
				}},
			}},
		},
		Quoter:        &fakeQuoter{},
		BaseTransport: vaultSrv.Client().Transport.(*http.Transport),
	}

	// 1. Initial delivery writes credential only, never the rotation marker.
	pending, err := runner.RunOnce(context.Background())
	if err != nil || pending != 0 {
		t.Fatalf("RunOnce: pending=%d err=%v", pending, err)
	}
	if got, _ := os.ReadFile(loc); string(got) != "token-v1" {
		t.Fatalf("initial credential=%q, want token-v1", string(got))
	}
	if fileExists(marker) {
		t.Fatal("initial delivery must not write change marker")
	}

	// 2. Refresh with unchanged value is a no-op.
	changed, err := runner.RefreshOnce(context.Background())
	if err != nil || changed != 0 {
		t.Fatalf("unchanged RefreshOnce: changed=%d err=%v", changed, err)
	}
	if fileExists(marker) {
		t.Fatal("unchanged refresh must not write change marker")
	}

	// 3. Upstream rotates -> credential updated and change marker written with sha256(v2).
	current = "token-v2"
	changed, err = runner.RefreshOnce(context.Background())
	if err != nil || changed != 1 {
		t.Fatalf("rotated RefreshOnce: changed=%d err=%v", changed, err)
	}
	if got, _ := os.ReadFile(loc); string(got) != "token-v2" {
		t.Fatalf("rotated credential=%q, want token-v2", string(got))
	}
	wantSum := sha256.Sum256([]byte("token-v2"))
	if got, err := os.ReadFile(marker); err != nil || string(got) != hex.EncodeToString(wantSum[:])+"\n" {
		t.Fatalf("change marker=%q err=%v", string(got), err)
	}

	// 4. Subsequent refresh with same v2 is again a no-op.
	changed, err = runner.RefreshOnce(context.Background())
	if err != nil || changed != 0 {
		t.Fatalf("second RefreshOnce: changed=%d err=%v", changed, err)
	}
}
