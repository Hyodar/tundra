package secretfetch

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
)

const maxSecretBody = 4 << 20

// fetchAttestedPull executes either the "tundravm" quote-bound broker protocol or the
// Confidential Containers KBS RCAR protocol ("kbs").
func (r *Runner) fetchAttestedPull(ctx context.Context, client *http.Client, spec SourceSpec, guestName string) ([]byte, error) {
	if r.Quoter == nil {
		return nil, fmt.Errorf("attested-pull: no TDX quoter configured")
	}
	remote := spec.RemoteName(guestName)
	proto := spec.Protocol
	if proto == "" {
		proto = "tundravm"
	}
	var raw []byte
	var err error
	switch proto {
	case "tundravm":
		raw, err = r.fetchTundravmBroker(ctx, client, spec, remote)
	case "kbs":
		raw, err = r.fetchCoCoKBS(ctx, client, spec, remote)
	default:
		return nil, fmt.Errorf("attested-pull: unsupported protocol %q", proto)
	}
	if err != nil {
		return nil, err
	}
	return extractField(raw, spec.Field)
}

// fetchTundravmBroker speaks the tundravm quote-bound broker pull protocol:
//  1. POST <url>/v1/challenge  {"audience": ..., "resource": ...} -> {"nonce": "<hex>", "session_id": "..."}
//  2. Generate ephemeral ECDSA P-256 key, bind SHA-256("tundravm-secret-pull-v1\x00" || audience || resource || spki), quote via tdxs.
//  3. POST <url>/v1/secret     {"session_id": ..., "nonce": ..., "audience": ..., "resource": ..., "user_data": <hex>, "document": <hex>, "metadata": <json>, "public_key": <b64>}
//     -> {"value": "<base64>"} (or {"secret": "<utf8>"}).
func (r *Runner) fetchTundravmBroker(ctx context.Context, client *http.Client, spec SourceSpec, remote string) ([]byte, error) {
	base := trimTrailingSlash(spec.URL)

	chalReq, err := json.Marshal(map[string]string{
		"audience": spec.Audience,
		"resource": remote,
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/challenge", bytes.NewReader(chalReq))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("broker challenge: %w", err)
	}
	chalBody, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("broker challenge read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("broker challenge: HTTP %d", resp.StatusCode)
	}
	var chal struct {
		Nonce     string `json:"nonce"`
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(chalBody, &chal); err != nil || chal.Nonce == "" {
		return nil, fmt.Errorf("broker challenge: invalid JSON or empty nonce")
	}
	nonceBytes, err := hex.DecodeString(chal.Nonce)
	if err != nil || len(nonceBytes) < 16 {
		return nil, fmt.Errorf("broker challenge: invalid hex nonce")
	}

	ephemeral, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&ephemeral.PublicKey)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte("tundravm-secret-pull-v1\x00"))
	h.Write([]byte(spec.Audience))
	h.Write([]byte{0})
	h.Write([]byte(remote))
	h.Write([]byte{0})
	h.Write(spki)
	userData := h.Sum(nil)

	doc, err := r.Quoter.Issue(ctx, userData, nonceBytes)
	if err != nil {
		return nil, fmt.Errorf("broker quote: %w", err)
	}
	meta, err := r.Quoter.Metadata(ctx)
	if err != nil {
		return nil, fmt.Errorf("broker metadata: %w", err)
	}

	secReq, err := json.Marshal(map[string]any{
		"session_id": chal.SessionID,
		"nonce":      chal.Nonce,
		"audience":   spec.Audience,
		"resource":   remote,
		"user_data":  hex.EncodeToString(userData),
		"document":   doc,
		"metadata":   meta,
		"public_key": base64.StdEncoding.EncodeToString(spki),
	})
	if err != nil {
		return nil, err
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/secret", bytes.NewReader(secReq))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("broker secret: %w", err)
	}
	secBody, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("broker secret read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("broker secret: HTTP %d", resp.StatusCode)
	}
	var out struct {
		Value  string `json:"value"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(secBody, &out); err != nil {
		return nil, fmt.Errorf("broker secret: invalid JSON: %w", err)
	}
	if out.Value != "" {
		decoded, err := base64.StdEncoding.DecodeString(out.Value)
		if err != nil {
			return nil, fmt.Errorf("broker secret: invalid base64 value: %w", err)
		}
		return decoded, nil
	}
	if out.Secret != "" {
		return []byte(out.Secret), nil
	}
	return nil, fmt.Errorf("broker secret: response contains neither value nor secret")
}

// fetchCoCoKBS speaks the Confidential Containers Key Broker Service RCAR protocol (v0):
//  1. POST <url>/kbs/v0/auth      {"version": "0.1.0", "tee": "tdx", "extra-params": ""} -> Set-Cookie + {"nonce": "..."}
//  2. Generate ephemeral RSA-2048 keypair, quote SHA-256(nonce || pubkey_pem), POST <url>/kbs/v0/attest
//  3. GET  <url>/kbs/v0/resource/<remote> -> decrypt JWE (RSA-OAEP-256 + A256GCM) or decode raw payload.
func (r *Runner) fetchCoCoKBS(ctx context.Context, client *http.Client, spec SourceSpec, remote string) ([]byte, error) {
	base := trimTrailingSlash(spec.URL)

	authBody, _ := json.Marshal(map[string]any{
		"version":      "0.1.0",
		"tee":          "tdx",
		"extra-params": map[string]string{"audience": spec.Audience},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/kbs/v0/auth", bytes.NewReader(authBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kbs auth: %w", err)
	}
	cookies := resp.Cookies()
	body, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("kbs auth read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kbs auth: HTTP %d", resp.StatusCode)
	}
	var chal struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(body, &chal); err != nil || chal.Nonce == "" {
		return nil, fmt.Errorf("kbs auth: missing nonce")
	}

	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("kbs keygen: %w", err)
	}
	nEnc := base64.RawURLEncoding.EncodeToString(privKey.PublicKey.N.Bytes())
	eEnc := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(privKey.PublicKey.E)).Bytes())
	teePubKey := map[string]string{
		"kty": "RSA",
		"alg": "RSA-OAEP-256",
		"n":   nEnc,
		"e":   eEnc,
	}
	pubJSON, _ := json.Marshal(teePubKey)

	// Bind the ephemeral RSA public key and KBS nonce into report data.
	h := sha256.New()
	h.Write([]byte(chal.Nonce))
	h.Write([]byte{0})
	h.Write(pubJSON)
	userData := h.Sum(nil)

	nonceDigest := sha256.Sum256([]byte(chal.Nonce))
	doc, err := r.Quoter.Issue(ctx, userData, nonceDigest[:])
	if err != nil {
		return nil, fmt.Errorf("kbs quote: %w", err)
	}
	meta, err := r.Quoter.Metadata(ctx)
	if err != nil {
		return nil, fmt.Errorf("kbs metadata: %w", err)
	}

	attestPayload, err := json.Marshal(map[string]any{
		"tee-pubkey": teePubKey,
		"tee-evidence": map[string]any{
			"quote":     doc,
			"user_data": hex.EncodeToString(userData),
			"metadata":  meta,
		},
	})
	if err != nil {
		return nil, err
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, base+"/kbs/v0/attest", bytes.NewReader(attestPayload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err = client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kbs attest: %w", err)
	}
	if len(resp.Cookies()) > 0 {
		cookies = append(cookies, resp.Cookies()...)
	}
	attestBody, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("kbs attest read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kbs attest: HTTP %d", resp.StatusCode)
	}
	var attestResp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(attestBody, &attestResp)

	resPath := strings.TrimLeft(remote, "/")
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/kbs/v0/resource/"+resPath, nil)
	if err != nil {
		return nil, err
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if attestResp.Token != "" {
		req.Header.Set("Authorization", "Bearer "+attestResp.Token)
	}
	resp, err = client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kbs resource: %w", err)
	}
	resBody, err := readBounded(resp.Body, maxSecretBody)
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("kbs resource read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kbs resource %q: HTTP %d", remote, resp.StatusCode)
	}

	// KBS v0 returns either a JWE JSON object {"protected", "encrypted_key", "iv", "ciphertext", "tag"}
	// encrypted to tee-pubkey, or raw bytes if unencrypted transport is used.
	var jwe struct {
		Protected    string `json:"protected"`
		EncryptedKey string `json:"encrypted_key"`
		IV           string `json:"iv"`
		Ciphertext   string `json:"ciphertext"`
		Tag          string `json:"tag"`
	}
	if json.Unmarshal(resBody, &jwe) == nil && jwe.EncryptedKey != "" && jwe.Ciphertext != "" {
		return decryptKBSJWE(privKey, jwe.Protected, jwe.EncryptedKey, jwe.IV, jwe.Ciphertext, jwe.Tag)
	}
	return resBody, nil
}

// decryptKBSJWE decrypts a KBS v0 JWE payload (RSA-OAEP-256 key wrap + A256GCM content encryption).
func decryptKBSJWE(priv *rsa.PrivateKey, protected, encKeyB64, ivB64, ctB64, tagB64 string) ([]byte, error) {
	encKey, err := base64.RawURLEncoding.DecodeString(encKeyB64)
	if err != nil {
		return nil, fmt.Errorf("kbs jwe encrypted_key: %w", err)
	}
	cek, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, encKey, nil)
	if err != nil {
		return nil, fmt.Errorf("kbs jwe rsa-oaep-256 decrypt: %w", err)
	}
	iv, err := base64.RawURLEncoding.DecodeString(ivB64)
	if err != nil {
		return nil, fmt.Errorf("kbs jwe iv: %w", err)
	}
	ct, err := base64.RawURLEncoding.DecodeString(ctB64)
	if err != nil {
		return nil, fmt.Errorf("kbs jwe ciphertext: %w", err)
	}
	tag, err := base64.RawURLEncoding.DecodeString(tagB64)
	if err != nil {
		return nil, fmt.Errorf("kbs jwe tag: %w", err)
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, fmt.Errorf("kbs jwe aes: %w", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		return nil, fmt.Errorf("kbs jwe gcm: %w", err)
	}
	sealed := append(append([]byte(nil), ct...), tag...)
	plaintext, err := gcm.Open(nil, iv, sealed, []byte(protected))
	if err != nil {
		return nil, fmt.Errorf("kbs jwe open: %w", err)
	}
	return plaintext, nil
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response exceeded %d bytes", limit)
	}
	return data, nil
}
