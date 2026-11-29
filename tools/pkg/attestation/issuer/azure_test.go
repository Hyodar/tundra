package issuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Hyodar/tundra/tools/pkg/attestation/azurevtpm"
)

type fakeAzureVTPM struct {
	hclRaw []byte
	key    *rsa.PrivateKey
	pcrs   map[string]string
}

func (f *fakeAzureVTPM) ReadHCLReport() ([]byte, error) {
	return append([]byte(nil), f.hclRaw...), nil
}

func (f *fakeAzureVTPM) QuotePCRs(qualifyingData []byte, pcrs []int) ([]byte, []byte, map[string]string, error) {
	var concat bytes.Buffer
	for _, idx := range pcrs {
		raw, _ := hex.DecodeString(f.pcrs[pcrKey(idx)])
		concat.Write(raw)
	}
	digest := sha256.Sum256(concat.Bytes())
	att := azurevtpm.MarshalTPMAttest(
		qualifyingData,
		[]azurevtpm.PCRSelection{{HashAlg: azurevtpm.TPMAlgSHA256, Indices: pcrs}},
		digest[:],
	)
	attHash := sha256.Sum256(att)
	sigBytes, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, attHash[:])
	if err != nil {
		return nil, nil, nil, err
	}
	return att, azurevtpm.MarshalTPMSignature(azurevtpm.TPMAlgRSASSA, azurevtpm.TPMAlgSHA256, sigBytes), f.pcrs, nil
}

func pcrKey(idx int) string {
	switch idx {
	case 4:
		return "PCR4"
	case 9:
		return "PCR9"
	case 11:
		return "PCR11"
	default:
		return ""
	}
}

func fakeTDXQuoteV4(reportData []byte) []byte {
	// 48-byte DCAP v4 header + 584-byte TD report body + 4-byte sig size = 636 bytes.
	raw := make([]byte, 48+584+4)
	binary.LittleEndian.PutUint16(raw[0:2], 4)
	binary.LittleEndian.PutUint16(raw[2:4], 2)
	binary.LittleEndian.PutUint32(raw[4:8], 0x81) // TDX
	copy(raw[48+520:48+520+64], reportData)
	return raw
}

func TestAzureTDXIssuer_IssueAndVerifyVTPMChain(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	tdReport := bytes.Repeat([]byte{0xab}, azurevtpm.TDReportSize)
	hclRaw, err := azurevtpm.BuildHCLReport(tdReport, &key.PublicKey, azurevtpm.HashTypeSHA256, nil)
	if err != nil {
		t.Fatalf("build hcl: %v", err)
	}
	hcl, err := azurevtpm.ParseHCLReport(hclRaw)
	if err != nil {
		t.Fatalf("parse hcl: %v", err)
	}
	tdxReportData := make([]byte, 64)
	copy(tdxReportData, hcl.RuntimeDataHash)
	wantQuote := fakeTDXQuoteV4(tdxReportData)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method %s, want POST", r.Method)
		}
		if r.Header.Get("Metadata") != "true" {
			t.Errorf("missing Metadata: true header")
		}
		var req tdQuoteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotReport, err := base64.RawURLEncoding.DecodeString(req.Report)
		if err != nil || !bytes.Equal(gotReport, tdReport) {
			http.Error(w, "unexpected tdreport", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(tdQuoteResponse{
			Quote: base64.RawURLEncoding.EncodeToString(wantQuote),
		})
	}))
	defer server.Close()

	pcr4 := sha256.Sum256([]byte("pcr4"))
	pcr9 := sha256.Sum256([]byte("pcr9"))
	pcr11 := sha256.Sum256([]byte("pcr11"))
	vtpm := &fakeAzureVTPM{
		hclRaw: hclRaw,
		key:    key,
		pcrs: map[string]string{
			"PCR4":  hex.EncodeToString(pcr4[:]),
			"PCR9":  hex.EncodeToString(pcr9[:]),
			"PCR11": hex.EncodeToString(pcr11[:]),
		},
	}

	iss, err := NewAzureTDXIssuer(
		WithAzureVTPMDevice(vtpm),
		WithAzureHTTPClient(server.Client()),
		WithAzureTDQuoteURL(server.URL),
	)
	if err != nil {
		t.Fatalf("NewAzureTDXIssuer: %v", err)
	}

	userData := []byte("endpoint-binding")
	nonce := bytes.Repeat([]byte{0x11}, 32)
	doc, err := iss.Issue(context.Background(), userData, nonce)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if doc.Platform != platformAzureTDX {
		t.Fatalf("platform %q, want %q", doc.Platform, platformAzureTDX)
	}
	if !bytes.Equal(doc.RawQuote, wantQuote) {
		t.Fatal("raw quote mismatch")
	}

	var extra AzureAttestationExtra
	if err := json.Unmarshal(doc.Extra, &extra); err != nil {
		t.Fatalf("unmarshal extra: %v", err)
	}
	expectedQual := buildReportData(userData, nonce)
	verified, err := azurevtpm.VerifyEvidence(tdxReportData, extra.VTPM, expectedQual[:32])
	if err != nil {
		t.Fatalf("VerifyEvidence on issued doc failed: %v", err)
	}
	if err := azurevtpm.ComparePCRs(verified.PCRs, vtpm.pcrs); err != nil {
		t.Fatalf("ComparePCRs: %v", err)
	}
}
