package issuer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/Hyodar/tundra/tools/pkg/attestation"
	"github.com/Hyodar/tundra/tools/pkg/attestation/azurevtpm"
	tdxabi "github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
)

const (
	platformAzureTDX = "azure-tdx"

	// Azure IMDS endpoint that turns an OpenHCL TDREPORT into a signed Intel DCAP TDX quote.
	azureIMDSTdQuoteURL = "http://169.254.169.254/acc/tdquote"
)

// AzureAttestationExtra is serialized as JSON into AttestationDocument.Extra.
type AzureAttestationExtra struct {
	IMDSAttestation json.RawMessage     `json:"imds_attestation,omitempty"`
	VTPM            *azurevtpm.Evidence `json:"vtpm,omitempty"`
}

// AzureTDXIssuer produces Azure TDX attestation documents combining:
//  1. The OpenHCL attestation report from vTPM NV index 0x01400001
//  2. The Intel DCAP TDX quote obtained from Azure IMDS /acc/tdquote for the HCL TDREPORT
//  3. A fresh vTPM quote signed by HCLAkPub (handle 0x81000003) binding SHA-256(userData || nonce)
//     and SHA-256 PCR4, PCR9, PCR11.
type AzureTDXIssuer struct {
	vtpm       azurevtpm.VTPMDevice
	httpClient *http.Client
	tdQuoteURL string
}

// AzureTDXIssuerOption configures AzureTDXIssuer construction.
type AzureTDXIssuerOption func(*AzureTDXIssuer)

// WithAzureVTPMDevice overrides the vTPM device for testing.
func WithAzureVTPMDevice(dev azurevtpm.VTPMDevice) AzureTDXIssuerOption {
	return func(i *AzureTDXIssuer) {
		i.vtpm = dev
	}
}

// WithAzureHTTPClient overrides the HTTP client used for IMDS requests.
func WithAzureHTTPClient(c *http.Client) AzureTDXIssuerOption {
	return func(i *AzureTDXIssuer) {
		i.httpClient = c
	}
}

// WithAzureTDQuoteURL overrides the Azure IMDS /acc/tdquote URL for testing.
func WithAzureTDQuoteURL(url string) AzureTDXIssuerOption {
	return func(i *AzureTDXIssuer) {
		i.tdQuoteURL = url
	}
}

// NewAzureTDXIssuer creates an Azure TDX issuer backed by the guest vTPM (/dev/tpmrm0)
// and Azure IMDS /acc/tdquote.
func NewAzureTDXIssuer(opts ...AzureTDXIssuerOption) (*AzureTDXIssuer, error) {
	issuer := &AzureTDXIssuer{
		httpClient: metadataClient,
		tdQuoteURL: azureIMDSTdQuoteURL,
	}
	for _, o := range opts {
		o(issuer)
	}
	if issuer.vtpm == nil {
		if _, err := os.Stat(azurevtpm.DefaultDevicePath); err != nil {
			return nil, fmt.Errorf("azure-tdx: vTPM device %s not available: %w", azurevtpm.DefaultDevicePath, err)
		}
		issuer.vtpm = azurevtpm.NewDevice(azurevtpm.DefaultDevicePath)
	}
	return issuer, nil
}

// Platform returns "azure-tdx".
func (a *AzureTDXIssuer) Platform() string { return platformAzureTDX }

// Issue produces an Azure TDX AttestationDocument carrying the Intel DCAP TDX quote in
// RawQuote and the HCL report + fresh vTPM quote/signature/PCRs in Extra.
func (a *AzureTDXIssuer) Issue(ctx context.Context, userData, nonce []byte) (*attestation.AttestationDocument, error) {
	hclRaw, err := a.vtpm.ReadHCLReport()
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: failed to read HCL report: %w", err)
	}
	hcl, err := azurevtpm.ParseHCLReport(hclRaw)
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: invalid HCL report: %w", err)
	}

	rawQuote, err := a.fetchTDQuote(ctx, hcl.TDReport)
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: failed to fetch TD quote from IMDS: %w", err)
	}

	qualifying := buildReportData(userData, nonce)
	tpmQuote, tpmSig, pcrs, err := a.vtpm.QuotePCRs(qualifying[:32], azurevtpm.RequiredPCRs)
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: failed to issue vTPM quote: %w", err)
	}

	extra, err := json.Marshal(AzureAttestationExtra{
		VTPM: &azurevtpm.Evidence{
			HCLReport: hclRaw,
			Quote:     tpmQuote,
			Signature: tpmSig,
			PCRs:      pcrs,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: failed to marshal extra data: %w", err)
	}

	return &attestation.AttestationDocument{
		RawQuote: rawQuote,
		UserData: userData,
		Nonce:    nonce,
		Platform: platformAzureTDX,
		Extra:    extra,
	}, nil
}

// Measurements extracts the paravisor TDX measurements from the Azure TD quote.
func (a *AzureTDXIssuer) Measurements(ctx context.Context) (*attestation.TDXMeasurements, error) {
	hclRaw, err := a.vtpm.ReadHCLReport()
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: failed to read HCL report: %w", err)
	}
	hcl, err := azurevtpm.ParseHCLReport(hclRaw)
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: invalid HCL report: %w", err)
	}
	rawQuote, err := a.fetchTDQuote(ctx, hcl.TDReport)
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: failed to fetch TD quote from IMDS: %w", err)
	}
	quoteAny, err := tdxabi.QuoteToProto(rawQuote)
	if err != nil {
		return nil, fmt.Errorf("azure-tdx: failed to parse TD quote: %w", err)
	}
	q4, ok := quoteAny.(*pb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("azure-tdx: unexpected quote type %T", quoteAny)
	}
	return extractMeasurements(q4), nil
}

type tdQuoteRequest struct {
	Report string `json:"report"`
}

type tdQuoteResponse struct {
	Quote string `json:"quote"`
}

// fetchTDQuote posts the 1024-byte Intel TDREPORT to Azure IMDS /acc/tdquote and
// returns the raw Intel DCAP v4 TDX quote bytes.
func (a *AzureTDXIssuer) fetchTDQuote(ctx context.Context, tdReport []byte) ([]byte, error) {
	payload, err := json.Marshal(tdQuoteRequest{
		Report: base64.RawURLEncoding.EncodeToString(tdReport),
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.tdQuoteURL, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("creating tdquote request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Metadata", "true")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("tdquote request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tdquote IMDS returned status %d", resp.StatusCode)
	}
	body, err := readMetadata(resp.Body, "the IMDS tdquote response")
	if err != nil {
		return nil, err
	}
	var parsed tdQuoteResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decoding tdquote response: %w", err)
	}
	if parsed.Quote == "" {
		return nil, fmt.Errorf("tdquote response contained empty quote")
	}
	rawQuote, err := base64.RawURLEncoding.DecodeString(parsed.Quote)
	if err != nil {
		// Fall back to standard URL encoding with padding if IMDS includes '=' padding.
		rawQuote, err = base64.URLEncoding.DecodeString(parsed.Quote)
		if err != nil {
			return nil, fmt.Errorf("decoding tdquote base64url payload: %w", err)
		}
	}
	return rawQuote, nil
}
