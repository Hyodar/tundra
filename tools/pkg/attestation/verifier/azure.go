package verifier

import (
	"context"

	"github.com/Hyodar/tundra/tools/pkg/attestation"
)

const platformAzureTDX = "azure-tdx"

// AzureTDXVerifyOptions controls optional checks for Azure TDX verification.
type AzureTDXVerifyOptions struct {
	// ExpectedMeasurements for TDX quote measurement comparison.
	ExpectedMeasurements *attestation.TDXMeasurements

	// CheckRevocations enables CRL checking.
	CheckRevocations bool

	// GetCollateral enables Intel PCS collateral retrieval.
	GetCollateral bool
}

// AzureTDXVerifier verifies Azure TDX attestation documents. It validates the
// embedded TDX quote alone: the IMDS attested document in Extra binds neither the nonce
// nor the quote, and its PKCS#7 chain to Microsoft is not checked, so it is ignored.
type AzureTDXVerifier struct {
	opts AzureTDXVerifyOptions
}

// NewAzureTDXVerifier creates an AzureTDXVerifier with the given options.
func NewAzureTDXVerifier(opts AzureTDXVerifyOptions) *AzureTDXVerifier {
	return &AzureTDXVerifier{opts: opts}
}

// Platform returns "azure-tdx".
func (v *AzureTDXVerifier) Platform() string { return platformAzureTDX }

// Verify performs Azure TDX attestation verification:
//  1. Refuses a DEBUG TD and verifies the TDX quote signature chain
//  2. Validates report data matches SHA-256(userData || nonce)
//  3. Optionally checks measurements
func (v *AzureTDXVerifier) Verify(_ context.Context, doc *attestation.AttestationDocument, nonce []byte) (*attestation.VerificationResult, error) {
	return verifyTDXDocument(platformAzureTDX, doc, nonce, v.opts.ExpectedMeasurements, v.opts.CheckRevocations, v.opts.GetCollateral), nil
}
