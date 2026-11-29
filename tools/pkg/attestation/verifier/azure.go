package verifier

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Hyodar/tundra/tools/pkg/attestation"
	"github.com/Hyodar/tundra/tools/pkg/attestation/azurevtpm"
)

const platformAzureTDX = "azure-tdx"

// AzureTDXVerifyOptions controls optional checks for Azure TDX verification.
type AzureTDXVerifyOptions struct {
	// ExpectedMeasurements for TDX quote measurement comparison (e.g. paravisor MRTD/RTMR0).
	ExpectedMeasurements *attestation.TDXMeasurements

	// ExpectedPCRs for verified vTPM SHA-256 PCR comparison (PCR4, PCR9, PCR11).
	ExpectedPCRs map[string]string

	// CheckRevocations enables CRL checking.
	CheckRevocations bool

	// GetCollateral enables Intel PCS collateral retrieval.
	GetCollateral bool
}

type azureExtraPayload struct {
	VTPM *azurevtpm.Evidence `json:"vtpm"`
}

// AzureTDXVerifier verifies Azure Confidential VM TDX attestation documents:
//  1. Refuses a DEBUG TD and verifies the Intel DCAP TDX quote signature chain.
//  2. Verifies the OpenHCL report hash matches the TDX quote's report_data.
//  3. Verifies the vTPM quote signature against HCLAkPub from the HCL runtime data.
//  4. Verifies TPMS_ATTEST.extraData matches SHA-256(userData || nonce).
//  5. Verifies TPMS_QUOTE_INFO.pcrDigest matches SHA-256 of the quoted PCRs (PCR4/9/11).
//  6. Optionally compares TDX measurements (MRTD/RTMR0) and vTPM PCRs against policy.
type AzureTDXVerifier struct {
	opts AzureTDXVerifyOptions
}

// NewAzureTDXVerifier creates an AzureTDXVerifier with the given options.
func NewAzureTDXVerifier(opts AzureTDXVerifyOptions) *AzureTDXVerifier {
	return &AzureTDXVerifier{opts: opts}
}

// Platform returns "azure-tdx".
func (v *AzureTDXVerifier) Platform() string { return platformAzureTDX }

// Verify performs full Azure TDX + HCL + vTPM attestation verification.
func (v *AzureTDXVerifier) Verify(_ context.Context, doc *attestation.AttestationDocument, nonce []byte) (*attestation.VerificationResult, error) {
	if doc == nil {
		return failResult(fmt.Errorf("%s: attestation document is nil", platformAzureTDX)), nil
	}
	if doc.Platform != platformAzureTDX {
		return failResult(fmt.Errorf("%s: unexpected platform %q", platformAzureTDX, doc.Platform)), nil
	}

	q4, err := verifiedQuote(platformAzureTDX, doc.RawQuote, v.opts.CheckRevocations, v.opts.GetCollateral)
	if err != nil {
		return failResult(err), nil
	}
	body := q4.GetTdQuoteBody()

	var extra azureExtraPayload
	if len(doc.Extra) == 0 || json.Unmarshal(doc.Extra, &extra) != nil || extra.VTPM == nil {
		return failResult(fmt.Errorf("%s: missing vTPM evidence in Extra", platformAzureTDX)), nil
	}

	expectedQualifying := buildExpectedReportData(doc.UserData, nonce)
	verified, err := azurevtpm.VerifyEvidence(body.GetReportData(), extra.VTPM, expectedQualifying[:])
	if err != nil {
		return failResult(err), nil
	}

	measurements := extractMeasurements(q4)
	if v.opts.ExpectedMeasurements != nil {
		if err := compareMeasurements(measurements, v.opts.ExpectedMeasurements); err != nil {
			return failResult(err), nil
		}
	}
	if len(v.opts.ExpectedPCRs) > 0 {
		if err := azurevtpm.ComparePCRs(verified.PCRs, v.opts.ExpectedPCRs); err != nil {
			return failResult(err), nil
		}
	}

	return &attestation.VerificationResult{
		Valid:        true,
		UserData:     doc.UserData,
		Measurements: measurements,
		PCRs:         verified.PCRs,
	}, nil
}
