// Package azurevtpm parses and cryptographically verifies Azure Confidential VM
// (Intel TDX + OpenHCL paravisor + vTPM) attestation evidence:
//
//  1. HCL report (vTPM NV index 0x01400001): magic "HCLA", report_type == TDX (4),
//     runtime data JSON containing the vTPM Attestation Key JWK (kid "HCLAkPub"),
//     and hash(runtime_data) bound to the TDX quote's report_data.
//  2. TPM 2.0 quote (TPMS_ATTEST + TPMT_SIGNATURE from persistent AK handle 0x81000003):
//     verified against HCLAkPub (RSASSA or RSAPSS), extraData bound to
//     SHA-256(userData || nonce), and TPMS_QUOTE_INFO.pcrDigest bound to SHA-256 of
//     the quoted SHA-256 PCR values (PCR4, PCR9, PCR11).
package azurevtpm

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
)

const (
	// HCLSignature is the little-endian magic "HCLA" at byte 0 of an Azure HCL report.
	HCLSignature uint32 = 0x414C4348
	// HCLHeaderSize is the fixed header size before the hardware report slot.
	HCLHeaderSize = 32
	// HCLHWReportOffset is the start of the 1184-byte hardware report slot.
	HCLHWReportOffset = HCLHeaderSize
	// HCLHWReportSlotSize is the fixed hardware report buffer inside the HCL report.
	HCLHWReportSlotSize = 1184
	// TDReportSize is the Intel TDX TDREPORT_STRUCT length inside the hardware report slot.
	TDReportSize = 1024
	// HCLRuntimeDataOffset is the start of the 20-byte runtime data header (32 + 1184).
	HCLRuntimeDataOffset = HCLHWReportOffset + HCLHWReportSlotSize
	// HCLRuntimeDataHeaderSize is the fixed header preceding the runtime data JSON.
	HCLRuntimeDataHeaderSize = 20
	// HCLVariableDataOffset is the start of the UTF-8 runtime data JSON (1216 + 20).
	HCLVariableDataOffset = HCLRuntimeDataOffset + HCLRuntimeDataHeaderSize

	// ReportTypeTDX identifies an Intel TDX report in HCLRuntimeDataHeader.ReportType.
	ReportTypeTDX uint32 = 4

	// HashTypeSHA256, HashTypeSHA384, HashTypeSHA512 select the digest algorithm
	// binding the HCL variable runtime data into TD_REPORT_BODY.report_data.
	HashTypeSHA256 uint32 = 1
	HashTypeSHA384 uint32 = 2
	HashTypeSHA512 uint32 = 3

	// AKKeyID is the JWK kid of the vTPM Attestation Key in Azure HCL runtime data.
	AKKeyID = "HCLAkPub"

	// MinRSABits is the minimum RSA modulus size accepted for HCLAkPub.
	MinRSABits = 2048
)

// HCLReport is a parsed Azure OpenHCL attestation report from vTPM NV 0x01400001.
type HCLReport struct {
	Version         uint32
	ReportType      uint32
	HashType        uint32
	TDReport        []byte
	RuntimeData     []byte
	RuntimeDataHash []byte
	AKPub           *rsa.PublicKey
	VMConfiguration map[string]any
}

type runtimeDataPayload struct {
	Keys            []jwkKey       `json:"keys"`
	VMConfiguration map[string]any `json:"vm-configuration,omitempty"`
}

type jwkKey struct {
	KID string `json:"kid"`
	KTY string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// ParseHCLReport parses raw bytes from Azure vTPM NV index 0x01400001 and extracts
// the 1024-byte Intel TDREPORT, the runtime data hash, and the RSA HCLAkPub key.
func ParseHCLReport(raw []byte) (*HCLReport, error) {
	if len(raw) < HCLVariableDataOffset {
		return nil, fmt.Errorf("azure-vtpm: HCL report too short (%d bytes, need at least %d)", len(raw), HCLVariableDataOffset)
	}
	sig := binary.LittleEndian.Uint32(raw[0:4])
	if sig != HCLSignature {
		return nil, fmt.Errorf("azure-vtpm: invalid HCL report signature 0x%08x (want 0x%08x)", sig, HCLSignature)
	}
	version := binary.LittleEndian.Uint32(raw[4:8])
	status := binary.LittleEndian.Uint32(raw[16:20])
	if status != 0 {
		return nil, fmt.Errorf("azure-vtpm: HCL report carries non-zero status %d", status)
	}

	reportType := binary.LittleEndian.Uint32(raw[HCLRuntimeDataOffset+8 : HCLRuntimeDataOffset+12])
	if reportType != ReportTypeTDX {
		return nil, fmt.Errorf("azure-vtpm: HCL report_type is %d, want Intel TDX (%d)", reportType, ReportTypeTDX)
	}
	hashType := binary.LittleEndian.Uint32(raw[HCLRuntimeDataOffset+12 : HCLRuntimeDataOffset+16])
	varSize := binary.LittleEndian.Uint32(raw[HCLRuntimeDataOffset+16 : HCLRuntimeDataOffset+20])
	if varSize == 0 || uint64(HCLVariableDataOffset)+uint64(varSize) > uint64(len(raw)) {
		return nil, fmt.Errorf("azure-vtpm: invalid HCL variable_data_size %d for %d-byte report", varSize, len(raw))
	}

	runtimeData := append([]byte(nil), raw[HCLVariableDataOffset:HCLVariableDataOffset+int(varSize)]...)
	digest, err := hashRuntimeData(hashType, runtimeData)
	if err != nil {
		return nil, err
	}

	var payload runtimeDataPayload
	if err := json.Unmarshal(runtimeData, &payload); err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid HCL runtime data JSON: %w", err)
	}
	akPub, err := extractAKPub(payload.Keys)
	if err != nil {
		return nil, err
	}

	tdReport := append([]byte(nil), raw[HCLHWReportOffset:HCLHWReportOffset+TDReportSize]...)
	return &HCLReport{
		Version:         version,
		ReportType:      reportType,
		HashType:        hashType,
		TDReport:        tdReport,
		RuntimeData:     runtimeData,
		RuntimeDataHash: digest,
		AKPub:           akPub,
		VMConfiguration: payload.VMConfiguration,
	}, nil
}

func hashRuntimeData(hashType uint32, data []byte) ([]byte, error) {
	switch hashType {
	case HashTypeSHA256:
		sum := sha256.Sum256(data)
		return sum[:], nil
	case HashTypeSHA384:
		sum := sha512.Sum384(data)
		return sum[:], nil
	case HashTypeSHA512:
		sum := sha512.Sum512(data)
		return sum[:], nil
	default:
		return nil, fmt.Errorf("azure-vtpm: unsupported HCL report_data_hash_type %d", hashType)
	}
}

func extractAKPub(keys []jwkKey) (*rsa.PublicKey, error) {
	for _, k := range keys {
		if k.KID != AKKeyID {
			continue
		}
		if k.KTY != "RSA" {
			return nil, fmt.Errorf("azure-vtpm: %s key has unsupported kty %q (want RSA)", AKKeyID, k.KTY)
		}
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: invalid %s modulus: %w", AKKeyID, err)
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: invalid %s exponent: %w", AKKeyID, err)
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < MinRSABits {
			return nil, fmt.Errorf("azure-vtpm: %s RSA modulus is %d bits (minimum %d)", AKKeyID, n.BitLen(), MinRSABits)
		}
		eBig := new(big.Int).SetBytes(eBytes)
		if !eBig.IsInt64() {
			return nil, fmt.Errorf("azure-vtpm: %s RSA exponent overflows int64", AKKeyID)
		}
		e := int(eBig.Int64())
		if e < 3 || e%2 == 0 {
			return nil, fmt.Errorf("azure-vtpm: %s RSA exponent %d is invalid", AKKeyID, e)
		}
		return &rsa.PublicKey{N: n, E: e}, nil
	}
	return nil, fmt.Errorf("azure-vtpm: HCL runtime data contains no %s JWK", AKKeyID)
}

// BuildHCLReport constructs a valid Azure TDX HCL report blob for tests.
func BuildHCLReport(tdReport []byte, akPub *rsa.PublicKey, hashType uint32, vmConfig map[string]any) ([]byte, error) {
	if len(tdReport) != TDReportSize {
		return nil, fmt.Errorf("azure-vtpm: tdReport must be %d bytes, got %d", TDReportSize, len(tdReport))
	}
	if akPub == nil || akPub.N == nil {
		return nil, fmt.Errorf("azure-vtpm: akPub is required")
	}
	if hashType == 0 {
		hashType = HashTypeSHA256
	}
	eBytes := big.NewInt(int64(akPub.E)).Bytes()
	payload := runtimeDataPayload{
		Keys: []jwkKey{
			{
				KID: AKKeyID,
				KTY: "RSA",
				N:   base64.RawURLEncoding.EncodeToString(akPub.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(eBytes),
			},
		},
		VMConfiguration: vmConfig,
	}
	runtimeJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if _, err := hashRuntimeData(hashType, runtimeJSON); err != nil {
		return nil, err
	}

	total := HCLVariableDataOffset + len(runtimeJSON)
	out := make([]byte, total)
	binary.LittleEndian.PutUint32(out[0:4], HCLSignature)
	binary.LittleEndian.PutUint32(out[4:8], 2)
	binary.LittleEndian.PutUint32(out[8:12], uint32(total))
	binary.LittleEndian.PutUint32(out[12:16], 2) // request_type = report
	binary.LittleEndian.PutUint32(out[16:20], 0) // status = ok
	copy(out[HCLHWReportOffset:HCLHWReportOffset+TDReportSize], tdReport)

	dataSize := HCLRuntimeDataHeaderSize + len(runtimeJSON)
	binary.LittleEndian.PutUint32(out[HCLRuntimeDataOffset:HCLRuntimeDataOffset+4], uint32(dataSize))
	binary.LittleEndian.PutUint32(out[HCLRuntimeDataOffset+4:HCLRuntimeDataOffset+8], 1)
	binary.LittleEndian.PutUint32(out[HCLRuntimeDataOffset+8:HCLRuntimeDataOffset+12], ReportTypeTDX)
	binary.LittleEndian.PutUint32(out[HCLRuntimeDataOffset+12:HCLRuntimeDataOffset+16], hashType)
	binary.LittleEndian.PutUint32(out[HCLRuntimeDataOffset+16:HCLRuntimeDataOffset+20], uint32(len(runtimeJSON)))
	copy(out[HCLVariableDataOffset:], runtimeJSON)
	return out, nil
}
