package azurevtpm

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// TPMGeneratedValue is the TPM 2.0 TPMS_ATTEST magic header (0xff544347).
	TPMGeneratedValue uint32 = 0xFF544347
	// TPMStAttestQuote identifies a TPM2_Quote TPMS_ATTEST structure (0x8018).
	TPMStAttestQuote uint16 = 0x8018

	TPMAlgSHA256 uint16 = 0x000B
	TPMAlgSHA384 uint16 = 0x000C
	TPMAlgSHA512 uint16 = 0x000D
	TPMAlgNull   uint16 = 0x0010
	TPMAlgRSASSA uint16 = 0x0014
	TPMAlgRSAPSS uint16 = 0x0016
)

// RequiredPCRs are the SHA-256 vTPM PCRs that Azure measured boot extends for a UKI.
var RequiredPCRs = []int{4, 9, 11}

// Evidence holds the Azure HCL + vTPM bundle embedded inside AttestationDocument.Extra.
type Evidence struct {
	HCLReport []byte            `json:"hcl_report"`
	Quote     []byte            `json:"quote"`
	Signature []byte            `json:"signature"`
	PCRs      map[string]string `json:"pcrs"`
}

// PCRSelection is one TPMS_PCR_SELECTION entry inside TPMS_QUOTE_INFO.
type PCRSelection struct {
	HashAlg uint16
	Indices []int
}

// TPMAttest is a parsed TPM 2.0 TPMS_ATTEST quote structure.
type TPMAttest struct {
	QualifiedSigner []byte
	ExtraData       []byte
	ClockInfo       [17]byte
	FirmwareVersion uint64
	PCRSelections   []PCRSelection
	PCRDigest       []byte
}

// TPMSignature is a parsed TPM 2.0 TPMT_SIGNATURE RSA signature.
type TPMSignature struct {
	SigAlg    uint16
	HashAlg   uint16
	Signature []byte
}

// VerifiedVTPM is the cryptographically verified result of VerifyEvidence.
type VerifiedVTPM struct {
	HCL   *HCLReport
	PCRs  map[string]string
	AKPub *rsa.PublicKey
}

type reader struct {
	buf []byte
	pos int
}

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || r.pos+n > len(r.buf) {
		return nil, fmt.Errorf("truncated at offset %d (need %d bytes, have %d)", r.pos, n, len(r.buf)-r.pos)
	}
	out := r.buf[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *reader) u8() (uint8, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *reader) u16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (r *reader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *reader) u64() (uint64, error) {
	b, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

func (r *reader) tpm2b() ([]byte, error) {
	n, err := r.u16()
	if err != nil {
		return nil, err
	}
	b, err := r.take(int(n))
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), b...), nil
}

// ParseTPMAttest parses a raw big-endian TPM 2.0 TPMS_ATTEST quote structure.
func ParseTPMAttest(raw []byte) (*TPMAttest, error) {
	r := &reader{buf: raw}
	magic, err := r.u32()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_ATTEST: %w", err)
	}
	if magic != TPMGeneratedValue {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_ATTEST magic 0x%08x (want 0x%08x)", magic, TPMGeneratedValue)
	}
	kind, err := r.u16()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_ATTEST type: %w", err)
	}
	if kind != TPMStAttestQuote {
		return nil, fmt.Errorf("azure-vtpm: TPMS_ATTEST type is 0x%04x, want quote (0x%04x)", kind, TPMStAttestQuote)
	}
	signer, err := r.tpm2b()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_ATTEST qualifiedSigner: %w", err)
	}
	extraData, err := r.tpm2b()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_ATTEST extraData: %w", err)
	}
	clockBytes, err := r.take(17)
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_ATTEST clockInfo: %w", err)
	}
	var clockInfo [17]byte
	copy(clockInfo[:], clockBytes)
	fwVersion, err := r.u64()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_ATTEST firmwareVersion: %w", err)
	}

	selCount, err := r.u32()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_QUOTE_INFO pcrSelect count: %w", err)
	}
	if selCount == 0 || selCount > 16 {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_QUOTE_INFO pcrSelect count %d", selCount)
	}
	selections := make([]PCRSelection, 0, selCount)
	for i := uint32(0); i < selCount; i++ {
		alg, err := r.u16()
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: invalid pcrSelect hashAlg: %w", err)
		}
		sizeOfSelect, err := r.u8()
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: invalid pcrSelect size: %w", err)
		}
		bitmap, err := r.take(int(sizeOfSelect))
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: invalid pcrSelect bitmap: %w", err)
		}
		var indices []int
		for byteIdx, b := range bitmap {
			for bit := 0; bit < 8; bit++ {
				if b&(1<<uint(bit)) != 0 {
					indices = append(indices, byteIdx*8+bit)
				}
			}
		}
		selections = append(selections, PCRSelection{HashAlg: alg, Indices: indices})
	}
	pcrDigest, err := r.tpm2b()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMS_QUOTE_INFO pcrDigest: %w", err)
	}
	if r.pos != len(raw) {
		return nil, fmt.Errorf("azure-vtpm: TPMS_ATTEST has %d trailing byte(s)", len(raw)-r.pos)
	}
	return &TPMAttest{
		QualifiedSigner: signer,
		ExtraData:       extraData,
		ClockInfo:       clockInfo,
		FirmwareVersion: fwVersion,
		PCRSelections:   selections,
		PCRDigest:       pcrDigest,
	}, nil
}

// ParseTPMSignature parses a raw big-endian TPM 2.0 TPMT_SIGNATURE for RSA.
func ParseTPMSignature(raw []byte) (*TPMSignature, error) {
	r := &reader{buf: raw}
	sigAlg, err := r.u16()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMT_SIGNATURE: %w", err)
	}
	if sigAlg != TPMAlgRSASSA && sigAlg != TPMAlgRSAPSS {
		return nil, fmt.Errorf("azure-vtpm: unsupported TPM signature algorithm 0x%04x", sigAlg)
	}
	hashAlg, err := r.u16()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMT_SIGNATURE hashAlg: %w", err)
	}
	if _, err := tpmCryptoHash(hashAlg); err != nil {
		return nil, err
	}
	sig, err := r.tpm2b()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: invalid TPMT_SIGNATURE bytes: %w", err)
	}
	if r.pos != len(raw) {
		return nil, fmt.Errorf("azure-vtpm: TPMT_SIGNATURE has %d trailing byte(s)", len(raw)-r.pos)
	}
	return &TPMSignature{
		SigAlg:    sigAlg,
		HashAlg:   hashAlg,
		Signature: sig,
	}, nil
}

func tpmCryptoHash(alg uint16) (crypto.Hash, error) {
	switch alg {
	case TPMAlgSHA256:
		return crypto.SHA256, nil
	case TPMAlgSHA384:
		return crypto.SHA384, nil
	case TPMAlgSHA512:
		return crypto.SHA512, nil
	default:
		return 0, fmt.Errorf("azure-vtpm: unsupported TPM hash algorithm 0x%04x", alg)
	}
}

func hashWith(alg crypto.Hash, data []byte) []byte {
	switch alg {
	case crypto.SHA256:
		sum := sha256.Sum256(data)
		return sum[:]
	case crypto.SHA384:
		sum := sha512.Sum384(data)
		return sum[:]
	case crypto.SHA512:
		sum := sha512.Sum512(data)
		return sum[:]
	default:
		panic("unsupported hash")
	}
}

// VerifyQuoteSignature checks sig over attestRaw under ak.
func VerifyQuoteSignature(ak *rsa.PublicKey, attestRaw []byte, sig *TPMSignature) error {
	hAlg, err := tpmCryptoHash(sig.HashAlg)
	if err != nil {
		return err
	}
	digest := hashWith(hAlg, attestRaw)
	switch sig.SigAlg {
	case TPMAlgRSASSA:
		if err := rsa.VerifyPKCS1v15(ak, hAlg, digest, sig.Signature); err != nil {
			return fmt.Errorf("azure-vtpm: TPM quote RSASSA signature verification failed: %w", err)
		}
		return nil
	case TPMAlgRSAPSS:
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}
		if err := rsa.VerifyPSS(ak, hAlg, digest, sig.Signature, opts); err != nil {
			return fmt.Errorf("azure-vtpm: TPM quote RSAPSS signature verification failed: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("azure-vtpm: unsupported TPM signature algorithm 0x%04x", sig.SigAlg)
	}
}

// VerifyEvidence verifies the full Azure HCL + vTPM attestation chain against
// tdxReportData (64 bytes from a verified Intel DCAP TDX quote) and expectedQualifyingData
// (32-byte SHA-256(userData || nonce)).
func VerifyEvidence(tdxReportData []byte, ev *Evidence, expectedQualifyingData []byte) (*VerifiedVTPM, error) {
	if ev == nil {
		return nil, fmt.Errorf("azure-vtpm: missing vTPM evidence in attestation document")
	}
	if len(tdxReportData) != 64 {
		return nil, fmt.Errorf("azure-vtpm: TDX report_data must be 64 bytes, got %d", len(tdxReportData))
	}

	hcl, err := ParseHCLReport(ev.HCLReport)
	if err != nil {
		return nil, err
	}
	// 1. Bind HCL runtime data (containing HCLAkPub) to the TDX hardware quote's report_data.
	hashLen := len(hcl.RuntimeDataHash)
	if subtle.ConstantTimeCompare(tdxReportData[:hashLen], hcl.RuntimeDataHash) != 1 {
		return nil, fmt.Errorf("azure-vtpm: TDX report_data does not match HCL runtime data hash")
	}
	for _, b := range tdxReportData[hashLen:] {
		if b != 0 {
			return nil, fmt.Errorf("azure-vtpm: TDX report_data has non-zero trailing bytes after HCL hash")
		}
	}

	// 2. Parse TPMS_ATTEST and check freshness/caller/TLS binding in extraData.
	attest, err := ParseTPMAttest(ev.Quote)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(attest.ExtraData, expectedQualifyingData) != 1 {
		return nil, fmt.Errorf("azure-vtpm: TPM quote extraData does not match SHA-256(userData || nonce)")
	}

	// 3. Verify the RSA signature over TPMS_ATTEST using HCLAkPub.
	sig, err := ParseTPMSignature(ev.Signature)
	if err != nil {
		return nil, err
	}
	if err := VerifyQuoteSignature(hcl.AKPub, ev.Quote, sig); err != nil {
		return nil, err
	}

	// 4. Verify the quoted PCR values hash to TPMS_QUOTE_INFO.pcrDigest and cover PCR4/9/11.
	normalized, err := verifyPCRDigest(attest, sig.HashAlg, ev.PCRs)
	if err != nil {
		return nil, err
	}

	return &VerifiedVTPM{
		HCL:   hcl,
		PCRs:  normalized,
		AKPub: hcl.AKPub,
	}, nil
}

func verifyPCRDigest(attest *TPMAttest, hashAlg uint16, rawPCRs map[string]string) (map[string]string, error) {
	normalized := make(map[string]string, len(rawPCRs))
	decoded := make(map[int][]byte, len(rawPCRs))
	for k, v := range rawPCRs {
		name := strings.ToUpper(strings.TrimSpace(k))
		if !strings.HasPrefix(name, "PCR") {
			name = "PCR" + name
		}
		var idx int
		if _, err := fmt.Sscanf(name, "PCR%d", &idx); err != nil || idx < 0 || idx > 23 {
			return nil, fmt.Errorf("azure-vtpm: invalid PCR name %q", k)
		}
		clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "0x"))
		raw, err := hex.DecodeString(clean)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("azure-vtpm: %s is not a 32-byte SHA-256 hex digest", name)
		}
		normalized[name] = clean
		decoded[idx] = raw
	}

	hAlg, err := tpmCryptoHash(hashAlg)
	if err != nil {
		return nil, err
	}
	seenSHA256 := map[int]bool{}
	var concat bytes.Buffer
	for _, sel := range attest.PCRSelections {
		if len(sel.Indices) == 0 {
			continue
		}
		if sel.HashAlg != TPMAlgSHA256 {
			return nil, fmt.Errorf("azure-vtpm: unsupported quoted PCR bank 0x%04x (only SHA-256 0x000b is accepted)", sel.HashAlg)
		}
		for _, idx := range sel.Indices {
			val, ok := decoded[idx]
			if !ok {
				return nil, fmt.Errorf("azure-vtpm: quoted PCR%d missing from evidence pcrs", idx)
			}
			concat.Write(val)
			seenSHA256[idx] = true
		}
	}
	for _, req := range RequiredPCRs {
		if !seenSHA256[req] {
			return nil, fmt.Errorf("azure-vtpm: TPM quote does not cover required SHA-256 PCR%d", req)
		}
	}
	computed := hashWith(hAlg, concat.Bytes())
	if subtle.ConstantTimeCompare(computed, attest.PCRDigest) != 1 {
		return nil, fmt.Errorf("azure-vtpm: TPM quote pcrDigest mismatch")
	}
	return normalized, nil
}

// ComparePCRs checks every expected PCR against actual (case-insensitive hex).
func ComparePCRs(actual, expected map[string]string) error {
	for name, want := range expected {
		key := strings.ToUpper(strings.TrimSpace(name))
		if !strings.HasPrefix(key, "PCR") {
			key = "PCR" + key
		}
		wantHex := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(want), "0x"))
		gotHex := strings.ToLower(strings.TrimSpace(actual[key]))
		if gotHex == "" {
			return fmt.Errorf("azure-vtpm: expected %s missing from verified vTPM PCRs", key)
		}
		if gotHex != wantHex {
			return fmt.Errorf("azure-vtpm: %s mismatch: got %s, want %s", key, gotHex, wantHex)
		}
	}
	return nil
}

// MarshalTPMAttest serializes a TPM 2.0 TPMS_ATTEST quote structure (big-endian).
func MarshalTPMAttest(extraData []byte, selections []PCRSelection, pcrDigest []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, TPMGeneratedValue)
	_ = binary.Write(&b, binary.BigEndian, TPMStAttestQuote)
	writeTPM2B(&b, []byte("azure-ak"))
	writeTPM2B(&b, extraData)
	b.Write(make([]byte, 17)) // clockInfo
	_ = binary.Write(&b, binary.BigEndian, uint64(1))
	_ = binary.Write(&b, binary.BigEndian, uint32(len(selections)))
	for _, sel := range selections {
		_ = binary.Write(&b, binary.BigEndian, sel.HashAlg)
		var bitmap [3]byte
		for _, idx := range sel.Indices {
			if idx >= 0 && idx < 24 {
				bitmap[idx/8] |= 1 << uint(idx%8)
			}
		}
		b.WriteByte(3)
		b.Write(bitmap[:])
	}
	writeTPM2B(&b, pcrDigest)
	return b.Bytes()
}

// MarshalTPMSignature serializes a TPM 2.0 TPMT_SIGNATURE for RSA (big-endian).
func MarshalTPMSignature(sigAlg, hashAlg uint16, sig []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, sigAlg)
	_ = binary.Write(&b, binary.BigEndian, hashAlg)
	writeTPM2B(&b, sig)
	return b.Bytes()
}

func writeTPM2B(b *bytes.Buffer, data []byte) {
	_ = binary.Write(b, binary.BigEndian, uint16(len(data)))
	b.Write(data)
}
