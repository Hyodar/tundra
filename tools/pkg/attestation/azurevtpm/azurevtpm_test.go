package azurevtpm

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
)

func testEvidence(t *testing.T, hashType uint32, sigAlg uint16) (*rsa.PrivateKey, []byte, []byte, *Evidence) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	tdReport := bytes.Repeat([]byte{0x42}, TDReportSize)
	hclRaw, err := BuildHCLReport(tdReport, &key.PublicKey, hashType, map[string]any{"vmUniqueId": "test-vm"})
	if err != nil {
		t.Fatalf("build hcl report: %v", err)
	}
	hcl, err := ParseHCLReport(hclRaw)
	if err != nil {
		t.Fatalf("parse hcl report: %v", err)
	}
	tdxReportData := make([]byte, 64)
	copy(tdxReportData, hcl.RuntimeDataHash)

	pcr4 := sha256.Sum256([]byte("pcr4-uki"))
	pcr9 := sha256.Sum256([]byte("pcr9-initrd"))
	pcr11 := sha256.Sum256([]byte("pcr11-sections"))
	pcrs := map[string]string{
		"PCR4":  hex.EncodeToString(pcr4[:]),
		"PCR9":  hex.EncodeToString(pcr9[:]),
		"PCR11": hex.EncodeToString(pcr11[:]),
	}
	concat := append(append(append([]byte{}, pcr4[:]...), pcr9[:]...), pcr11[:]...)
	pcrDigest := sha256.Sum256(concat)

	qualifying := sha256.Sum256([]byte("caller-userdata-nonce"))
	attestRaw := MarshalTPMAttest(qualifying[:], []PCRSelection{{HashAlg: TPMAlgSHA256, Indices: []int{4, 9, 11}}}, pcrDigest[:])
	attestHash := sha256.Sum256(attestRaw)

	var sigBytes []byte
	switch sigAlg {
	case TPMAlgRSASSA:
		sigBytes, err = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, attestHash[:])
	case TPMAlgRSAPSS:
		sigBytes, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, attestHash[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	default:
		t.Fatalf("unsupported test sigAlg 0x%04x", sigAlg)
	}
	if err != nil {
		t.Fatalf("sign attest: %v", err)
	}
	sigRaw := MarshalTPMSignature(sigAlg, TPMAlgSHA256, sigBytes)

	return key, tdxReportData, qualifying[:], &Evidence{
		HCLReport: hclRaw,
		Quote:     attestRaw,
		Signature: sigRaw,
		PCRs:      pcrs,
	}
}

func TestVerifyEvidenceValidMatrix(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hashType uint32
		sigAlg   uint16
	}{
		{"sha256-rsassa", HashTypeSHA256, TPMAlgRSASSA},
		{"sha384-rsassa", HashTypeSHA384, TPMAlgRSASSA},
		{"sha512-rsassa", HashTypeSHA512, TPMAlgRSASSA},
		{"sha256-rsapss", HashTypeSHA256, TPMAlgRSAPSS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, reportData, qualifying, ev := testEvidence(t, tc.hashType, tc.sigAlg)
			verified, err := VerifyEvidence(reportData, ev, qualifying)
			if err != nil {
				t.Fatalf("VerifyEvidence failed: %v", err)
			}
			if err := ComparePCRs(verified.PCRs, ev.PCRs); err != nil {
				t.Fatalf("ComparePCRs failed: %v", err)
			}
		})
	}
}

func TestVerifyEvidenceRejectsTampering(t *testing.T) {
	_, reportData, qualifying, ev := testEvidence(t, HashTypeSHA256, TPMAlgRSASSA)

	t.Run("missing-evidence", func(t *testing.T) {
		if _, err := VerifyEvidence(reportData, nil, qualifying); err == nil {
			t.Fatal("expected error for nil evidence")
		}
	})

	t.Run("bad-hcl-magic", func(t *testing.T) {
		bad := *ev
		bad.HCLReport = append([]byte(nil), ev.HCLReport...)
		bad.HCLReport[0] ^= 0xff
		if _, err := VerifyEvidence(reportData, &bad, qualifying); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected HCL signature error, got %v", err)
		}
	})

	t.Run("non-tdx-report-type", func(t *testing.T) {
		bad := *ev
		bad.HCLReport = append([]byte(nil), ev.HCLReport...)
		binary.LittleEndian.PutUint32(bad.HCLReport[HCLRuntimeDataOffset+8:HCLRuntimeDataOffset+12], 2) // SNP
		if _, err := VerifyEvidence(reportData, &bad, qualifying); err == nil || !strings.Contains(err.Error(), "report_type") {
			t.Fatalf("expected report_type error, got %v", err)
		}
	})

	t.Run("hcl-hash-mismatch", func(t *testing.T) {
		badRD := append([]byte(nil), reportData...)
		badRD[0] ^= 0x01
		if _, err := VerifyEvidence(badRD, ev, qualifying); err == nil || !strings.Contains(err.Error(), "HCL runtime data hash") {
			t.Fatalf("expected HCL hash mismatch, got %v", err)
		}
	})

	t.Run("nonzero-trailing-report-data", func(t *testing.T) {
		badRD := append([]byte(nil), reportData...)
		badRD[63] = 0x01
		if _, err := VerifyEvidence(badRD, ev, qualifying); err == nil || !strings.Contains(err.Error(), "trailing bytes") {
			t.Fatalf("expected trailing bytes error, got %v", err)
		}
	})

	t.Run("nonce-mismatch", func(t *testing.T) {
		badQual := append([]byte(nil), qualifying...)
		badQual[0] ^= 0x01
		if _, err := VerifyEvidence(reportData, ev, badQual); err == nil || !strings.Contains(err.Error(), "extraData") {
			t.Fatalf("expected extraData mismatch, got %v", err)
		}
	})

	t.Run("tampered-signature", func(t *testing.T) {
		bad := *ev
		bad.Signature = append([]byte(nil), ev.Signature...)
		bad.Signature[len(bad.Signature)-1] ^= 0x01
		if _, err := VerifyEvidence(reportData, &bad, qualifying); err == nil || !strings.Contains(err.Error(), "signature") {
			t.Fatalf("expected signature error, got %v", err)
		}
	})

	t.Run("tampered-pcr-value", func(t *testing.T) {
		bad := *ev
		bad.PCRs = map[string]string{
			"PCR4":  strings.Repeat("00", 32),
			"PCR9":  ev.PCRs["PCR9"],
			"PCR11": ev.PCRs["PCR11"],
		}
		if _, err := VerifyEvidence(reportData, &bad, qualifying); err == nil || !strings.Contains(err.Error(), "pcrDigest") {
			t.Fatalf("expected pcrDigest mismatch, got %v", err)
		}
	})

	t.Run("missing-required-pcr-in-quote", func(t *testing.T) {
		key, _, _, _ := testEvidence(t, HashTypeSHA256, TPMAlgRSASSA)
		tdReport := bytes.Repeat([]byte{0x42}, TDReportSize)
		hclRaw, _ := BuildHCLReport(tdReport, &key.PublicKey, HashTypeSHA256, nil)
		hcl, _ := ParseHCLReport(hclRaw)
		rd := make([]byte, 64)
		copy(rd, hcl.RuntimeDataHash)
		pcr4 := sha256.Sum256([]byte("pcr4"))
		pcr9 := sha256.Sum256([]byte("pcr9"))
		digest := sha256.Sum256(append(pcr4[:], pcr9[:]...))
		att := MarshalTPMAttest(qualifying, []PCRSelection{{HashAlg: TPMAlgSHA256, Indices: []int{4, 9}}}, digest[:])
		attHash := sha256.Sum256(att)
		sigBytes, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, attHash[:])
		bad := &Evidence{
			HCLReport: hclRaw,
			Quote:     att,
			Signature: MarshalTPMSignature(TPMAlgRSASSA, TPMAlgSHA256, sigBytes),
			PCRs: map[string]string{
				"PCR4": hex.EncodeToString(pcr4[:]),
				"PCR9": hex.EncodeToString(pcr9[:]),
			},
		}
		if _, err := VerifyEvidence(rd, bad, qualifying); err == nil || !strings.Contains(err.Error(), "PCR11") {
			t.Fatalf("expected missing PCR11 error, got %v", err)
		}
	})
}

func TestDeviceRawTPM2Protocol(t *testing.T) {
	_, reportData, qualifying, ev := testEvidence(t, HashTypeSHA256, TPMAlgRSASSA)

	transport := func(cmd []byte) ([]byte, error) {
		cc := binary.BigEndian.Uint32(cmd[6:10])
		var body bytes.Buffer
		tag := tpmStNoSessions
		switch cc {
		case tpmCcNVReadPub:
			var pub bytes.Buffer
			_ = binary.Write(&pub, binary.BigEndian, AzureHCLNVIndex)
			_ = binary.Write(&pub, binary.BigEndian, TPMAlgSHA256)
			_ = binary.Write(&pub, binary.BigEndian, uint32(0))
			writeTPM2B(&pub, nil)
			_ = binary.Write(&pub, binary.BigEndian, uint16(len(ev.HCLReport)))
			writeTPM2B(&body, pub.Bytes())
		case tpmCcNVRead:
			tag = tpmStSessions
			size := binary.BigEndian.Uint16(cmd[len(cmd)-4 : len(cmd)-2])
			offset := binary.BigEndian.Uint16(cmd[len(cmd)-2:])
			var params bytes.Buffer
			writeTPM2B(&params, ev.HCLReport[offset:offset+size])
			_ = binary.Write(&body, binary.BigEndian, uint32(params.Len()))
			body.Write(params.Bytes())
		case tpmCcPCRRead:
			_ = binary.Write(&body, binary.BigEndian, uint32(1))
			writePCRSelection(&body, RequiredPCRs)
			_ = binary.Write(&body, binary.BigEndian, uint32(3))
			for _, name := range []string{"PCR4", "PCR9", "PCR11"} {
				raw, _ := hex.DecodeString(ev.PCRs[name])
				writeTPM2B(&body, raw)
			}
		case tpmCcQuote:
			tag = tpmStSessions
			var params bytes.Buffer
			writeTPM2B(&params, ev.Quote)
			params.Write(ev.Signature)
			_ = binary.Write(&body, binary.BigEndian, uint32(params.Len()))
			body.Write(params.Bytes())
		default:
			t.Fatalf("unexpected TPM command 0x%08x", cc)
		}
		resp := make([]byte, 10+body.Len())
		binary.BigEndian.PutUint16(resp[0:2], tag)
		binary.BigEndian.PutUint32(resp[2:6], uint32(len(resp)))
		binary.BigEndian.PutUint32(resp[6:10], 0)
		copy(resp[10:], body.Bytes())
		return resp, nil
	}

	dev := NewDeviceWithTransport(transport)
	hclRaw, err := dev.ReadHCLReport()
	if err != nil {
		t.Fatalf("ReadHCLReport: %v", err)
	}
	if !bytes.Equal(hclRaw, ev.HCLReport) {
		t.Fatal("HCL report mismatch after chunked NV read")
	}
	att, sig, pcrs, err := dev.QuotePCRs(qualifying, RequiredPCRs)
	if err != nil {
		t.Fatalf("QuotePCRs: %v", err)
	}
	verified, err := VerifyEvidence(reportData, &Evidence{
		HCLReport: hclRaw,
		Quote:     att,
		Signature: sig,
		PCRs:      pcrs,
	}, qualifying)
	if err != nil {
		t.Fatalf("VerifyEvidence round-trip failed: %v", err)
	}
	if err := ComparePCRs(verified.PCRs, ev.PCRs); err != nil {
		t.Fatalf("ComparePCRs round-trip failed: %v", err)
	}
}
