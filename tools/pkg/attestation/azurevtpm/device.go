package azurevtpm

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

const (
	// DefaultDevicePath is the Linux kernel TPM2 resource manager device.
	DefaultDevicePath = "/dev/tpmrm0"

	// AzureHCLNVIndex is the vTPM NV index holding the OpenHCL attestation report.
	AzureHCLNVIndex uint32 = 0x01400001
	// AzureAKHandle is the persistent vTPM handle holding the HCL Attestation Key.
	AzureAKHandle uint32 = 0x81000003

	tpmStNoSessions uint16 = 0x8001
	tpmStSessions   uint16 = 0x8002
	tpmRsPw         uint32 = 0x40000009
	tpmRhOwner      uint32 = 0x40000001
	tpmCcNVReadPub  uint32 = 0x00000169
	tpmCcNVRead     uint32 = 0x0000014E
	tpmCcQuote      uint32 = 0x00000158
	tpmCcPCRRead    uint32 = 0x0000017E

	nvReadChunkSize = 1024
)

// VTPMDevice reads the Azure HCL report and issues fresh TPM2 quotes over PCRs.
type VTPMDevice interface {
	ReadHCLReport() ([]byte, error)
	QuotePCRs(qualifyingData []byte, pcrs []int) (attest []byte, signature []byte, pcrValues map[string]string, err error)
}

// RawTransport exchanges one raw TPM 2.0 command buffer for its response buffer.
type RawTransport func(cmd []byte) ([]byte, error)

// Device communicates directly with /dev/tpmrm0 using raw TPM 2.0 commands.
type Device struct {
	transport RawTransport
}

// NewDevice returns a vTPM Device talking to path (or DefaultDevicePath when empty).
func NewDevice(path string) *Device {
	if path == "" {
		path = DefaultDevicePath
	}
	return &Device{
		transport: func(cmd []byte) ([]byte, error) {
			f, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				return nil, fmt.Errorf("azure-vtpm: opening %s: %w", path, err)
			}
			defer f.Close()
			if _, err := f.Write(cmd); err != nil {
				return nil, fmt.Errorf("azure-vtpm: writing command to %s: %w", path, err)
			}
			buf := make([]byte, 4096)
			n, err := f.Read(buf)
			if err != nil && err != io.EOF {
				return nil, fmt.Errorf("azure-vtpm: reading response from %s: %w", path, err)
			}
			return buf[:n], nil
		},
	}
}

// NewDeviceWithTransport constructs a Device backed by a custom RawTransport (for tests).
func NewDeviceWithTransport(t RawTransport) *Device {
	return &Device{transport: t}
}

// ReadHCLReport reads the full Azure HCL report blob from NV index 0x01400001.
func (d *Device) ReadHCLReport() ([]byte, error) {
	totalSize, err := d.nvPublicSize(AzureHCLNVIndex)
	if err != nil {
		return nil, err
	}
	if totalSize == 0 {
		return nil, fmt.Errorf("azure-vtpm: NV index 0x%08x is empty", AzureHCLNVIndex)
	}
	out := make([]byte, 0, totalSize)
	for offset := 0; offset < int(totalSize); {
		want := int(totalSize) - offset
		if want > nvReadChunkSize {
			want = nvReadChunkSize
		}
		chunk, err := d.nvReadChunk(AzureHCLNVIndex, uint16(want), uint16(offset))
		if err != nil {
			return nil, err
		}
		if len(chunk) == 0 {
			return nil, fmt.Errorf("azure-vtpm: short NV read at offset %d of %d", offset, totalSize)
		}
		out = append(out, chunk...)
		offset += len(chunk)
	}
	return out, nil
}

// QuotePCRs issues a TPM2_Quote under the persistent Azure AK handle (0x81000003)
// binding qualifyingData and reads the SHA-256 values of pcrs.
func (d *Device) QuotePCRs(qualifyingData []byte, pcrs []int) ([]byte, []byte, map[string]string, error) {
	if len(pcrs) == 0 {
		pcrs = RequiredPCRs
	}
	pcrValues, err := d.pcrRead(pcrs)
	if err != nil {
		return nil, nil, nil, err
	}
	attest, sig, err := d.quote(AzureAKHandle, qualifyingData, pcrs)
	if err != nil {
		return nil, nil, nil, err
	}
	return attest, sig, pcrValues, nil
}

func (d *Device) nvPublicSize(index uint32) (uint16, error) {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, index)
	resp, err := d.exec(tpmStNoSessions, tpmCcNVReadPub, body.Bytes())
	if err != nil {
		return 0, fmt.Errorf("azure-vtpm: TPM2_NV_ReadPublic(0x%08x): %w", index, err)
	}
	r := &reader{buf: resp}
	pub, err := r.tpm2b()
	if err != nil {
		return 0, fmt.Errorf("azure-vtpm: malformed TPM2_NV_ReadPublic response: %w", err)
	}
	// TPMS_NV_PUBLIC: nvIndex(4) + nameAlg(2) + attributes(4) + authPolicy(TPM2B) + dataSize(2)
	pr := &reader{buf: pub}
	if _, err := pr.take(10); err != nil {
		return 0, fmt.Errorf("azure-vtpm: malformed TPMS_NV_PUBLIC header: %w", err)
	}
	if _, err := pr.tpm2b(); err != nil {
		return 0, fmt.Errorf("azure-vtpm: malformed TPMS_NV_PUBLIC authPolicy: %w", err)
	}
	size, err := pr.u16()
	if err != nil {
		return 0, fmt.Errorf("azure-vtpm: malformed TPMS_NV_PUBLIC dataSize: %w", err)
	}
	return size, nil
}

// nvReadChunk reads size bytes at offset of the NV index. The HCL report index is read
// under the owner hierarchy, as Azure's documented tpm2_nvread -C o does, falling back to
// the index's own (empty) auth when the owner read is refused.
func (d *Device) nvReadChunk(index uint32, size, offset uint16) ([]byte, error) {
	var resp []byte
	var err error
	for _, authHandle := range []uint32{tpmRhOwner, index} {
		var body bytes.Buffer
		_ = binary.Write(&body, binary.BigEndian, authHandle)
		_ = binary.Write(&body, binary.BigEndian, index)
		writeEmptyPWAP(&body)
		_ = binary.Write(&body, binary.BigEndian, size)
		_ = binary.Write(&body, binary.BigEndian, offset)
		if resp, err = d.exec(tpmStSessions, tpmCcNVRead, body.Bytes()); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: TPM2_NV_Read(0x%08x, offset=%d): %w", index, offset, err)
	}
	r := &reader{buf: resp}
	paramSize, err := r.u32()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: malformed TPM2_NV_Read response: %w", err)
	}
	params, err := r.take(int(paramSize))
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: truncated TPM2_NV_Read parameters: %w", err)
	}
	pr := &reader{buf: params}
	chunk, err := pr.tpm2b()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: malformed TPM2_NV_Read buffer: %w", err)
	}
	return chunk, nil
}

func (d *Device) pcrRead(pcrs []int) (map[string]string, error) {
	var body bytes.Buffer
	writePCRSelection(&body, pcrs)
	resp, err := d.exec(tpmStNoSessions, tpmCcPCRRead, body.Bytes())
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: TPM2_PCR_Read: %w", err)
	}
	r := &reader{buf: resp}
	if _, err := r.u32(); err != nil { // pcrUpdateCounter
		return nil, fmt.Errorf("azure-vtpm: malformed TPM2_PCR_Read counter: %w", err)
	}
	selCount, err := r.u32()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: malformed TPM2_PCR_Read selection count: %w", err)
	}
	var ordered []int
	for i := uint32(0); i < selCount; i++ {
		alg, err := r.u16()
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: malformed TPM2_PCR_Read hashAlg: %w", err)
		}
		sz, err := r.u8()
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: malformed TPM2_PCR_Read sizeOfSelect: %w", err)
		}
		bitmap, err := r.take(int(sz))
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: malformed TPM2_PCR_Read bitmap: %w", err)
		}
		if alg != TPMAlgSHA256 {
			return nil, fmt.Errorf("azure-vtpm: TPM2_PCR_Read returned non-SHA256 bank 0x%04x", alg)
		}
		for byteIdx, b := range bitmap {
			for bit := 0; bit < 8; bit++ {
				if b&(1<<uint(bit)) != 0 {
					ordered = append(ordered, byteIdx*8+bit)
				}
			}
		}
	}
	valCount, err := r.u32()
	if err != nil {
		return nil, fmt.Errorf("azure-vtpm: malformed TPM2_PCR_Read digest count: %w", err)
	}
	if int(valCount) != len(ordered) {
		return nil, fmt.Errorf("azure-vtpm: TPM2_PCR_Read returned %d digests for %d selected PCRs", valCount, len(ordered))
	}
	out := make(map[string]string, len(ordered))
	for _, idx := range ordered {
		digest, err := r.tpm2b()
		if err != nil {
			return nil, fmt.Errorf("azure-vtpm: malformed TPM2_PCR_Read digest: %w", err)
		}
		out[fmt.Sprintf("PCR%d", idx)] = hex.EncodeToString(digest)
	}
	return out, nil
}

func (d *Device) quote(handle uint32, qualifyingData []byte, pcrs []int) ([]byte, []byte, error) {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, handle)
	writeEmptyPWAP(&body)
	writeTPM2B(&body, qualifyingData)
	_ = binary.Write(&body, binary.BigEndian, TPMAlgNull) // use AK's default scheme
	writePCRSelection(&body, pcrs)
	resp, err := d.exec(tpmStSessions, tpmCcQuote, body.Bytes())
	if err != nil {
		return nil, nil, fmt.Errorf("azure-vtpm: TPM2_Quote(0x%08x): %w", handle, err)
	}
	r := &reader{buf: resp}
	paramSize, err := r.u32()
	if err != nil {
		return nil, nil, fmt.Errorf("azure-vtpm: malformed TPM2_Quote response: %w", err)
	}
	params, err := r.take(int(paramSize))
	if err != nil {
		return nil, nil, fmt.Errorf("azure-vtpm: truncated TPM2_Quote parameters: %w", err)
	}
	pr := &reader{buf: params}
	quoted, err := pr.tpm2b()
	if err != nil {
		return nil, nil, fmt.Errorf("azure-vtpm: malformed TPM2_Quote attest blob: %w", err)
	}
	sigRaw := append([]byte(nil), params[pr.pos:]...)
	if _, err := ParseTPMSignature(sigRaw); err != nil {
		return nil, nil, err
	}
	return quoted, sigRaw, nil
}

func (d *Device) exec(tag uint16, cc uint32, body []byte) ([]byte, error) {
	cmd := make([]byte, 10+len(body))
	binary.BigEndian.PutUint16(cmd[0:2], tag)
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	binary.BigEndian.PutUint32(cmd[6:10], cc)
	copy(cmd[10:], body)

	resp, err := d.transport(cmd)
	if err != nil {
		return nil, err
	}
	if len(resp) < 10 {
		return nil, fmt.Errorf("TPM response too short (%d bytes)", len(resp))
	}
	respSize := binary.BigEndian.Uint32(resp[2:6])
	rc := binary.BigEndian.Uint32(resp[6:10])
	if rc != 0 {
		return nil, fmt.Errorf("TPM error 0x%08x", rc)
	}
	if int(respSize) < 10 || int(respSize) > len(resp) {
		return nil, fmt.Errorf("TPM response size %d out of range (%d bytes read)", respSize, len(resp))
	}
	return resp[10:respSize], nil
}

func writeEmptyPWAP(b *bytes.Buffer) {
	_ = binary.Write(b, binary.BigEndian, uint32(9)) // authorizationSize
	_ = binary.Write(b, binary.BigEndian, tpmRsPw)   // TPM_RS_PW
	_ = binary.Write(b, binary.BigEndian, uint16(0)) // nonce
	b.WriteByte(0)                                   // sessionAttributes
	_ = binary.Write(b, binary.BigEndian, uint16(0)) // hmac
}

func writePCRSelection(b *bytes.Buffer, pcrs []int) {
	var bitmap [3]byte
	for _, idx := range pcrs {
		if idx >= 0 && idx < 24 {
			bitmap[idx/8] |= 1 << uint(idx%8)
		}
	}
	_ = binary.Write(b, binary.BigEndian, uint32(1))    // count = 1 bank
	_ = binary.Write(b, binary.BigEndian, TPMAlgSHA256) // SHA-256
	b.WriteByte(3)                                      // sizeOfSelect
	b.Write(bitmap[:])
}
