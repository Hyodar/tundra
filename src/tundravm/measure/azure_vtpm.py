"""Azure Confidential VM (Intel TDX + OpenHCL + vTPM) attestation verification.

Verifies the cryptographic chain from an Intel DCAP TDX quote through Azure's
OpenHCL attestation report (vTPM NV index ``0x01400001``) to a fresh TPM 2.0
quote signed by the vTPM's ``HCLAkPub`` RSA key (handle ``0x81000003``):

1. Parse the OpenHCL report (magic ``"HCLA"``, ``report_type == 4`` for TDX) and
   extract its runtime data JSON, ``HCLAkPub`` RSA public key (>= 2048 bits), and
   runtime data digest (SHA-256 / SHA-384 / SHA-512).
2. Verify that ``TD_REPORT_BODY.report_data`` equals ``hash(runtime_data)`` zero-padded
   to 64 bytes (binding the Intel hardware TDX quote to ``HCLAkPub``).
3. Parse ``TPMS_ATTEST`` and verify ``extraData == expected_qualifying_data``
   (``SHA-256(lp(caller) || user_data || nonce)``).
4. Parse ``TPMT_SIGNATURE`` and verify the RFC 8017 RSA signature (``RSASSA`` or
   ``RSAPSS``) over ``TPMS_ATTEST`` using ``HCLAkPub`` (pure stdlib, no external deps).
5. Verify ``TPMS_QUOTE_INFO.pcrDigest`` equals the hash of the quoted SHA-256 PCR
   values, and that at least ``PCR4``, ``PCR9``, and ``PCR11`` are covered.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import struct
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

HCL_SIGNATURE = 0x414C4348
HCL_HW_REPORT_OFFSET = 32
HCL_HW_REPORT_SLOT_SIZE = 1184
TD_REPORT_SIZE = 1024
HCL_RUNTIME_DATA_OFFSET = HCL_HW_REPORT_OFFSET + HCL_HW_REPORT_SLOT_SIZE  # 1216
HCL_RUNTIME_DATA_HEADER_SIZE = 20
HCL_VARIABLE_DATA_OFFSET = HCL_RUNTIME_DATA_OFFSET + HCL_RUNTIME_DATA_HEADER_SIZE  # 1236
REPORT_TYPE_TDX = 4

HASH_TYPES: dict[int, str] = {1: "sha256", 2: "sha384", 3: "sha512"}
AK_KEY_ID = "HCLAkPub"
MIN_RSA_BITS = 2048

TPM_GENERATED_VALUE = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ALG_SHA256 = 0x000B
TPM_ALG_SHA384 = 0x000C
TPM_ALG_SHA512 = 0x000D
TPM_ALG_RSASSA = 0x0014
TPM_ALG_RSAPSS = 0x0016

TPM_HASH_ALGS: dict[int, str] = {
    TPM_ALG_SHA256: "sha256",
    TPM_ALG_SHA384: "sha384",
    TPM_ALG_SHA512: "sha512",
}
_PKCS1_DIGEST_PREFIX: dict[str, bytes] = {
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}

AZURE_PCRS: tuple[str, ...] = ("PCR4", "PCR9", "PCR11")
REQUIRED_PCR_INDICES: tuple[int, ...] = (4, 9, 11)


@dataclass(frozen=True, slots=True)
class RsaPublicKey:
    """An RSA public key extracted from Azure HCL ``HCLAkPub`` JWK."""

    n: int
    e: int


@dataclass(frozen=True, slots=True)
class HclReport:
    """Parsed Azure OpenHCL attestation report from vTPM NV index ``0x01400001``."""

    version: int
    report_type: int
    hash_type: int
    td_report: bytes
    runtime_data: bytes
    runtime_data_hash: bytes
    ak_pub: RsaPublicKey
    vm_configuration: Mapping[str, object] | None = None


@dataclass(frozen=True, slots=True)
class PcrSelection:
    """One ``TPMS_PCR_SELECTION`` entry inside ``TPMS_QUOTE_INFO``."""

    hash_alg: int
    indices: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class TpmAttest:
    """Parsed TPM 2.0 ``TPMS_ATTEST`` quote structure."""

    qualified_signer: bytes
    extra_data: bytes
    clock_info: bytes
    firmware_version: int
    pcr_selections: tuple[PcrSelection, ...]
    pcr_digest: bytes


@dataclass(frozen=True, slots=True)
class TpmSignature:
    """Parsed TPM 2.0 ``TPMT_SIGNATURE`` RSA signature."""

    sig_alg: int
    hash_alg: int
    signature: bytes


@dataclass(frozen=True, slots=True)
class AzureVtpmResult:
    """Outcome of verifying Azure HCL + vTPM evidence against a TDX quote."""

    valid: bool
    pcrs: dict[str, str]
    error: str | None = None
    extra_data: bytes | None = None


def _hash(alg: str, data: bytes) -> bytes:
    return hashlib.new(alg, data).digest()


def _b64url_decode(text: object, what: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise ValueError(f"missing {what}")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid base64url {what}: {exc}") from exc


def _b64_decode(value: object, what: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError(f"missing {what}")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid base64 {what}: {exc}") from exc


def parse_hcl_report(raw: bytes) -> HclReport:
    """Parse raw bytes of an Azure OpenHCL report and extract ``HCLAkPub``."""
    if len(raw) < HCL_VARIABLE_DATA_OFFSET:
        raise ValueError(
            f"HCL report too short ({len(raw)} bytes, need at least {HCL_VARIABLE_DATA_OFFSET})"
        )
    signature, version, _report_size, _req_type, status = struct.unpack_from("<5I", raw, 0)
    if signature != HCL_SIGNATURE:
        raise ValueError(
            f"invalid HCL report signature 0x{signature:08x} (want 0x{HCL_SIGNATURE:08x})"
        )
    if status != 0:
        raise ValueError(f"HCL report carries non-zero status {status}")
    _data_size, _rd_ver, report_type, hash_type, var_size = struct.unpack_from(
        "<5I", raw, HCL_RUNTIME_DATA_OFFSET
    )
    if report_type != REPORT_TYPE_TDX:
        raise ValueError(f"HCL report_type is {report_type}, want Intel TDX ({REPORT_TYPE_TDX})")
    alg = HASH_TYPES.get(hash_type)
    if alg is None:
        raise ValueError(f"unsupported HCL report_data_hash_type {hash_type}")
    if var_size == 0 or HCL_VARIABLE_DATA_OFFSET + var_size > len(raw):
        raise ValueError(f"invalid HCL variable_data_size {var_size} for {len(raw)}-byte report")

    runtime_data = raw[HCL_VARIABLE_DATA_OFFSET : HCL_VARIABLE_DATA_OFFSET + var_size]
    try:
        payload = json.loads(runtime_data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"invalid HCL runtime data JSON: {exc}") from exc
    if not isinstance(payload, Mapping):
        raise ValueError("HCL runtime data JSON is not an object")

    ak_pub = _extract_ak_pub(payload.get("keys"))
    vm_cfg = payload.get("vm-configuration")
    td_report = raw[HCL_HW_REPORT_OFFSET : HCL_HW_REPORT_OFFSET + TD_REPORT_SIZE]
    return HclReport(
        version=version,
        report_type=report_type,
        hash_type=hash_type,
        td_report=td_report,
        runtime_data=runtime_data,
        runtime_data_hash=_hash(alg, runtime_data),
        ak_pub=ak_pub,
        vm_configuration=vm_cfg if isinstance(vm_cfg, Mapping) else None,
    )


def _extract_ak_pub(keys: object) -> RsaPublicKey:
    if not isinstance(keys, Sequence) or isinstance(keys, (str, bytes)):
        raise ValueError(f"HCL runtime data contains no {AK_KEY_ID} JWK")
    for entry in keys:
        if not isinstance(entry, Mapping) or entry.get("kid") != AK_KEY_ID:
            continue
        if entry.get("kty") != "RSA":
            raise ValueError(f"{AK_KEY_ID} key has unsupported kty {entry.get('kty')!r} (want RSA)")
        n = int.from_bytes(_b64url_decode(entry.get("n"), f"{AK_KEY_ID}.n"), "big")
        e = int.from_bytes(_b64url_decode(entry.get("e"), f"{AK_KEY_ID}.e"), "big")
        if n.bit_length() < MIN_RSA_BITS:
            raise ValueError(
                f"{AK_KEY_ID} RSA modulus is {n.bit_length()} bits (minimum {MIN_RSA_BITS})"
            )
        if e < 3 or e % 2 == 0:
            raise ValueError(f"{AK_KEY_ID} RSA exponent {e} is invalid")
        return RsaPublicKey(n=n, e=e)
    raise ValueError(f"HCL runtime data contains no {AK_KEY_ID} JWK")


class _Cursor:
    __slots__ = ("buf", "pos")

    def __init__(self, buf: bytes) -> None:
        self.buf = buf
        self.pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.buf):
            raise ValueError(
                f"truncated at offset {self.pos} (need {n} bytes, have {len(self.buf) - self.pos})"
            )
        out = self.buf[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int(struct.unpack(">H", self.take(2))[0])

    def u32(self) -> int:
        return int(struct.unpack(">I", self.take(4))[0])

    def u64(self) -> int:
        return int(struct.unpack(">Q", self.take(8))[0])

    def tpm2b(self) -> bytes:
        return self.take(self.u16())


def parse_tpm_attest(raw: bytes) -> TpmAttest:
    """Parse a raw big-endian TPM 2.0 ``TPMS_ATTEST`` quote structure."""
    c = _Cursor(raw)
    magic = c.u32()
    if magic != TPM_GENERATED_VALUE:
        raise ValueError(
            f"invalid TPMS_ATTEST magic 0x{magic:08x} (want 0x{TPM_GENERATED_VALUE:08x})"
        )
    kind = c.u16()
    if kind != TPM_ST_ATTEST_QUOTE:
        raise ValueError(
            f"TPMS_ATTEST type is 0x{kind:04x}, want quote (0x{TPM_ST_ATTEST_QUOTE:04x})"
        )
    signer = c.tpm2b()
    extra_data = c.tpm2b()
    clock_info = c.take(17)
    fw_version = c.u64()
    sel_count = c.u32()
    if sel_count == 0 or sel_count > 16:
        raise ValueError(f"invalid TPMS_QUOTE_INFO pcrSelect count {sel_count}")
    selections: list[PcrSelection] = []
    for _ in range(sel_count):
        alg = c.u16()
        bitmap = c.take(c.u8())
        indices = tuple(
            byte_idx * 8 + bit
            for byte_idx, byte_val in enumerate(bitmap)
            for bit in range(8)
            if byte_val & (1 << bit)
        )
        selections.append(PcrSelection(hash_alg=alg, indices=indices))
    pcr_digest = c.tpm2b()
    if c.pos != len(raw):
        raise ValueError(f"TPMS_ATTEST has {len(raw) - c.pos} trailing byte(s)")
    return TpmAttest(
        qualified_signer=signer,
        extra_data=extra_data,
        clock_info=clock_info,
        firmware_version=fw_version,
        pcr_selections=tuple(selections),
        pcr_digest=pcr_digest,
    )


def parse_tpm_signature(raw: bytes) -> TpmSignature:
    """Parse a raw big-endian TPM 2.0 ``TPMT_SIGNATURE`` for RSA."""
    c = _Cursor(raw)
    sig_alg = c.u16()
    if sig_alg not in (TPM_ALG_RSASSA, TPM_ALG_RSAPSS):
        raise ValueError(f"unsupported TPM signature algorithm 0x{sig_alg:04x}")
    hash_alg = c.u16()
    if hash_alg not in TPM_HASH_ALGS:
        raise ValueError(f"unsupported TPM hash algorithm 0x{hash_alg:04x}")
    sig = c.tpm2b()
    if c.pos != len(raw):
        raise ValueError(f"TPMT_SIGNATURE has {len(raw) - c.pos} trailing byte(s)")
    return TpmSignature(sig_alg=sig_alg, hash_alg=hash_alg, signature=sig)


def _mgf1(seed: bytes, length: int, hash_fn: Callable[[bytes], bytes]) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hash_fn(seed + struct.pack(">I", counter)))
        counter += 1
    return bytes(out[:length])


def verify_rsa_signature(ak: RsaPublicKey, message: bytes, sig: TpmSignature) -> bool:
    """Verify an RFC 8017 RSA PKCS#1 v1.5 (``RSASSA``) or RSA-PSS (``RSAPSS``) signature."""
    alg = TPM_HASH_ALGS.get(sig.hash_alg)
    if alg is None:
        return False
    k = (ak.n.bit_length() + 7) // 8
    if len(sig.signature) != k:
        return False
    s = int.from_bytes(sig.signature, "big")
    if s >= ak.n:
        return False
    em = pow(s, ak.e, ak.n).to_bytes(k, "big")
    digest = _hash(alg, message)

    if sig.sig_alg == TPM_ALG_RSASSA:
        t = _PKCS1_DIGEST_PREFIX[alg] + digest
        ps_len = k - len(t) - 3
        if ps_len < 8:
            return False
        expected = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + t
        return hmac.compare_digest(em, expected)

    if sig.sig_alg == TPM_ALG_RSAPSS:
        return _verify_emsa_pss(em, ak.n.bit_length() - 1, digest, alg)

    return False


def _verify_emsa_pss(em: bytes, em_bits: int, m_hash: bytes, alg: str) -> bool:
    h_len = len(m_hash)
    em_len = len(em)
    if em_len < h_len + 2 or em[-1] != 0xBC:
        return False
    masked_db = em[: em_len - h_len - 1]
    h = em[em_len - h_len - 1 : -1]
    unused_bits = 8 * em_len - em_bits
    if unused_bits and (masked_db[0] & (0xFF << (8 - unused_bits))):
        return False
    mask = _mgf1(h, len(masked_db), lambda d: _hash(alg, d))
    db = bytearray(a ^ b for a, b in zip(masked_db, mask, strict=True))
    if unused_bits:
        db[0] &= 0xFF >> unused_bits
    sep = 0
    while sep < len(db) and db[sep] == 0:
        sep += 1
    if sep >= len(db) or db[sep] != 0x01:
        return False
    salt = bytes(db[sep + 1 :])
    h_prime = _hash(alg, bytes(8) + m_hash + salt)
    return hmac.compare_digest(h, h_prime)


def normalize_pcr_name(name: str) -> str:
    """Normalize ``"4"`` or ``"pcr4"`` to ``"PCR4"``."""
    clean = name.strip().upper()
    return clean if clean.startswith("PCR") else f"PCR{clean}"


def _verify_pcr_digest(attest: TpmAttest, hash_alg: int, raw_pcrs: object) -> dict[str, str]:
    if not isinstance(raw_pcrs, Mapping):
        raise ValueError("missing pcrs map in Azure vTPM evidence")
    normalized: dict[str, str] = {}
    decoded: dict[int, bytes] = {}
    for key, val in raw_pcrs.items():
        name = normalize_pcr_name(str(key))
        suffix = name.removeprefix("PCR")
        if not suffix.isdigit() or not 0 <= int(suffix) <= 23:
            raise ValueError(f"invalid PCR name {key!r}")
        if not isinstance(val, str):
            raise ValueError(f"{name} digest must be hex text")
        clean = val.strip().lower().removeprefix("0x")
        try:
            digest_bytes = bytes.fromhex(clean)
        except ValueError as exc:
            raise ValueError(f"{name} is not valid hex") from exc
        if len(digest_bytes) != 32:
            raise ValueError(f"{name} is not a 32-byte SHA-256 digest")
        normalized[name] = clean
        decoded[int(suffix)] = digest_bytes

    alg = TPM_HASH_ALGS.get(hash_alg)
    if alg is None:
        raise ValueError(f"unsupported TPM hash algorithm 0x{hash_alg:04x}")
    seen: set[int] = set()
    concat = bytearray()
    for sel in attest.pcr_selections:
        if not sel.indices:
            continue
        if sel.hash_alg != TPM_ALG_SHA256:
            raise ValueError(
                f"unsupported quoted PCR bank 0x{sel.hash_alg:04x} (only SHA-256 is accepted)"
            )
        for idx in sel.indices:
            if idx not in decoded:
                raise ValueError(f"quoted PCR{idx} missing from evidence pcrs")
            concat.extend(decoded[idx])
            seen.add(idx)
    for req in REQUIRED_PCR_INDICES:
        if req not in seen:
            raise ValueError(f"TPM quote does not cover required SHA-256 PCR{req}")
    computed = _hash(alg, bytes(concat))
    if not hmac.compare_digest(computed, attest.pcr_digest):
        raise ValueError("TPM quote pcrDigest mismatch")
    return normalized


def verify_azure_vtpm(
    tdx_report_data: bytes,
    extra: Mapping[str, object] | None,
    expected_qualifying_data: bytes,
) -> AzureVtpmResult:
    """Verify the full Azure HCL + vTPM evidence bundle in *extra* against *tdx_report_data*
    and *expected_qualifying_data* (``SHA-256(lp(caller) || user_data || nonce)``)."""
    vtpm = extra.get("vtpm") if isinstance(extra, Mapping) else None
    if not isinstance(vtpm, Mapping):
        return AzureVtpmResult(False, {}, error="missing Azure vTPM evidence in document extra")
    if len(tdx_report_data) != 64:
        return AzureVtpmResult(
            False, {}, error=f"TDX report_data must be 64 bytes, got {len(tdx_report_data)}"
        )
    try:
        hcl_raw = _b64_decode(vtpm.get("hcl_report"), "vtpm.hcl_report")
        quote_raw = _b64_decode(vtpm.get("quote"), "vtpm.quote")
        sig_raw = _b64_decode(vtpm.get("signature"), "vtpm.signature")
        hcl = parse_hcl_report(hcl_raw)
        hash_len = len(hcl.runtime_data_hash)
        if not hmac.compare_digest(tdx_report_data[:hash_len], hcl.runtime_data_hash):
            return AzureVtpmResult(
                False, {}, error="TDX report_data does not match HCL runtime data hash"
            )
        if any(tdx_report_data[hash_len:]):
            return AzureVtpmResult(
                False, {}, error="TDX report_data has non-zero trailing bytes after HCL hash"
            )
        attest = parse_tpm_attest(quote_raw)
        sig = parse_tpm_signature(sig_raw)
        if not verify_rsa_signature(hcl.ak_pub, quote_raw, sig):
            return AzureVtpmResult(
                False,
                {},
                error="TPM quote RSA signature verification against HCLAkPub failed",
                extra_data=attest.extra_data,
            )
        if not hmac.compare_digest(attest.extra_data, expected_qualifying_data):
            return AzureVtpmResult(
                False,
                {},
                error="TPM quote extraData does not match SHA-256(userData || nonce)",
                extra_data=attest.extra_data,
            )
        pcrs = _verify_pcr_digest(attest, sig.hash_alg, vtpm.get("pcrs"))
        return AzureVtpmResult(True, pcrs, error=None, extra_data=attest.extra_data)
    except ValueError as exc:
        return AzureVtpmResult(False, {}, error=str(exc))


__all__ = [
    "AK_KEY_ID",
    "AZURE_PCRS",
    "HCL_SIGNATURE",
    "REPORT_TYPE_TDX",
    "TD_REPORT_SIZE",
    "TPM_ALG_RSAPSS",
    "TPM_ALG_RSASSA",
    "TPM_ALG_SHA256",
    "AzureVtpmResult",
    "HclReport",
    "PcrSelection",
    "RsaPublicKey",
    "TpmAttest",
    "TpmSignature",
    "normalize_pcr_name",
    "parse_hcl_report",
    "parse_tpm_attest",
    "parse_tpm_signature",
    "verify_azure_vtpm",
    "verify_rsa_signature",
]
