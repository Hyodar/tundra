"""Azure Confidential VM (Intel TDX + OpenHCL + vTPM) attestation verification tests."""

from __future__ import annotations

import base64
import hashlib
import json
import struct
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path

import pytest

from tests.cli.test_attest import (
    MRTD,
    NONCE,
    R0,
    FakeValidator,
    tdx_quote,
)
from tundravm.attestation import (
    ENDPOINT_CALLER,
    attest,
    read_attestation,
    render_attestation,
    report_data_for,
    tagged,
)
from tundravm.declarative.utils import Tdxs
from tundravm.measure.azure_vtpm import (
    HCL_HW_REPORT_OFFSET,
    HCL_RUNTIME_DATA_OFFSET,
    HCL_SIGNATURE,
    HCL_VARIABLE_DATA_OFFSET,
    REPORT_TYPE_TDX,
    TD_REPORT_SIZE,
    TPM_ALG_RSAPSS,
    TPM_ALG_RSASSA,
    TPM_ALG_SHA256,
    TPM_GENERATED_VALUE,
    TPM_ST_ATTEST_QUOTE,
    parse_hcl_report,
    parse_tpm_attest,
    parse_tpm_signature,
    verify_azure_vtpm,
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _int_bytes(value: int) -> bytes:
    return value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")


@pytest.fixture(scope="module")
def rsa_keypair() -> tuple[Path, int, int]:
    """Generate a throwaway RSA-2048 key with OpenSSL and return ``(pem_path, n, e)``."""
    tmpdir = Path(tempfile.mkdtemp(prefix="tundravm-azure-rsa-"))
    pem = tmpdir / "ak.pem"
    subprocess.run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(pem),
        ],
        check=True,
        capture_output=True,
    )
    text = subprocess.run(
        ["openssl", "pkey", "-in", str(pem), "-text", "-noout"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    lines = text.splitlines()
    mod_hex = []
    in_mod = False
    exponent = 65537
    for line in lines:
        if line.startswith("modulus:"):
            in_mod = True
            continue
        if in_mod:
            if line.startswith("    "):
                mod_hex.append(line.strip().replace(":", ""))
            else:
                in_mod = False
        if line.startswith("publicExponent:"):
            exponent = int(line.split()[1])
    modulus = int("".join(mod_hex), 16)
    return pem, modulus, exponent


def _build_hcl_report(n: int, e: int, *, hash_type: int = 1) -> bytes:
    payload = {
        "keys": [
            {
                "kid": "HCLAkPub",
                "kty": "RSA",
                "n": _b64url(_int_bytes(n)),
                "e": _b64url(_int_bytes(e)),
            }
        ],
        "vm-configuration": {"vmUniqueId": "azure-cvm-test"},
    }
    runtime_json = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    total = HCL_VARIABLE_DATA_OFFSET + len(runtime_json)
    buf = bytearray(total)
    struct.pack_into("<5I", buf, 0, HCL_SIGNATURE, 2, total, 2, 0)
    buf[HCL_HW_REPORT_OFFSET : HCL_HW_REPORT_OFFSET + TD_REPORT_SIZE] = b"\x42" * TD_REPORT_SIZE
    struct.pack_into(
        "<5I",
        buf,
        HCL_RUNTIME_DATA_OFFSET,
        20 + len(runtime_json),
        1,
        REPORT_TYPE_TDX,
        hash_type,
        len(runtime_json),
    )
    buf[HCL_VARIABLE_DATA_OFFSET:] = runtime_json
    return bytes(buf)


def _tpm2b(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def _marshal_attest(extra_data: bytes, pcrs: tuple[int, ...], pcr_digest: bytes) -> bytes:
    bitmap = bytearray(3)
    for idx in pcrs:
        bitmap[idx // 8] |= 1 << (idx % 8)
    selection = struct.pack(">IHB", 1, TPM_ALG_SHA256, 3) + bytes(bitmap)
    return (
        struct.pack(">IH", TPM_GENERATED_VALUE, TPM_ST_ATTEST_QUOTE)
        + _tpm2b(b"azure-ak")
        + _tpm2b(extra_data)
        + bytes(17)
        + struct.pack(">Q", 1)
        + selection
        + _tpm2b(pcr_digest)
    )


def _sign_openssl(pem: Path, message: bytes, *, pss: bool = False) -> bytes:
    if pss:
        digest = hashlib.sha256(message).digest()
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(pem),
                "-pkeyopt",
                "digest:sha256",
                "-pkeyopt",
                "rsa_padding_mode:pss",
                "-pkeyopt",
                "rsa_pss_saltlen:32",
            ],
            input=digest,
            check=True,
            capture_output=True,
        )
        sig_alg = TPM_ALG_RSAPSS
    else:
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(pem)],
            input=message,
            check=True,
            capture_output=True,
        )
        sig_alg = TPM_ALG_RSASSA
    return struct.pack(">HH", sig_alg, TPM_ALG_SHA256) + _tpm2b(proc.stdout)


def _mint_azure_bundle(
    rsa_keypair: tuple[Path, int, int],
    *,
    qualifying: bytes,
    pcrs: Mapping[str, str],
    hash_type: int = 1,
    pss: bool = False,
) -> tuple[bytes, dict[str, object]]:
    pem, n, e = rsa_keypair
    hcl_raw = _build_hcl_report(n, e, hash_type=hash_type)
    hcl = parse_hcl_report(hcl_raw)
    tdx_report_data = hcl.runtime_data_hash + bytes(64 - len(hcl.runtime_data_hash))
    concat = b"".join(bytes.fromhex(pcrs[f"PCR{i}"]) for i in (4, 9, 11))
    pcr_digest = hashlib.sha256(concat).digest()
    att = _marshal_attest(qualifying, (4, 9, 11), pcr_digest)
    sig = _sign_openssl(pem, att, pss=pss)
    extra: dict[str, object] = {
        "vtpm": {
            "hcl_report": base64.b64encode(hcl_raw).decode("ascii"),
            "quote": base64.b64encode(att).decode("ascii"),
            "signature": base64.b64encode(sig).decode("ascii"),
            "pcrs": dict(pcrs),
        }
    }
    return tdx_report_data, extra


@pytest.mark.parametrize(
    ("hash_type", "pss"),
    [(1, False), (2, False), (3, False), (1, True)],
    ids=["sha256-rsassa", "sha384-rsassa", "sha512-rsassa", "sha256-rsapss"],
)
def test_verify_azure_vtpm_with_real_openssl_signatures(
    rsa_keypair: tuple[Path, int, int], hash_type: int, pss: bool
) -> None:
    pcrs = {
        "PCR4": hashlib.sha256(b"pcr4").hexdigest(),
        "PCR9": hashlib.sha256(b"pcr9").hexdigest(),
        "PCR11": hashlib.sha256(b"pcr11").hexdigest(),
    }
    qualifying = hashlib.sha256(b"caller-userdata-nonce").digest()
    tdx_rd, extra = _mint_azure_bundle(
        rsa_keypair, qualifying=qualifying, pcrs=pcrs, hash_type=hash_type, pss=pss
    )
    vtpm = extra["vtpm"]
    assert isinstance(vtpm, dict)
    assert parse_tpm_attest(base64.b64decode(vtpm["quote"])).extra_data == qualifying
    assert parse_tpm_signature(base64.b64decode(vtpm["signature"])).hash_alg == TPM_ALG_SHA256

    res = verify_azure_vtpm(tdx_rd, extra, qualifying)
    assert res.valid is True and res.error is None
    assert res.pcrs == pcrs


def test_verify_azure_vtpm_rejects_tampering(rsa_keypair: tuple[Path, int, int]) -> None:
    pcrs = {
        "PCR4": hashlib.sha256(b"pcr4").hexdigest(),
        "PCR9": hashlib.sha256(b"pcr9").hexdigest(),
        "PCR11": hashlib.sha256(b"pcr11").hexdigest(),
    }
    qualifying = hashlib.sha256(b"caller-userdata-nonce").digest()
    tdx_rd, extra = _mint_azure_bundle(rsa_keypair, qualifying=qualifying, pcrs=pcrs)
    vtpm = extra["vtpm"]
    assert isinstance(vtpm, dict)

    # Wrong TDX report_data hash
    bad_rd = bytes([tdx_rd[0] ^ 1]) + tdx_rd[1:]
    assert not verify_azure_vtpm(bad_rd, extra, qualifying).valid

    # Non-zero trailing bytes in TDX report_data
    nonzero_rd = tdx_rd[:-1] + b"\x01"
    assert not verify_azure_vtpm(nonzero_rd, extra, qualifying).valid

    # Wrong qualifying data (nonce mismatch)
    assert not verify_azure_vtpm(tdx_rd, extra, hashlib.sha256(b"other").digest()).valid

    # Tampered RSA signature
    sig_bytes = bytearray(base64.b64decode(vtpm["signature"]))
    sig_bytes[-1] ^= 0x01
    bad_sig_extra = {"vtpm": {**vtpm, "signature": base64.b64encode(bytes(sig_bytes)).decode()}}
    assert not verify_azure_vtpm(tdx_rd, bad_sig_extra, qualifying).valid

    # Tampered PCR value
    bad_pcr_extra = {"vtpm": {**vtpm, "pcrs": {**pcrs, "PCR4": "00" * 32}}}
    assert not verify_azure_vtpm(tdx_rd, bad_pcr_extra, qualifying).valid

    # Missing vTPM section
    assert not verify_azure_vtpm(tdx_rd, {}, qualifying).valid


def test_azure_attest_end_to_end_and_offline_rederivation(
    rsa_keypair: tuple[Path, int, int],
) -> None:
    pcrs = {
        "PCR4": hashlib.sha256(b"uki-pcr4").hexdigest(),
        "PCR9": hashlib.sha256(b"uki-pcr9").hexdigest(),
        "PCR11": hashlib.sha256(b"uki-pcr11").hexdigest(),
    }
    reasons = dict.fromkeys(("MRTD", "RTMR0", "RTMR1", "RTMR2"), "Azure paravisor")
    azure_policy: dict[str, object] = {
        "schema_version": 2,
        "schema": "tundravm.policy/2",
        "scheme": "azure",
        "tool": "tundravm-measure",
        "tool_version": "1",
        "artifact": {"path": "azure.vhd", "sha256": "a" * 64},
        "registers": {},
        "unverifiable": reasons,
        "vtpm_pcrs": pcrs,
        "platform_approval": {"MRTD": [MRTD.hex()], "RTMR0": [R0.hex()]},
    }

    def fake_azure_issuer(request: Mapping[str, object]) -> Mapping[str, object]:
        data = request["data"]
        assert isinstance(data, Mapping)
        raw_ud = bytes.fromhex(str(data["userData"]))
        raw_nonce = bytes.fromhex(str(data["nonce"]))
        issued_ud = tagged(ENDPOINT_CALLER, raw_ud)
        qualifying = report_data_for(issued_ud, raw_nonce)[:32]
        tdx_rd, extra = _mint_azure_bundle(rsa_keypair, qualifying=qualifying, pcrs=pcrs)
        raw_quote = tdx_quote(tdx_rd, mrtd=MRTD, rtmrs=(R0, bytes(48), bytes(48), bytes(48)))
        doc = {
            "raw_quote": base64.b64encode(raw_quote).decode("ascii"),
            "user_data": base64.b64encode(issued_ud).decode("ascii"),
            "nonce": base64.b64encode(raw_nonce).decode("ascii"),
            "platform": "azure-tdx",
            "extra": base64.b64encode(json.dumps(extra).encode("utf-8")).decode("ascii"),
        }
        return {"data": {"document": json.dumps(doc).encode("utf-8").hex()}, "error": None}

    result = attest(
        "unix:/var/tdxs.sock",
        azure_policy,
        validator="tcp://v:2",
        nonce=NONCE,
        transport=fake_azure_issuer,
        validator_transport=FakeValidator(),
    )
    assert result.verdict == "trusted" and result.trusted and result.passed
    assert result.vtpm_valid is True and result.reasons == ()
    assert [c.verdict for c in result.vtpm_pcrs] == ["match", "match", "match"]
    rendered = render_attestation(result, "text")
    assert "PCR4   match" in rendered and "vtpm   verified" in rendered

    # Offline re-derivation matches cleanly with zero inconsistencies.
    record = result.record()
    rederived = read_attestation(record, policy=azure_policy)
    assert rederived.consistent and rederived.policy_matches is True
    assert rederived.verdict == "trusted"
    assert rederived.attestation.record() == record

    # Without platform_approval, Azure attestation is partial (platform-unverified).
    unapproved = {k: v for k, v in azure_policy.items() if k != "platform_approval"}
    partial = attest(
        "unix:/var/tdxs.sock",
        unapproved,
        validator="tcp://v:2",
        nonce=NONCE,
        transport=fake_azure_issuer,
        validator_transport=FakeValidator(),
    )
    assert partial.verdict == "partial" and partial.reasons == ("platform-unverified",)

    # Mismatched PCR4 yields untrusted.
    wrong_pcr = {**azure_policy, "vtpm_pcrs": {**pcrs, "PCR4": "ff" * 32}}
    mismatch = attest(
        "unix:/var/tdxs.sock",
        wrong_pcr,
        validator="tcp://v:2",
        nonce=NONCE,
        transport=fake_azure_issuer,
        validator_transport=FakeValidator(),
    )
    assert mismatch.verdict == "untrusted" and "register-mismatch" in mismatch.reasons

    # Tdxs.from_policy builds an azure validator carrying expected_pcrs + platform_approval.
    verifier = Tdxs.from_policy(azure_policy)
    assert verifier.validator == "azure"
    assert verifier.expected_pcrs == pcrs
    assert verifier.expected_measurements == {"mrtd": MRTD.hex(), "rtmr0": R0.hex()}
