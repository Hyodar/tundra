"""``attest``: ask a running image's ``tdxs`` issuer for a quote, have a validator judge it.

The ``tdxs`` service (``tools/``) speaks newline-delimited JSON over a
stream socket (``/var/tdxs.sock`` in the image, socket-activated). A request
is ``{"method": "issue", "data": {"userData": HEX, "nonce": HEX}}`` and the
reply ``{"data": {"document": HEX}, "error": null}``, where *document* is the
hex of the JSON ``AttestationDocument`` (``raw_quote``, ``user_data``,
``nonce`` base64; ``platform``). tdxs tags the user data with the caller it read from the
socket (:func:`tagged`: ``endpoint`` for uid 0, else the caller's user name), so the
document's ``user_data`` is ``lp(caller) || userData`` and the quote's ``report_data``
``SHA-256(lp(caller) || userData || nonce)`` followed by 32 zero bytes. ``{"method":
"metadata", "data": {}}`` returns the issuer's measurements, which the
simulator issuer (whose quote is not a TDX quote) is checked with.

Authenticity (the quote's signature, certificate chain and collateral) is the
job of a ``tdxs`` validator: ``{"method": "validate", "data": {"document":
HEX, "nonce": HEX}}`` answers ``{"data": {"userData": HEX, "valid": true},
"error": null}`` for a document it accepts and an ``error`` for one it
rejects. Without a validator the verdict says only whether the measurements
match; it is never ``trusted``. A positive verdict also needs coverage: MRTD and
RTMR0 (the platform firmware, from the scheme or the policy's ``platform_approval``)
and RTMR1 and RTMR2 (the image) must each match an accepted value; otherwise nothing
disagreed but trust is not established and the verdict is ``partial``. Azure policies
are refused: their image measurements are vTPM PCRs, which this path cannot verify.

:meth:`Attestation.save` keeps what was observed as a ``tundravm.attestation/3``
record: the document as received, the nonce, the policy's sha256 and artifact, the
validator's whole reply and the verdict. :func:`read_attestation` re-derives the
quote's registers, the nonce binding and the verdict from that record offline. The
quote's signature, certificate chain and collateral cannot be re-checked offline:
they are only as trusted as the recorded validator reply, which the record's
producer asserts.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import socket
import struct
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

from .errors import AttestationError, MeasurementError, ValidationError
from .measure.azure_vtpm import AZURE_PCRS, verify_azure_vtpm
from .measure.policy import (
    IMAGE_REGISTERS,
    PLATFORM_REGISTERS,
    approved_registers,
    azure_pcrs,
    is_placeholder,
    match_registers,
    read_policy,
)

Transport = Callable[[Mapping[str, object]], Mapping[str, object]]
"""Sends one tdxs request envelope (``{"method", "data"}``) and returns the reply envelope."""
RegisterVerdict = Literal["match", "mismatch", "unchecked"]
Verdict = Literal[
    "trusted", "partial", "untrusted", "measurements-match", "measurements-mismatch", "simulated"
]
"""``trusted``/``untrusted`` need a validator; without one the verdict is ``measurements-*``.
``partial``: nothing disagreed, but the platform (MRTD/RTMR0) or the image (RTMR1/RTMR2) was
not checked against an approved value, so trust is not established."""
SignatureStatus = Literal["valid", "invalid", "unchecked"]

REGISTERS = ("MRTD", "RTMR0", "RTMR1", "RTMR2", "RTMR3")
"""The registers :func:`attest` reports, in order."""
VERDICTS: tuple[Verdict, ...] = (
    "trusted",
    "partial",
    "untrusted",
    "measurements-match",
    "measurements-mismatch",
    "simulated",
)
"""Every verdict :func:`attest` returns; ``trusted`` and ``measurements-match`` pass,
``partial`` only with ``accept_partial``."""
CHECKS_NOTE = (
    "the quote's signature, certificate chain and collateral are checked only by a "
    "tdxs validator (--validator); without one only measurements and the nonce are checked"
)
TIMEOUT_S = 30.0
SIMULATOR = "simulator"
AZURE_PLATFORM = "azure-tdx"
SIMULATOR_KEY = b"tundra-simulator-secret-key"
"""The fixed HMAC key of tdxs's simulator issuer: its tag proves the structure of a
simulated quote (the report data it carries), never where it came from."""
ATTESTATION_SCHEMA = "tundravm.attestation/3"
"""The ``schema`` of the record :meth:`Attestation.save` (``attest --output``) writes.
Version 3 records the quote's ``caller``: a version 2 quote carries no caller tag, so any
service in the guest could have asked for it, and it is no longer read. Version 2 added the
``partial`` verdict."""
ENDPOINT_CALLER = "endpoint"
"""The caller tag tdxs gives uid 0, the attested endpoint: no other service's quote carries
it, so evidence from 8745 must."""
MAX_CALLER = 64
"""The longest caller tag tdxs issues (a user name is at most 32 bytes)."""
TRUST_NOTE = (
    "offline re-checking covers the quote's measurements and its nonce binding; the "
    "quote's signature, certificate chain and collateral are only as trusted as the "
    "recorded validator reply, which the record's producer asserts"
)
"""What re-reading a record (:func:`read_attestation`) proves, and what it takes on trust."""
TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
PARTIAL_NOTE = (
    "partial: trusted needs MRTD and RTMR0 (the platform firmware) and RTMR1 and RTMR2 (the "
    "image) each matched; approve the platform values from a quote of a host you trust in "
    "the policy's platform_approval (MRTD, RTMR0)"
)
"""What a ``partial`` verdict lacks and how to close it."""
SIMULATED_NOTE = (
    "simulated: the tdxs simulator signs with a published key, so this proves the endpoint "
    "bound this session and answered the nonce, not that a TD runs this image: never "
    "production evidence"
)
"""What a ``simulated`` verdict does not prove."""

TDX_TEE_TYPE = 0x81
QUOTE_HEADER_SIZE = 48
TD_REPORT_BODY_SIZE = 584
_V5_BODY_TYPES = {2: 584, 3: 648}
"""Quote v5 body types and sizes: TDX 1.0 and TDX 1.5 report bodies (1.0 is a prefix of 1.5)."""
_BODY_FIELDS: dict[str, tuple[int, int]] = {
    "mrseam": (16, 48),
    "xfam": (128, 8),
    "td_attributes": (120, 8),
    "mrtd": (136, 48),
    "mrowner": (232, 48),
    "rtmr0": (328, 48),
    "rtmr1": (376, 48),
    "rtmr2": (424, 48),
    "rtmr3": (472, 48),
    "report_data": (520, 64),
}
"""Offset and size of each field the parser reads, within the TD report body."""


@dataclass(frozen=True, slots=True)
class Quote:
    """The fields of a TDX quote (DCAP v4, or v5) that :func:`attest` checks."""

    version: int
    mrtd: str
    rtmrs: tuple[str, str, str, str]
    report_data: bytes
    mrseam: str
    mrowner: str
    xfam: str
    td_attributes: str = ""
    """``TDATTRIBUTES`` as hex, in quote (little-endian) byte order."""

    @property
    def debug(self) -> bool:
        """The ``DEBUG`` attribute (bit 0): the host can read and change the TD's state."""
        return bool(self.td_attributes) and bool(int(self.td_attributes[:2], 16) & 1)

    def registers(self) -> dict[str, str]:
        """``MRTD`` and ``RTMR0``..``RTMR3`` as lower-case hex."""
        return {"MRTD": self.mrtd, **{f"RTMR{i}": value for i, value in enumerate(self.rtmrs)}}


def parse_quote(raw: bytes) -> Quote:
    """The TD report body fields of a raw TDX quote; ``MeasurementError`` if it is not one.

    The header is 48 bytes: ``version`` (u16), ``att_key_type`` (u16),
    ``tee_type`` (u32, ``0x81`` for TDX), then QE/PCE SVNs, vendor id and user
    data. A v4 quote's 584-byte TD report body follows at offset 48; a v5
    quote has a body descriptor there (``type`` u16, ``size`` u32) and the body
    at 54.
    """
    hint = "The issuer must be a tdx, azure or gcp tdxs issuer running in a TD."
    if len(raw) < QUOTE_HEADER_SIZE:
        raise MeasurementError(
            f"The quote is {len(raw)} bytes, shorter than a TDX quote header.", hint=hint
        )
    version, _, tee_type = struct.unpack_from("<HHI", raw, 0)
    if tee_type != TDX_TEE_TYPE:
        raise MeasurementError(f"The quote's tee_type is {tee_type:#x}, not TDX (0x81).", hint=hint)
    if version == 4:
        offset, size = QUOTE_HEADER_SIZE, TD_REPORT_BODY_SIZE
    elif version == 5:
        if len(raw) < QUOTE_HEADER_SIZE + 6:
            raise MeasurementError("The v5 quote has no body descriptor.", hint=hint)
        body_type, size = struct.unpack_from("<HI", raw, QUOTE_HEADER_SIZE)
        if _V5_BODY_TYPES.get(body_type) != size:
            raise MeasurementError(
                f"The v5 quote's body is type {body_type} of {size} bytes, not a TD report.",
                hint=hint,
            )
        offset = QUOTE_HEADER_SIZE + 6
    else:
        raise MeasurementError(
            f"Unsupported TDX quote version {version}.",
            hint="tundravm reads DCAP quote versions 4 and 5.",
        )
    if len(raw) < offset + size:
        raise MeasurementError(
            f"The quote is truncated: {len(raw)} bytes, its report body ends at {offset + size}.",
            hint=hint,
        )

    def field(name: str) -> bytes:
        start, length = _BODY_FIELDS[name]
        return raw[offset + start : offset + start + length]

    rtmrs = tuple(field(f"rtmr{i}").hex() for i in range(4))
    return Quote(
        version=version,
        mrtd=field("mrtd").hex(),
        rtmrs=(rtmrs[0], rtmrs[1], rtmrs[2], rtmrs[3]),
        report_data=field("report_data"),
        mrseam=field("mrseam").hex(),
        mrowner=field("mrowner").hex(),
        xfam=field("xfam").hex(),
        td_attributes=field("td_attributes").hex(),
    )


def report_data_for(user_data: bytes, nonce: bytes) -> bytes:
    """The 64-byte ``report_data`` a tdxs issuer binds: ``SHA-256(user_data || nonce)``, zeros.
    *user_data* is the tagged bytes (:func:`tagged`) the document carries."""
    return hashlib.sha256(user_data + nonce).digest() + bytes(32)


def tagged(caller: str, user_data: bytes) -> bytes:
    """The user data tdxs hands its issuer for *caller*: ``lp(caller) || user_data``, with
    ``lp(x)`` the big-endian uint32 length of *x* followed by *x*."""
    tag = caller.encode()
    return struct.pack(">I", len(tag)) + tag + user_data


def untag(data: bytes) -> tuple[str, bytes] | None:
    """*data*'s caller and the caller's user data; ``None`` for untagged user data."""
    if len(data) < 4:
        return None
    (size,) = struct.unpack(">I", data[:4])
    if not 0 < size <= MAX_CALLER or size > len(data) - 4:
        return None
    try:
        return data[4 : 4 + size].decode(), data[4 + size :]
    except UnicodeDecodeError:
        return None


def _caller(issued: bytes, user_data: bytes, caller: str | None, where: str) -> str:
    """The caller tag the document's *issued* user data carries over *user_data*, which must
    be *caller* when given; ``AttestationError`` for an untagged or another caller's quote."""
    found = untag(issued)
    if found is None:
        raise AttestationError(
            f"Refused: the quote from {where} carries no caller tag, so any service in the "
            "guest could have asked for it.",
            hint="Rebuild the image with this tundravm: its tdxs tags each quote with the "
            "caller, and evidence from an older tdxs is refused.",
        )
    tag, inner = found
    if caller is not None and tag != caller:
        raise AttestationError(
            f"Refused: the quote from {where} was issued to {tag!r}, not {caller!r}: another "
            "service in the guest asked for it.",
            hint="Something in the guest answers for the attested endpoint; attest again, and "
            "read `journalctl -u tdxs` in the guest for who asked.",
        )
    if inner != user_data:
        raise AttestationError(
            f"Refused: the quote from {where} binds other user data than the request's.",
            hint="Attest again.",
        )
    return tag


@dataclass(frozen=True, slots=True)
class RegisterCheck:
    """One register: the quote's value, the policy's accepted values (empty: not in the
    policy), the verdict and the label of the accepted value it matched."""

    name: str
    verdict: RegisterVerdict
    actual: str | None
    expected: tuple[str | Mapping[str, str], ...] = ()
    matched: str | None = None

    @property
    def values(self) -> tuple[str, ...]:
        """The accepted values, without their labels."""
        return tuple(e if isinstance(e, str) else str(e.get("value")) for e in self.expected)

    def to_dict(self) -> dict[str, object]:
        return {
            "actual": self.actual,
            "expected": [e if isinstance(e, str) else dict(e) for e in self.expected],
            "matched": self.matched,
            "verdict": self.verdict,
        }


MODE_EVENT_PREFIX = "tundravm:mode:"
"""What every firewall mode switch's RTMR3 event starts with: ``tundravm:mode:<name>:<s>``,
*s* the seconds of ``CLOCK_BOOTTIME`` the switch happened at."""
PRODUCTION_MODE = "production"


@dataclass(frozen=True, slots=True)
class ModeHistory:
    """The firewall's modes since boot, as the attested endpoint's evidence carries them:
    the switch events (*lines*), whether replaying them from zero gives the quote's RTMR3
    (*replays*), and the modes the policy allows (*allowed*; ``None``: any)."""

    lines: tuple[str, ...]
    replays: bool
    allowed: tuple[str, ...] | None = None

    @property
    def events(self) -> tuple[tuple[str, int], ...]:
        """Each switch as ``(mode, boottime seconds)``; a malformed event as ``(line, -1)``."""
        found: list[tuple[str, int]] = []
        for line in self.lines:
            name, _, at = line.removeprefix(MODE_EVENT_PREFIX).rpartition(":")
            ok = line.startswith(MODE_EVENT_PREFIX) and name and at.isdigit()
            found.append((name, int(at)) if ok else (line, -1))
        return tuple(found)

    @property
    def current(self) -> str:
        return self.events[-1][0] if self.lines else PRODUCTION_MODE

    @property
    def visited(self) -> tuple[str, ...]:
        """Every mode in force since boot, production first."""
        return tuple(dict.fromkeys((PRODUCTION_MODE, *(name for name, _ in self.events))))

    @property
    def refused(self) -> tuple[str, ...]:
        """The modes the instance was in that the policy does not allow."""
        if self.allowed is None:
            return ()
        return tuple(name for name in self.visited if name not in self.allowed)

    @property
    def ok(self) -> bool:
        return self.replays and not self.refused and all(at >= 0 for _, at in self.events)

    def line(self) -> str:
        """``production; 2 switches since boot: maintenance at 412s, production at 530s
        (RTMR3 replays them)``."""
        count = len(self.lines)
        switches = f"{count} switch{'es' if count != 1 else ''} since boot" + (
            ": " + ", ".join(f"{name} at {at}s" for name, at in self.events) if count else ""
        )
        register = "RTMR3 replays them" if self.replays else "RTMR3 does not replay them"
        refused = (
            f"; the policy allows {', '.join(self.allowed or ())} only" if self.refused else ""
        )
        return f"{self.current}; {switches} ({register}){refused}"

    def to_dict(self) -> dict[str, object]:
        return {
            "current": self.current,
            "events": [{"mode": name, "at": at} for name, at in self.events],
            "lines": list(self.lines),
            "replays": self.replays,
            "allowed": None if self.allowed is None else list(self.allowed),
            "refused": list(self.refused),
        }


def replay_rtmr3(lines: Sequence[str]) -> str:
    """RTMR3 after extending each event's SHA-384 from zero, as lower-case hex."""
    value = bytes(48)
    for line in lines:
        value = hashlib.sha384(value + hashlib.sha384(line.encode()).digest()).digest()
    return value.hex()


def mode_history(
    lines: Sequence[str], rtmr3: str | None, allowed: Sequence[str] | None
) -> ModeHistory:
    """The history *lines* stand for, checked against the quote's *rtmr3*."""
    replays = rtmr3 is not None and replay_rtmr3(lines) == rtmr3.lower()
    return ModeHistory(tuple(lines), replays, None if allowed is None else tuple(allowed))


@dataclass(frozen=True, slots=True)
class Attestation:
    """What :func:`attest` found: the nonce and register checks, the validator's say, the verdict.

    ``source`` is ``quote`` when the registers were read from the TDX quote, or
    ``metadata`` for the simulator issuer, whose registers come from its
    ``metadata`` reply. ``signature_status`` is ``valid`` or ``invalid`` when a
    validator judged the document and ``unchecked`` without one.
    :attr:`verdict` is ``trusted`` only when the validator accepted the document,
    the full 64-byte ``report_data`` binds the nonce, every register the policy
    holds matched, and MRTD, RTMR0 (the platform: the scheme's values or the
    policy's ``platform_approval``), RTMR1 and RTMR2 (the image) each matched an
    accepted value. Nothing disagreeing but one of those unchecked is ``partial``;
    a simulator issuer's quote is never trusted.
    """

    issuer: str
    platform: str
    source: Literal["quote", "metadata"]
    quote_version: int | None
    nonce: str
    report_data: str
    expected_report_data: str
    registers: tuple[RegisterCheck, ...]
    validator: str | None = None
    signature_status: SignatureStatus = "unchecked"
    validator_error: str | None = None
    policy: str | None = None
    allow_simulated: bool = False
    accept_partial: bool = False
    """``partial`` passes (:func:`attest`'s *accept_partial*, which no command sets); it is
    still never ``trusted``."""
    document: str = field(default="", repr=False)
    """The tdxs attestation document exactly as the issuer sent it: the hex of its JSON."""
    user_data: str = ""
    """The ``userData`` (hex) the issue request carried; ``report_data`` binds it."""
    metadata: Mapping[str, object] | None = field(default=None, repr=False, hash=False)
    """A simulator issuer's ``metadata`` reply, whose measurements are its registers."""
    validator_reply: Mapping[str, object] | None = field(default=None, repr=False, hash=False)
    """The validator's whole reply envelope; ``None`` without a validator."""
    policy_sha256: str | None = None
    """The sha256 of the policy file (of its sorted JSON for a dict policy)."""
    policy_artifact: Mapping[str, object] | None = field(default=None, hash=False)
    """The policy's ``artifact`` (``path``, ``sha256``): what it measured."""
    policy_scheme: str | None = None
    """The policy's ``scheme`` (``qemu``, ``gcp``, ``azure``, ``portable``)."""
    observed_at: str = ""
    """When the quote was requested: ISO 8601 UTC, to the second."""
    debug: bool = False
    """The quote's TD has the ``DEBUG`` attribute set."""
    production: bool = False
    """Checked for a production build: simulated and debug evidence never pass."""
    guest_mode: str | None = None
    """What the guest's execution gate recorded (``/run/tundravm/mode``: ``tdx`` or
    ``simulated``), read over the session; ``None`` when not read. The guest says it, so it
    can only make evidence ``simulated``, never the reverse."""
    instance_key: str | None = None
    """The guest's instance public key (``/run/tundravm/instance-key.pub``) the attested
    endpoint's quote binds; ``None`` without one (an issuer the operator relays)."""
    certificate: tuple[int, str] | None = None
    """The attested TLS port ``attest --tls`` connected to and the ``sha256:`` fingerprint of
    the certificate it presented, whose key this quote binds; ``None`` when none was checked."""
    modes: ModeHistory | None = None
    """The firewall's modes since boot the evidence carries, replayed against RTMR3; ``None``
    for an image without modes (RTMR3 then stays outside the policy)."""
    caller: str | None = None
    """Whom tdxs issued the quote to, by its tag: ``endpoint`` for the attested endpoint's
    evidence, a service's user name for its own quote."""
    vtpm_pcrs: tuple[RegisterCheck, ...] = ()
    """Verified Azure vTPM PCR4/9/11 checks against ``policy.vtpm_pcrs`` (empty off Azure)."""
    vtpm_valid: bool | None = None
    """Whether the Azure OpenHCL + vTPM quote chain verified (``None`` off Azure)."""
    vtpm_error: str | None = None
    """Why Azure OpenHCL + vTPM verification failed, when :attr:`vtpm_valid` is ``False``."""

    @property
    def _is_azure(self) -> bool:
        return self.policy_scheme == "azure" or self.platform == AZURE_PLATFORM

    @property
    def nonce_matches(self) -> bool:
        """The quote's whole ``report_data`` (or Azure vTPM ``extraData``) binds the nonce."""
        return self.report_data == self.expected_report_data

    @property
    def simulated(self) -> bool:
        """A simulator issuer's evidence, or a guest whose gate found no TDX."""
        return self.platform == SIMULATOR or self.guest_mode == "simulated"

    @property
    def reasons(self) -> tuple[str, ...]:
        """Why the verdict is not positive, in order.

        ``validator-rejected``, ``nonce-mismatch``, ``register-mismatch``, ``simulated``,
        ``debug`` (the TD's ``DEBUG`` attribute), ``platform-unverified`` (MRTD or RTMR0
        unchecked: no approved value), ``image-unverified`` (RTMR1/RTMR2 or Azure vTPM
        PCR4/9/11 unchecked), ``vtpm-unverified`` (Azure HCL + vTPM chain missing or invalid).
        """
        found: list[str] = []
        if self.signature_status == "invalid":
            found.append("validator-rejected")
        if not self.nonce_matches:
            found.append("nonce-mismatch")
        if any(r.verdict == "mismatch" for r in (*self.registers, *self.vtpm_pcrs)):
            found.append("register-mismatch")
        if self.simulated:
            found.append("simulated")
        if self.debug:
            found.append("debug")
        unchecked = {r.name for r in self.registers if r.verdict == "unchecked"}
        if unchecked & set(PLATFORM_REGISTERS):
            found.append("platform-unverified")
        if self._is_azure:
            if not self.simulated and self.vtpm_valid is not True:
                found.append("vtpm-unverified")
            checked_pcrs = {p.name for p in self.vtpm_pcrs if p.verdict != "unchecked"}
            if not checked_pcrs >= set(AZURE_PCRS):
                found.append("image-unverified")
        elif unchecked & set(IMAGE_REGISTERS):
            found.append("image-unverified")
        if self.modes is not None and not self.modes.replays:
            found.append("mode-history-mismatch")
        if self.modes is not None and self.modes.refused:
            found.append("mode-refused")
        return tuple(found)

    @property
    def covered(self) -> bool:
        """Platform (MRTD, RTMR0) and image (RTMR1/RTMR2, or Azure vTPM PCR4/9/11) are each
        checked against an accepted value."""
        checked = {r.name for r in self.registers if r.verdict != "unchecked"}
        platform_ok = checked >= set(PLATFORM_REGISTERS)
        if self._is_azure:
            image_ok = self.vtpm_valid is True and {
                p.name for p in self.vtpm_pcrs if p.verdict == "match"
            } >= set(AZURE_PCRS)
            return platform_ok and image_ok
        return platform_ok and checked >= set(IMAGE_REGISTERS)

    @property
    def verdict(self) -> Verdict:
        vtpm_ok = not self._is_azure or self.simulated or self.vtpm_valid is True
        measured = (
            self.nonce_matches
            and vtpm_ok
            and all(r.verdict != "mismatch" for r in (*self.registers, *self.vtpm_pcrs))
            and (self.modes is None or self.modes.ok)
        )
        if self.signature_status == "invalid":
            return "untrusted"
        if not measured:
            return "untrusted" if self.signature_status == "valid" else "measurements-mismatch"
        if self.simulated:
            return "simulated"
        if self.debug and self.production:
            return "untrusted"
        if not self.covered:
            return "partial"
        return "trusted" if self.signature_status == "valid" else "measurements-match"

    @property
    def trusted(self) -> bool:
        return self.verdict == "trusted"

    @property
    def passed(self) -> bool:
        """``trusted`` or ``measurements-match``; ``simulated`` too with ``allow_simulated``
        unless :attr:`production`, ``partial`` with ``accept_partial``. Debug evidence is
        ``untrusted`` for production, so it never passes there."""
        verdict = self.verdict
        return (
            verdict in ("trusted", "measurements-match")
            or (verdict == "simulated" and self.allow_simulated and not self.production)
            or (verdict == "partial" and self.accept_partial)
        )

    def _vtpm_dict(self) -> dict[str, object] | None:
        if self.vtpm_valid is None and not self.vtpm_pcrs:
            return None
        return {
            "error": self.vtpm_error,
            "pcrs": {p.name: p.to_dict() for p in self.vtpm_pcrs},
            "valid": self.vtpm_valid,
        }

    def to_dict(self) -> dict[str, object]:
        """The JSON form ``attest --json`` prints (sorted keys)."""
        payload: dict[str, object] = {
            "certificate": None
            if self.certificate is None
            else {
                "port": self.certificate[0],
                "fingerprint": self.certificate[1],
                "bound_to_quote": True,
            },
            "caller": self.caller,
            "checks": CHECKS_NOTE,
            "debug": self.debug,
            "guest_mode": self.guest_mode,
            "instance_key": None
            if self.instance_key is None
            else {"public": self.instance_key, "bound_to_quote": True},
            "issuer": self.issuer,
            "modes": None if self.modes is None else self.modes.to_dict(),
            "nonce": {
                "value": self.nonce,
                "report_data": self.report_data,
                "expected_report_data": self.expected_report_data,
                "verdict": "match" if self.nonce_matches else "mismatch",
            },
            "passed": self.passed,
            "platform": self.platform,
            "policy": self.policy,
            "production": self.production,
            "quote_version": self.quote_version,
            "reasons": list(self.reasons),
            "registers": {r.name: r.to_dict() for r in self.registers},
            "signature_status": self.signature_status,
            "simulated": self.simulated,
            "source": self.source,
            "trusted": self.trusted,
            "validator": self.validator,
            "validator_error": self.validator_error,
            "verdict": self.verdict,
        }
        vtpm = self._vtpm_dict()
        if vtpm is not None:
            payload["vtpm"] = vtpm
        return payload

    def record(self) -> dict[str, object]:
        """The ``tundravm.attestation/3`` record :meth:`save` writes (``attest --output``).

        It keeps what a later offline check needs: the ``document`` as received,
        ``user_data``, the ``caller`` tag and ``nonce``, ``report_data`` (``expected``, ``actual``,
        ``verdict``), ``platform``, ``source``, ``quote_version``, the simulator's
        ``metadata`` reply, ``registers``, ``debug``, ``simulated``, what it was checked for
        (``production``, the guest's ``guest_mode``), the ``policy`` (``path``, ``sha256``,
        ``artifact``, ``scheme``), the ``validator`` (``endpoint`` and its whole ``reply``, or
        ``null``), ``signature_status``, ``verdict``, ``reasons``, ``observed_at``,
        the ``tundravm`` version and the ``trust`` note.
        """
        from tundravm import __version__

        rec: dict[str, object] = {
            "schema": ATTESTATION_SCHEMA,
            "tundravm": __version__,
            "observed_at": self.observed_at,
            "trust": TRUST_NOTE,
            "issuer": self.issuer,
            "document": self.document,
            "user_data": self.user_data,
            "caller": self.caller,
            "nonce": self.nonce,
            "report_data": {
                "expected": self.expected_report_data,
                "actual": self.report_data,
                "verdict": "match" if self.nonce_matches else "mismatch",
            },
            "platform": self.platform,
            "source": self.source,
            "quote_version": self.quote_version,
            "metadata": None if self.metadata is None else dict(self.metadata),
            "registers": {r.name: r.to_dict() for r in self.registers},
            "debug": self.debug,
            "simulated": self.simulated,
            "production": self.production,
            "guest_mode": self.guest_mode,
            "policy": {
                "path": self.policy,
                "sha256": self.policy_sha256,
                "artifact": None if self.policy_artifact is None else dict(self.policy_artifact),
                "scheme": self.policy_scheme,
            },
            "validator": None
            if self.validator is None
            else {
                "endpoint": self.validator,
                "reply": None if self.validator_reply is None else dict(self.validator_reply),
            },
            "signature_status": self.signature_status,
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "modes": None if self.modes is None else self.modes.to_dict(),
        }
        vtpm = self._vtpm_dict()
        if vtpm is not None:
            rec["vtpm"] = vtpm
        return rec

    def save(self, path: str | Path) -> Path:
        """Write :meth:`record` to *path* as sorted, indented JSON (parents created)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.record(), indent=2, sort_keys=True) + "\n", "utf-8")
        return target


def attest(
    issuer: str,
    policy: str | Path | Mapping[str, object],
    *,
    validator: str | None = None,
    nonce: str | bytes | None = None,
    user_data: bytes = b"",
    allow_simulated: bool = False,
    accept_partial: bool = False,
    production: bool = False,
    guest_mode: str | None = None,
    caller: str | None = None,
    transport: Transport | None = None,
    validator_transport: Transport | None = None,
    clock: Callable[[], datetime] | None = None,
) -> Attestation:
    """Request a quote from the tdxs issuer at *issuer*, check it against *policy*.

    *issuer* and *validator* are ``unix:PATH`` (or a path) or
    ``tcp://HOST:PORT``; both speak tdxs's JSON lines. *policy* is a file
    ``measure --export-policy`` wrote, or its dict; a placeholder policy is
    refused. *nonce* (hex or bytes; default 32 random bytes) must come back in
    the quote's full 64-byte ``report_data``, with *user_data* (the attested endpoint's
    binding) under the caller tag tdxs gave the quote: ``report_data`` is
    ``SHA-256(lp(caller) || user_data || nonce)``. With *caller* the tag must be that one
    (``endpoint`` for the endpoint's evidence); without, any tag passes and is recorded; an
    untagged document is refused (``AttestationError``). With *validator* the
    document and
    nonce go to that tdxs validator, whose answer decides authenticity
    (``trusted``/``untrusted``); without it the verdict is
    ``measurements-match`` or ``measurements-mismatch``. Either needs MRTD, RTMR0,
    RTMR1 and RTMR2 each checked: a policy that cannot predict the platform registers
    (qemu, portable) needs its ``platform_approval``, else the verdict is ``partial``
    (*accept_partial* lets it pass). An azure policy's image measurements are vTPM PCRs:
    the document's OpenHCL report and vTPM quote are verified against the TDX quote and
    the PCRs against ``vtpm_pcrs``. A simulator issuer's quote is checked
    for its structure only (its tag under :data:`SIMULATOR_KEY`), its registers are the
    simulator's constants and are not compared, and its verdict is ``simulated`` at best;
    *allow_simulated* lets it pass. *production* checks for a production build: simulated
    evidence never passes, and a quote of a TD with the ``DEBUG`` attribute is
    ``untrusted``. *guest_mode* is what the guest's execution gate
    recorded; ``simulated`` makes the evidence simulated.
    *transport* and *validator_transport* replace the network and *clock* the wall
    clock ``observed_at`` reads (tests; ``SOURCE_DATE_EPOCH`` is not honoured, since a
    pinned clock would make every record look fresh). Raises
    ``AttestationError`` when the issuer or validator cannot be reached or
    fails, ``MeasurementError`` for a reply that is not a TDX attestation.
    """
    data = read_policy(policy)
    policy_bytes = _canonical(policy) if isinstance(policy, Mapping) else Path(policy).read_bytes()
    if is_placeholder(data):
        raise MeasurementError(
            "Refusing to attest against a placeholder policy.",
            hint="Take the policy from a real build: a record's `policy` in its "
            "measurements.json (`tundravm build` with a real backend).",
            context={"policy": "dict" if isinstance(policy, Mapping) else str(policy)},
        )
    scheme = str(data.get("scheme"))
    expected = approved_registers(data)
    expected_pcrs = azure_pcrs(data) if scheme == "azure" else {}
    challenge = _nonce_bytes(nonce)
    observed = (clock or _now)().astimezone(UTC).strftime(TIME_FORMAT)
    send = transport if transport is not None else connect(issuer)
    reply = _call(send, issuer, "issue", {"userData": user_data.hex(), "nonce": challenge.hex()})
    encoded = str(reply.get("document") or "")
    document = _document(encoded, issuer)
    platform = str(document.get("platform") or "")
    raw = _b64(document.get("raw_quote"), "raw_quote")
    found = _caller(_b64(document.get("user_data"), "user_data"), user_data, caller, issuer)
    wanted = report_data_for(tagged(found, user_data), challenge)
    meta: Mapping[str, object] | None = None
    if platform == SIMULATOR:
        meta = _call(send, issuer, "metadata", {})
    source, version, actual, bound, debug = _measured(platform, raw, meta, issuer)
    vtpm_valid, vtpm_error, vtpm_checks, bound = _check_azure_vtpm(
        platform, scheme, bound, document, wanted[:32], expected_pcrs
    )
    status: SignatureStatus = "unchecked"
    rejection = None
    answer: Mapping[str, object] | None = None
    if validator is not None:
        judge = validator_transport if validator_transport is not None else connect(validator)
        status, rejection, answer = _validate(judge, validator, encoded, challenge)
    checks = _checks({} if platform == SIMULATOR else expected, actual)
    artifact = data.get("artifact")
    return Attestation(
        issuer=issuer,
        platform=platform or "unknown",
        source=source,
        quote_version=version,
        nonce=challenge.hex(),
        report_data=bound.hex(),
        expected_report_data=wanted.hex(),
        registers=checks,
        validator=validator,
        signature_status=status,
        validator_error=rejection,
        policy=None if isinstance(policy, Mapping) else str(policy),
        allow_simulated=allow_simulated,
        accept_partial=accept_partial,
        document=encoded,
        user_data=user_data.hex(),
        metadata=None if meta is None else dict(meta),
        validator_reply=answer,
        policy_sha256=hashlib.sha256(policy_bytes).hexdigest(),
        policy_artifact=dict(artifact) if isinstance(artifact, Mapping) else None,
        policy_scheme=scheme,
        observed_at=observed,
        debug=debug,
        production=production,
        guest_mode=guest_mode,
        caller=found,
        vtpm_pcrs=vtpm_checks,
        vtpm_valid=vtpm_valid,
        vtpm_error=vtpm_error,
    )


def _now() -> datetime:
    return datetime.now(UTC)


def _canonical(policy: Mapping[str, object]) -> bytes:
    """A dict policy as ``measure --export-policy`` writes it: sorted, indented JSON."""
    return (json.dumps(dict(policy), indent=2, sort_keys=True) + "\n").encode()


def _measured(
    platform: str, raw: bytes, meta: Mapping[str, object] | None, endpoint: str
) -> tuple[Literal["quote", "metadata"], int | None, dict[str, str], bytes, bool]:
    """Where the registers come from, the quote version, the registers, the bound
    ``report_data`` and the ``DEBUG`` attribute: the TDX quote's, or a simulator's
    ``metadata`` and first 32 bytes (no attributes)."""
    if platform == SIMULATOR:
        # The simulator binds only the 32-byte hash; its padding is implicit.
        tag = hmac.new(SIMULATOR_KEY, raw[:32], hashlib.sha256).digest()
        if len(raw) != 64 or not hmac.compare_digest(raw[32:], tag):
            raise MeasurementError(
                f"The simulated quote from {endpoint} is malformed: its tag does not verify.",
                hint="A simulator quote is the report data's 32 bytes and their HMAC tag.",
            )
        registers = _metadata_registers(meta or {}, endpoint)
        return "metadata", None, registers, raw[:32] + bytes(32), False
    quote = parse_quote(raw)
    return "quote", quote.version, quote.registers(), quote.report_data, quote.debug


_VALIDATOR_BROKEN = ("transport error", "not configured", "not initialized")
"""tdxs ``error`` replies that say the validator could not judge, rather than that it rejected."""


def _validate(
    send: Transport, endpoint: str, document: str, nonce: bytes
) -> tuple[SignatureStatus, str | None, dict[str, object]]:
    """``("valid", None, reply)`` or ``("invalid", why, reply)``; ``AttestationError`` when it
    cannot judge."""
    hint = (
        "Point --validator at a tdxs validator socket (tdxs with a validator configured), "
        "e.g. tcp://127.0.0.1:7001 on the verifying host."
    )
    reply = dict(send({"method": "validate", "data": {"document": document, "nonce": nonce.hex()}}))
    error = reply.get("error")
    if error and any(marker in str(error) for marker in _VALIDATOR_BROKEN):
        raise AttestationError(
            f"The tdxs validator at {endpoint} could not judge the document: {error}",
            hint=hint,
            context={"validator": endpoint},
        )
    judged = _judgement(reply)
    if judged is None:
        raise AttestationError(
            f"The validate reply from {endpoint} has no data.valid flag.",
            hint=hint,
            context={"validator": endpoint},
        )
    return judged[0], judged[1], reply


def _judgement(reply: Mapping[str, object]) -> tuple[SignatureStatus, str | None] | None:
    """What a validate *reply* says: ``valid``, ``invalid`` and why, or ``None`` (no verdict)."""
    error = reply.get("error")
    if error:
        return "invalid", str(error)
    payload = reply.get("data")
    if not isinstance(payload, Mapping) or not isinstance(payload.get("valid"), bool):
        return None
    if payload["valid"]:
        return "valid", None
    return "invalid", "the validator answered valid=false"


def _checks(expected: Mapping[str, object], actual: Mapping[str, str]) -> tuple[RegisterCheck, ...]:
    """Each register of :data:`REGISTERS` against the policy's accepted values."""
    found = match_registers(expected, actual)
    checks = []
    for name in REGISTERS:
        verdict, hit = found[name]
        entries = expected.get(name)
        accepted_entries = tuple(entries) if isinstance(entries, list) else ()
        label = None if hit is None else hit.describe()
        checks.append(
            RegisterCheck(
                name, cast(RegisterVerdict, verdict), actual.get(name), accepted_entries, label
            )
        )
    return tuple(checks)


def _extra_json(document: Mapping[str, object]) -> Mapping[str, object] | None:
    raw = _b64(document.get("extra"), "extra")
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    return parsed if isinstance(parsed, Mapping) else None


def _pcr_checks(
    expected: Mapping[str, str], actual: Mapping[str, str]
) -> tuple[RegisterCheck, ...]:
    checks: list[RegisterCheck] = []
    for name in AZURE_PCRS:
        want = expected.get(name)
        got = actual.get(name)
        if not want:
            checks.append(RegisterCheck(name, "unchecked", got, ()))
        else:
            verdict: RegisterVerdict = "match" if got == want else "mismatch"
            checks.append(RegisterCheck(name, verdict, got, (want,)))
    return tuple(checks)


def _check_azure_vtpm(
    platform: str,
    scheme: str | None,
    tdx_report_data: bytes,
    document: Mapping[str, object],
    wanted_qualifying: bytes,
    expected_pcrs: Mapping[str, str],
) -> tuple[bool | None, str | None, tuple[RegisterCheck, ...], bytes]:
    if platform == SIMULATOR or (platform != AZURE_PLATFORM and scheme != "azure"):
        return None, None, (), tdx_report_data
    res = verify_azure_vtpm(tdx_report_data, _extra_json(document), wanted_qualifying)
    checks = _pcr_checks(expected_pcrs, res.pcrs if res.valid else {})
    if res.extra_data is not None and len(res.extra_data) == 32:
        bound = res.extra_data + bytes(32)
    else:
        bound = tdx_report_data
    return res.valid, res.error, checks, bound


def _stored_expected(value: object) -> list[object] | None:
    """A record's stored ``expected``: the accepted entries (a lone string is one)."""
    if isinstance(value, str):
        return [value]
    return list(value) if isinstance(value, list) and value else None


def _nonce_bytes(nonce: str | bytes | None) -> bytes:
    if nonce is None:
        return secrets.token_bytes(32)
    if isinstance(nonce, bytes):
        value = nonce
    else:
        text = nonce.strip().lower().removeprefix("0x")
        try:
            value = bytes.fromhex(text)
        except ValueError:
            value = b""
    if not value:
        raise ValidationError(
            f"Nonce {nonce!r} is not a non-empty hex string.",
            hint="Pass --nonce as hex (e.g. 32 random bytes: `openssl rand -hex 32`), "
            "or omit it for a random one.",
        )
    return value


def _call(
    send: Transport, endpoint: str, method: str, data: Mapping[str, object]
) -> Mapping[str, object]:
    reply = send({"method": method, "data": dict(data)})
    error = reply.get("error")
    if error:
        raise AttestationError(
            f"The tdxs issuer at {endpoint} failed the {method} request: {error}",
            hint="Check `journalctl -u tdxs` in the image; the issuer needs /dev/tdx_guest "
            "(or configfs-tsm) inside a TD.",
            context={"endpoint": endpoint, "method": method},
        )
    payload = reply.get("data")
    if not isinstance(payload, Mapping):
        raise MeasurementError(
            f"The tdxs reply to {method} from {endpoint} has no data object.",
            hint="Point --issuer at a tdxs issuer (the image's /var/tdxs.sock).",
            context={"endpoint": endpoint},
        )
    return payload


def _document(encoded: str, endpoint: str) -> Mapping[str, object]:
    hint = "Point --issuer at a tdxs issuer (the image's /var/tdxs.sock)."
    try:
        document = json.loads(bytes.fromhex(encoded))
    except (ValueError, TypeError) as exc:
        raise MeasurementError(
            f"The issue reply from {endpoint} does not hold a hex-encoded attestation document.",
            hint=hint,
            context={"endpoint": endpoint},
        ) from exc
    if not isinstance(document, dict):
        raise MeasurementError(
            f"The attestation document from {endpoint} is not a JSON object.", hint=hint
        )
    return document


def _b64(value: object, name: str) -> bytes:
    if value is None:
        return b""
    try:
        return base64.b64decode(str(value), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise MeasurementError(
            f"The attestation document's {name} is not base64.",
            hint="Point --issuer at a tdxs issuer (the image's /var/tdxs.sock).",
        ) from exc


def _metadata_registers(meta: Mapping[str, object], endpoint: str) -> dict[str, str]:
    measurements = meta.get("metadata")
    if not isinstance(measurements, Mapping):
        raise MeasurementError(
            f"The metadata reply from {endpoint} carries no measurements.",
            hint="Point --issuer at a tdxs issuer (the image's /var/tdxs.sock).",
        )
    return {
        name: str(measurements[name.lower()]).lower().removeprefix("0x")
        for name in REGISTERS
        if measurements.get(name.lower())
    }


# ── records ──────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class AttestationRecord:
    """A ``tundravm.attestation/3`` record, re-derived offline by :func:`read_attestation`.

    ``attestation`` is rebuilt from the record's ``document`` (the quote parsed again),
    its nonce and user data, the registers it was checked against (the given policy's
    when that policy is the one the record names) and the recorded validator reply.
    ``inconsistencies`` lists each stored field that disagrees with what those give;
    ``policy_matches`` says whether a given policy's sha256 is the record's (``None``:
    no policy given). ``sha256`` is the record's own.
    """

    record: Mapping[str, Any] = field(repr=False)
    attestation: Attestation
    inconsistencies: tuple[str, ...] = ()
    policy_matches: bool | None = None
    sha256: str = ""

    @property
    def consistent(self) -> bool:
        """No stored field disagrees with what the document re-derives."""
        return not self.inconsistencies

    @property
    def verdict(self) -> Verdict:
        """The verdict re-derived from the document (not the one the record states)."""
        return self.attestation.verdict

    @property
    def observed_at(self) -> str:
        return self.attestation.observed_at

    @property
    def policy_sha256(self) -> str | None:
        return self.attestation.policy_sha256

    @property
    def artifact_sha256(self) -> str | None:
        """The sha256 of the artifact the record's policy measured: what it attests."""
        sha = (self.attestation.policy_artifact or {}).get("sha256")
        return sha if isinstance(sha, str) and sha else None


_RECORD_HINT = "Write the record with `tundravm attest --output FILE` (Attestation.save)."


def read_attestation(
    source: str | Path | bytes | Mapping[str, Any],
    *,
    policy: str | Path | bytes | Mapping[str, object] | None = None,
) -> AttestationRecord:
    """Read the ``tundravm.attestation/3`` record *source* (a path, its bytes or its dict)
    and re-derive it offline.

    The document is decoded and its quote parsed again (:func:`parse_quote`; a
    simulator's registers come from the recorded ``metadata`` reply), the nonce binding
    is recomputed from the recorded nonce and user data, every register is compared
    again with the expected value and the signature status is read from the recorded
    validator reply; the verdict follows from those. With *policy* (a policy file, its
    bytes or its dict) whose sha256 is the one the record names, its registers and
    ``artifact`` replace the stored ones, so a stored expectation edited to match is
    caught. Each stored field that disagrees is an inconsistency
    (:attr:`AttestationRecord.inconsistencies`).

    This proves what the quote measured and that it binds the nonce. It cannot prove
    the quote genuine: the signature, certificate chain and collateral are only as
    trusted as the recorded validator reply, which the record's producer asserts.
    ``ValidationError`` when *source* is not a readable record or its document is not
    an attestation document.
    """
    where, data, raw_bytes = _load_record(source)
    if data.get("schema") != ATTESTATION_SCHEMA:
        why = {
            "tundravm.attestation/1": " (its trusted verdict did not require the platform "
            "approved).",
            "tundravm.attestation/2": " (its quote carries no caller tag: any service in the "
            "guest could have asked for it).",
        }.get(str(data.get("schema")))
        raise ValidationError(
            f"{where} has schema {data.get('schema')!r}, not {ATTESTATION_SCHEMA}{why or '.'}",
            hint=("Attest again with this tundravm. " if why else "") + _RECORD_HINT,
        )
    encoded = str(data.get("document") or "")
    meta = data.get("metadata")
    try:
        document = _document(encoded, where)
        raw = _b64(document.get("raw_quote"), "raw_quote")
        platform = str(document.get("platform") or "")
        meta_map = meta if isinstance(meta, Mapping) else None
        source_kind, version, actual, bound, debug = _measured(platform, raw, meta_map, where)
        issued = untag(_b64(document.get("user_data"), "user_data"))
    except MeasurementError as exc:
        raise ValidationError(
            f"{where}: its document is not an attestation document: "
            f"{exc.args[0] if exc.args else exc}",
            hint=_RECORD_HINT,
        ) from exc
    if issued is None:
        raise ValidationError(
            f"{where}: its document's user data carries no caller tag.", hint=_RECORD_HINT
        )
    nonce = _record_hex(data, "nonce", where)
    user_data = _record_hex(data, "user_data", where)
    stored_policy = data.get("policy") if isinstance(data.get("policy"), Mapping) else {}
    assert isinstance(stored_policy, Mapping)
    stored_registers = data.get("registers") if isinstance(data.get("registers"), Mapping) else {}
    assert isinstance(stored_registers, Mapping)
    expected: dict[str, object] = {
        name: _stored_expected((stored_registers.get(name) or {}).get("expected"))
        for name in REGISTERS
        if isinstance(stored_registers.get(name), Mapping)
    }
    stored_vtpm = data.get("vtpm")
    raw_pcrs = stored_vtpm.get("pcrs") if isinstance(stored_vtpm, Mapping) else None
    stored_pcrs: Mapping[str, Any] = raw_pcrs if isinstance(raw_pcrs, Mapping) else {}
    expected_pcrs: dict[str, str] = {}
    for name in AZURE_PCRS:
        entry = stored_pcrs.get(name)
        if isinstance(entry, Mapping):
            vals = _stored_expected(entry.get("expected"))
            if vals:
                expected_pcrs[name] = str(vals[0]).lower()
    artifact = stored_policy.get("artifact")
    scheme = stored_policy.get("scheme")
    matches: bool | None = None
    if policy is not None:
        given, given_bytes = _given_policy(policy)
        matches = hashlib.sha256(given_bytes).hexdigest() == stored_policy.get("sha256")
        if matches:
            expected = dict(approved_registers(given))
            expected_pcrs = azure_pcrs(given) if given.get("scheme") == "azure" else {}
            artifact = given.get("artifact")
            scheme = given.get("scheme")
    scheme_str = None if scheme is None else str(scheme)
    wanted_rd = report_data_for(tagged(issued[0], bytes.fromhex(user_data)), bytes.fromhex(nonce))
    vtpm_valid, vtpm_error, vtpm_checks, bound = _check_azure_vtpm(
        platform, scheme_str, bound, document, wanted_rd[:32], expected_pcrs
    )
    status, why, endpoint, reply, problems = _recorded_judgement(data.get("validator"))
    checks = _checks({} if platform == SIMULATOR else expected, actual)
    derived = Attestation(
        issuer=str(data.get("issuer") or ""),
        platform=platform or "unknown",
        source=source_kind,
        quote_version=version,
        nonce=nonce,
        report_data=bound.hex(),
        expected_report_data=wanted_rd.hex(),
        registers=checks,
        validator=endpoint,
        signature_status=status,
        validator_error=why,
        policy=None if stored_policy.get("path") is None else str(stored_policy.get("path")),
        document=encoded,
        user_data=user_data,
        metadata=dict(meta) if isinstance(meta, Mapping) else None,
        validator_reply=reply,
        policy_sha256=None
        if stored_policy.get("sha256") is None
        else str(stored_policy.get("sha256")),
        policy_artifact=dict(artifact) if isinstance(artifact, Mapping) else None,
        policy_scheme=scheme_str,
        observed_at=str(data.get("observed_at") or ""),
        debug=debug,
        production=data.get("production") is True,
        guest_mode=_recorded_mode(data.get("guest_mode")),
        caller=issued[0],
        vtpm_pcrs=vtpm_checks,
        vtpm_valid=vtpm_valid,
        vtpm_error=vtpm_error,
    )
    problems.extend(_disagreements(data, derived.record()))
    if parse_time(derived.observed_at) is None:
        problems.append(f"observed_at: {derived.observed_at!r} is not an ISO 8601 UTC time")
    return AttestationRecord(
        record=data,
        attestation=derived,
        inconsistencies=tuple(problems),
        policy_matches=matches,
        sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


def parse_time(text: str) -> datetime | None:
    """*text* (``observed_at``, ``created``: ``YYYY-MM-DDTHH:MM:SSZ``) as a UTC time, or
    ``None`` when it is not one."""
    try:
        return datetime.strptime(text, TIME_FORMAT).replace(tzinfo=UTC)
    except (TypeError, ValueError):
        return None


def _load_record(
    source: str | Path | bytes | Mapping[str, Any],
) -> tuple[str, dict[str, Any], bytes]:
    """Where the record came from, its parsed JSON and its bytes."""
    where = "the attestation record"
    if isinstance(source, Mapping):
        return where, dict(source), _canonical(source)
    if isinstance(source, bytes):
        raw = source
    else:
        where = str(source)
        try:
            raw = Path(source).read_bytes()
        except OSError as exc:
            raise ValidationError(
                f"Cannot read attestation record {source}: {exc.strerror or exc}.",
                hint=_RECORD_HINT,
            ) from exc
    try:
        data: object = json.loads(raw)
    except ValueError as exc:
        raise ValidationError(f"{where} is not JSON.", hint=_RECORD_HINT) from exc
    if not isinstance(data, dict):
        raise ValidationError(f"{where} is not a JSON object.", hint=_RECORD_HINT)
    return where, data, raw


def _record_hex(data: Mapping[str, Any], key: str, where: str) -> str:
    text = str(data.get(key) if data.get(key) is not None else "").lower()
    try:
        bytes.fromhex(text)
    except ValueError as exc:
        raise ValidationError(f"{where}: {key} is not hex.", hint=_RECORD_HINT) from exc
    return text


def _given_policy(
    policy: str | Path | bytes | Mapping[str, object],
) -> tuple[dict[str, object], bytes]:
    """The policy to re-check against, read and checked, and the bytes its sha256 covers."""
    if isinstance(policy, Mapping):
        return read_policy(policy), _canonical(policy)
    raw = policy if isinstance(policy, bytes) else Path(policy).read_bytes()
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise ValidationError(
            "The policy to re-check the attestation against is not JSON.",
            hint="Pass the policy the attestation was checked against (a measurements.json "
            "record).",
        ) from exc
    return read_policy(parsed if isinstance(parsed, dict) else {}), raw


def _recorded_judgement(
    validator: object,
) -> tuple[SignatureStatus, str | None, str | None, dict[str, object] | None, list[str]]:
    """The signature status the recorded *validator* entry gives, why it is invalid, the
    endpoint, the reply and what is wrong with the entry."""
    if validator is None:
        return "unchecked", None, None, None, []
    if not isinstance(validator, Mapping):
        return "unchecked", None, None, None, ["validator: not an object"]
    endpoint = validator.get("endpoint")
    reply = validator.get("reply")
    shown = None if endpoint is None else str(endpoint)
    if not isinstance(reply, Mapping):
        return "unchecked", None, shown, None, ["validator.reply: the validator's reply is missing"]
    judged = _judgement(reply)
    if judged is None:
        return "unchecked", None, shown, dict(reply), ["validator.reply: it holds no verdict"]
    return judged[0], judged[1], shown, dict(reply), []


_COMPARED = ("platform", "source", "quote_version", "signature_status", "verdict", "reasons")
_COMPARED_WHEN_RECORDED = ("debug", "simulated")
"""Fields a record written before they existed lacks; compared when it holds them."""


def _recorded_mode(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _disagreements(stored: Mapping[str, Any], derived: Mapping[str, Any]) -> list[str]:
    """``field: the record says X, re-derived Y`` for each stored field that disagrees."""
    found: list[str] = []

    def compare(name: str, said: object, got: object) -> None:
        if said != got:
            found.append(f"{name}: the record says {_brief(said)}, re-derived {_brief(got)}")

    said_bound = stored.get("report_data") if isinstance(stored.get("report_data"), Mapping) else {}
    assert isinstance(said_bound, Mapping)
    for key in ("expected", "actual", "verdict"):
        got = derived["report_data"][key]
        compare(f"report_data.{key}", said_bound.get(key), got)
    for key in _COMPARED:
        compare(key, stored.get(key), derived[key])
    for key in _COMPARED_WHEN_RECORDED:
        if key in stored:
            compare(key, stored.get(key), derived[key])
    said_registers = stored.get("registers") if isinstance(stored.get("registers"), Mapping) else {}
    assert isinstance(said_registers, Mapping)
    got_registers = derived["registers"]
    assert isinstance(got_registers, Mapping)
    for name in REGISTERS:
        said = said_registers.get(name) if isinstance(said_registers.get(name), Mapping) else {}
        assert isinstance(said, Mapping)
        for key in ("actual", "expected", "verdict"):
            compare(f"registers.{name}.{key}", said.get(key), got_registers[name][key])
    said_policy = stored.get("policy") if isinstance(stored.get("policy"), Mapping) else {}
    assert isinstance(said_policy, Mapping)
    got_policy = derived["policy"]
    assert isinstance(got_policy, Mapping)
    compare("policy.artifact", said_policy.get("artifact"), got_policy["artifact"])
    compare("policy.scheme", said_policy.get("scheme"), got_policy["scheme"])
    if "vtpm" in stored or "vtpm" in derived:
        said_vtpm = stored.get("vtpm") if isinstance(stored.get("vtpm"), Mapping) else {}
        got_vtpm = derived.get("vtpm") if isinstance(derived.get("vtpm"), Mapping) else {}
        assert isinstance(said_vtpm, Mapping) and isinstance(got_vtpm, Mapping)
        compare("vtpm.valid", said_vtpm.get("valid"), got_vtpm.get("valid"))
        said_pcrs = said_vtpm.get("pcrs") if isinstance(said_vtpm.get("pcrs"), Mapping) else {}
        got_pcrs = got_vtpm.get("pcrs") if isinstance(got_vtpm.get("pcrs"), Mapping) else {}
        assert isinstance(said_pcrs, Mapping) and isinstance(got_pcrs, Mapping)
        for name in AZURE_PCRS:
            said_p = said_pcrs.get(name) if isinstance(said_pcrs.get(name), Mapping) else {}
            got_p = got_pcrs.get(name) if isinstance(got_pcrs.get(name), Mapping) else {}
            assert isinstance(said_p, Mapping) and isinstance(got_p, Mapping)
            for key in ("actual", "expected", "verdict"):
                compare(f"vtpm.pcrs.{name}.{key}", said_p.get(key), got_p.get(key))
    return found


def _brief(value: object) -> str:
    text = json.dumps(value, sort_keys=True)
    return text if len(text) <= 40 else f"{text[:37]}..."


# ── transports ───────────────────────────────────────────────────────────


def connect(endpoint: str, *, timeout: float = TIMEOUT_S) -> Transport:
    """The transport for *endpoint*: tdxs's JSON lines over a unix socket or tcp."""
    if endpoint.startswith(("http://", "https://")):
        raise ValidationError(
            f"Endpoint {endpoint!r} is http, which tdxs does not serve.",
            hint="tdxs serves a unix socket or tcp; forward it with "
            "ssh -L ./tdxs.sock:/var/tdxs.sock and pass --issuer unix:./tdxs.sock.",
            context={"endpoint": endpoint},
        )
    if endpoint.startswith("tcp://"):
        host, sep, port = endpoint.removeprefix("tcp://").rstrip("/").rpartition(":")
        if not sep or not host or not port.isdigit():
            raise ValidationError(
                f"Endpoint {endpoint!r} is not tcp://HOST:PORT.",
                hint="For example tcp://127.0.0.1:7000.",
            )
        address = (host.strip("[]"), int(port))
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        return _stream(endpoint, family, address, timeout=timeout)
    path = endpoint.removeprefix("unix:")
    if path.startswith("//"):
        path = path[2:]
    if path == endpoint and "://" in endpoint:
        raise ValidationError(
            f"Unsupported endpoint {endpoint!r}.",
            hint="Use unix:PATH (or a path) or tcp://HOST:PORT.",
        )
    return _stream(endpoint, socket.AF_UNIX, path, timeout=timeout)


def _unreachable(endpoint: str, exc: OSError) -> AttestationError:
    reason = exc.strerror or exc
    return AttestationError(
        f"Cannot reach the tdxs endpoint at {endpoint}: {reason}.",
        hint="Check the VM is running and the socket is forwarded to this host, e.g. "
        "`ssh -p 2222 -N -L ./tdxs.sock:/var/tdxs.sock root@localhost` "
        "and --issuer unix:./tdxs.sock (a validator socket likewise for --validator).",
        context={"endpoint": endpoint},
    )


def _decode(endpoint: str, body: bytes) -> Mapping[str, object]:
    try:
        reply = json.loads(body)
    except ValueError as exc:
        raise MeasurementError(
            f"The reply from {endpoint} is not JSON.",
            hint="Point --issuer at a tdxs issuer (the image's /var/tdxs.sock) and "
            "--validator at a tdxs validator.",
            context={"endpoint": endpoint},
        ) from exc
    if not isinstance(reply, dict):
        raise MeasurementError(
            f"The reply from {endpoint} is not a JSON object.",
            hint="Point --issuer at a tdxs issuer (the image's /var/tdxs.sock) and "
            "--validator at a tdxs validator.",
        )
    return reply


def _stream(
    endpoint: str, family: int, address: str | tuple[str, int], *, timeout: float = TIMEOUT_S
) -> Transport:
    """tdxs's own protocol: one JSON request line, one JSON reply line, per connection."""

    def send(request: Mapping[str, object]) -> Mapping[str, object]:
        line = json.dumps(request).encode() + b"\n"
        buffer = b""
        try:
            with socket.socket(family, socket.SOCK_STREAM) as conn:
                conn.settimeout(timeout)
                conn.connect(address)
                conn.sendall(line)
                while b"\n" not in buffer:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buffer += chunk
        except OSError as exc:
            raise _unreachable(endpoint, exc) from exc
        return _decode(endpoint, buffer.split(b"\n", 1)[0])

    return send


# ── rendering ────────────────────────────────────────────────────────────


def _signature_line(result: Attestation) -> str:
    if result.validator is None:
        return "signature unchecked (no --validator)"
    if result.signature_status == "valid":
        return f"signature valid ({result.validator})"
    return f"signature invalid ({result.validator}): {result.validator_error}"


INSTANCE_KEY_NOTE = "bound to the quote"
"""What ``attest`` says beside the instance public key: the endpoint's binding holds it."""
CERTIFICATE_NOTE = "key bound to the quote"
"""What ``attest --tls`` says beside the certificate's fingerprint: the binding holds its key."""


def render_attestation(result: Attestation, fmt: str) -> str:
    """*result* as ``text`` (one line per register) or ``json``."""
    if fmt == "json":
        return json.dumps(result.to_dict(), indent=2, sort_keys=True)
    nonce = "match" if result.nonce_matches else "mismatch"
    where = f"quote v{result.quote_version}" if result.source == "quote" else "issuer metadata"
    reasons = ", ".join(result.reasons)
    lines = [
        f"attestation {result.issuer} ({result.platform}, {where})",
        f"policy: {result.policy or '(dict)'}",
        _signature_line(result),
        f"nonce  {nonce:<9}  {result.nonce}",
    ]
    if result.caller is not None:
        lines.append(f"caller {result.caller}  (whom tdxs issued the quote to)")
    if not result.nonce_matches:
        lines.append(f"{'':<6} {'quote':<9}  {result.report_data}")
        lines.append(f"{'':<6} {'expected':<9}  {result.expected_report_data}")
    for check in (*result.registers, *result.vtpm_pcrs):
        via = f"  ({check.matched})" if check.matched else ""
        lines.append(f"{check.name:<6} {check.verdict:<9}  {check.actual or '-'}{via}")
        if check.verdict == "mismatch":
            accepted_values = check.values
            shown = (
                accepted_values[0]
                if len(accepted_values) == 1
                else (f"one of {len(accepted_values)} accepted values")
            )
            lines.append(f"{'':<6} {'policy':<9}  {shown}")
    if result.vtpm_valid is True:
        lines.append("vtpm   verified   Azure OpenHCL + HCLAkPub TPM quote")
    elif result.vtpm_valid is False:
        lines.append(f"vtpm   invalid    {result.vtpm_error or 'verification failed'}")
    if result.instance_key is not None:
        lines.append(f"instance key  {result.instance_key}  ({INSTANCE_KEY_NOTE})")
    if result.certificate is not None:
        port, fingerprint = result.certificate
        lines.append(f"certificate   :{port}  {fingerprint}  ({CERTIFICATE_NOTE})")
    if result.modes is not None:
        lines.append(f"modes  {result.modes.line()}")
    if result.validator is None:
        lines.append(f"note: {CHECKS_NOTE}")
    if result.verdict == "partial":
        lines.append(f"note: {PARTIAL_NOTE}")
    if result.verdict == "simulated":
        lines.append(f"note: {SIMULATED_NOTE}")
    if reasons:
        lines.append(f"reasons: {reasons}")
    lines.append(f"verdict: {result.verdict}")
    return "\n".join(lines)


__all__ = [
    "ATTESTATION_SCHEMA",
    "CHECKS_NOTE",
    "REGISTERS",
    "ENDPOINT_CALLER",
    "SIMULATOR_KEY",
    "TRUST_NOTE",
    "VERDICTS",
    "Attestation",
    "AttestationRecord",
    "ModeHistory",
    "Quote",
    "RegisterCheck",
    "SignatureStatus",
    "Transport",
    "Verdict",
    "attest",
    "connect",
    "mode_history",
    "parse_quote",
    "parse_time",
    "read_attestation",
    "render_attestation",
    "report_data_for",
    "tagged",
    "untag",
]
