"""Delivered secrets: :class:`Secret` requirements and the :class:`BrokerKey` that may
release them; :class:`GeneratedKey` values the image generates at boot instead.

A secret is a requirement of the image, never a value in it: the value arrives at run
time in ``/run/tundravm/credentials/<name>`` and a service reads it as a systemd
credential. Plan section 6.3 is the contract: the attested endpoint writes the file on a
TLS session whose key a fresh quote bound, and its config records the requirement in the
image.
"""

from __future__ import annotations

import re
from dataclasses import KW_ONLY, dataclass
from typing import Literal

from tundravm._location import Located
from tundravm._modules import instance_key
from tundravm.errors import ValidationError

from ._component import BootReady
from ._values import Credential

__all__ = [
    "CREDENTIALS_DIRECTORY",
    "CREDENTIAL_REFERENCE",
    "GENERATED_DIRECTORY",
    "RUNTIME_DIRECTORY",
    "BrokerKey",
    "CredentialArg",
    "EcdsaCurve",
    "GeneratedKey",
    "GeneratedKeyMethod",
    "InstanceKey",
    "RsaBits",
    "Secret",
    "credential_wait_unit",
]

type GeneratedKeyMethod = Literal["hex", "base64", "raw", "ed25519", "ecdsa", "rsa"]
"""How :class:`GeneratedKey` creates the key or secret at boot."""

type EcdsaCurve = Literal["p256", "p384", "secp256k1"]
"""Named elliptic curves accepted by :meth:`GeneratedKey.ecdsa`."""

type RsaBits = Literal[2048, 3072, 4096]
"""Key sizes accepted by :meth:`GeneratedKey.rsa`."""

_SYMMETRIC_METHODS = ("hex", "base64", "raw")
_ALL_METHODS = (*_SYMMETRIC_METHODS, "ed25519", "ecdsa", "rsa")
_ECDSA_CURVES = ("p256", "p384", "secp256k1")
_RSA_BITS = (2048, 3072, 4096)

RUNTIME_DIRECTORY = "/run/tundravm"
"""The root-owned tmpfs directory the runtime contracts write into (plan section 6.3)."""

CREDENTIALS_DIRECTORY = f"{RUNTIME_DIRECTORY}/credentials"
"""Where a delivered secret lands, one file per name, mode 0600, before systemd copies it
into the bound unit's own credential directory."""

GENERATED_DIRECTORY = f"{RUNTIME_DIRECTORY}/secrets"
"""Where a :class:`GeneratedKey` value is written at boot, one file per name, mode 0600."""

CREDENTIAL_REFERENCE = re.compile(r"\$\{CREDENTIALS_DIRECTORY\}/([A-Za-z0-9_.-]+)")
"""How an argv names a credential it reads: ``secret.path``, systemd's
``${CREDENTIALS_DIRECTORY}`` plus the credential name."""

_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")


def credential_wait_unit(name: str) -> str:
    """The boot unit that finishes once the secret *name* has been delivered."""
    return f"credential-{name}.service"


@dataclass(frozen=True, slots=True)
class BrokerKey(Located):
    """A key broker that releases a value after it has verified this image's attestation,
    to the *audience* its policy names, over the protocol ``tundravm secrets deliver``
    speaks (plan section 6.3). The image's half is a pull client, which gate 3 builds in
    tools/, so today the image records *url* and *audience* in its runtime manifest and
    waits for the value exactly as it waits for an operator's delivery. Until the client
    lands the value never arrives unattended, but an operator can stand in for the broker
    over the attested endpoint.

    ``Volume(unlock=BrokerKey(url, audience=...))`` unlocks a volume with the key the
    broker releases, for unattended fleets; ``Secret(name, source=BrokerKey(...))``
    takes a secret from it instead of from an operator.
    """

    url: str
    _: KW_ONLY
    audience: str

    def __post_init__(self) -> None:
        if not isinstance(self.url, str) or not self.url.startswith("https://"):
            raise ValidationError(
                f"BrokerKey: url {self.url!r} must be an https:// URL.",
                hint="A broker releases keys over an authenticated channel: "
                "BrokerKey('https://kbs.example', audience='prover').",
            )
        if any(c.isspace() for c in self.url):
            raise ValidationError(
                f"BrokerKey: url {self.url!r} must be one word.",
                hint="Pass the broker's URL alone: BrokerKey('https://kbs.example', ...).",
            )
        if not isinstance(self.audience, str) or not self.audience or "\n" in self.audience:
            raise ValidationError(
                "BrokerKey: audience must name who the broker releases to.",
                hint="Pass audience='prover': the broker's policy names it.",
            )

    def manifest(self) -> dict[str, object]:
        """The broker as the runtime manifest records it."""
        return {"kind": "broker-key", "url": self.url, "audience": self.audience}


@dataclass(frozen=True, slots=True)
class CredentialArg:
    """An argv word that embeds a bound secret's path after a prefix, such as
    ``jwt.arg("--execution-jwt=")``, so a :class:`~tundravm.Service` renders the flag and
    binds the credential automatically without repeating it in ``credentials=``."""

    prefix: str
    binding: Secret | Credential

    def __post_init__(self) -> None:
        if not isinstance(self.prefix, str) or "\n" in self.prefix:
            raise ValidationError(
                f"CredentialArg: prefix {self.prefix!r} must be one line of text.",
                hint='Pass a flag prefix such as secret.arg("--jwt-file=").',
            )

    @property
    def word(self) -> str:
        """The rendered argv word: ``<prefix>${CREDENTIALS_DIRECTORY}/<name>``."""
        return f"{self.prefix}${{CREDENTIALS_DIRECTORY}}/{self.binding.name}"

    def __str__(self) -> str:
        return self.word


def _credential_arg(binding: Secret | Credential, prefix: str) -> CredentialArg:
    return CredentialArg(prefix, binding)


@dataclass(frozen=True, slots=True)
class Secret(Located):
    """A secret the image needs at run time and never contains: ``Secret("jwt")``.

    The value is delivered after the image has proved what it runs: by an operator
    (``tundravm secrets deliver INSTANCE jwt=@jwt.txt``) or, with ``source=``, by a key
    broker. It lands in ``/run/tundravm/credentials/<name>`` (root-owned tmpfs, mode 0600)
    and a service reads it as a systemd credential: ``Service(credentials=[jwt])`` renders
    ``LoadCredential=jwt:/run/tundravm/credentials/jwt``, systemd copies the file into the
    unit's read-only ``$CREDENTIALS_DIRECTORY`` at start, and ``jwt.path`` is where the
    program finds it (an argv word, rendered as ``${CREDENTIALS_DIRECTORY}/jwt``).

    *required* secrets hold every bound service until they arrive (``jwt.ready``); an
    optional one starts the service without it, which then reads a credential holding
    one newline (systemd takes no empty fallback).
    The endpoint delivers each secret once per boot.
    """

    name: str
    _: KW_ONLY
    required: bool = True
    source: BrokerKey | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _NAME.fullmatch(self.name):
            raise ValidationError(
                f"Secret: {self.name!r} is not a secret name.",
                hint="Use lower-case letters, digits, '-', '_' and '.': Secret('api-token').",
            )
        if not isinstance(self.required, bool):
            raise ValidationError(
                "Secret: required= must be True or False.",
                hint="Pass required=False for a secret the service can start without.",
            )
        if self.source is not None and not isinstance(self.source, BrokerKey):
            raise ValidationError(
                f"Secret: source {self.source!r} is not a BrokerKey.",
                hint="Leave source=None for operator delivery, or pass BrokerKey(url, "
                "audience=...).",
            )

    @property
    def location(self) -> str:
        """Where the delivered value lands: ``/run/tundravm/credentials/<name>``."""
        return f"{CREDENTIALS_DIRECTORY}/{self.name}"

    @property
    def path(self) -> str:
        """Where a bound service reads it: ``${CREDENTIALS_DIRECTORY}/<name>``, an argv word."""
        return "${CREDENTIALS_DIRECTORY}/" + self.name

    def arg(self, prefix: str) -> CredentialArg:
        """``<prefix>${CREDENTIALS_DIRECTORY}/<name>`` as an argv word that binds this secret."""
        return _credential_arg(self, prefix)

    @property
    def credential(self) -> Credential:
        """The ``LoadCredential=`` binding a service gets."""
        return Credential(self.name, self.location)

    @property
    def ready(self) -> BootReady:
        """ "It has been delivered": what ``requires=`` takes for a required secret. An
        optional one has no wait, so nothing can wait for it."""
        if not self.required:
            raise ValidationError(
                f"Secret {self.name!r} is optional (required=False), so nothing waits for it "
                "and it has no .ready.",
                hint=f"Make it required (drop required=False from Secret({self.name!r})) to "
                "wait for it.",
            )
        return BootReady(credential_wait_unit(self.name))


@dataclass(frozen=True, slots=True, init=False, repr=False)
class GeneratedKey(Credential):
    """A key or secret the image makes fresh at boot on tmpfs instead of having it delivered:
    ``GeneratedKey("jwt")``.

    For values only the image's own services share (such as an Engine API JWT secret) or
    ephemeral per-boot signing/TLS keys, so nobody outside the guest ever holds them. A root
    oneshot (``tundravm-generated-<name>.service``, no network, no capabilities) writes the
    key to ``/run/tundravm/secrets/<name>`` (root-owned tmpfs, mode 0600), fresh every boot
    and kept if the unit runs again. A service binds it as it binds a :class:`Secret` (in
    argv, in ``environment=`` or with ``credentials=``), renders
    ``LoadCredential=<name>:/run/tundravm/secrets/<name>`` and requires the oneshot.

    Defaults to 32 random bytes as lowercase hex (``GeneratedKey("jwt")``). Use the
    classmethods to pick a generation method and size:

    - :meth:`hex` — *bytes* random bytes as lowercase hex (16..4096, default 32)
    - :meth:`base64` — *bytes* random bytes as single-line base64 (16..4096, default 32)
    - :meth:`raw` — *bytes* raw binary bytes (16..4096, default 32)
    - :meth:`ed25519` — Ed25519 private key in PKCS#8 PEM
    - :meth:`ecdsa` — ECDSA private key in PKCS#8 PEM (``p256``, ``p384``, ``secp256k1``)
    - :meth:`rsa` — RSA private key in PKCS#8 PEM (``2048``, ``3072``, ``4096`` bits)
    """

    method: GeneratedKeyMethod = "hex"
    bytes: int | None = 32
    curve: EcdsaCurve | None = None
    bits: RsaBits | None = None

    def __init__(
        self,
        name: str,
        *,
        method: GeneratedKeyMethod = "hex",
        bytes: int | None = None,
        curve: EcdsaCurve | None = None,
        bits: RsaBits | None = None,
    ) -> None:
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            raise ValidationError(
                f"GeneratedKey: {name!r} is not a key name.",
                hint="Use lower-case letters, digits, '-', '_' and '.': GeneratedKey('jwt').",
            )
        if not isinstance(method, str) or method not in _ALL_METHODS:
            raise ValidationError(
                f"GeneratedKey: method={method!r} is not supported.",
                hint=f"Use one of {', '.join(repr(m) for m in _ALL_METHODS)}.",
            )
        resolved_bytes: int | None = None
        resolved_curve: EcdsaCurve | None = None
        resolved_bits: RsaBits | None = None
        if method in _SYMMETRIC_METHODS:
            if curve is not None or bits is not None:
                raise ValidationError(
                    f"GeneratedKey: method={method!r} takes bytes=, not curve= or bits=.",
                    hint=f"GeneratedKey.{method}({name!r}, bytes=32)",
                )
            resolved_bytes = 32 if bytes is None else bytes
            if (
                isinstance(resolved_bytes, bool)
                or not isinstance(resolved_bytes, int)
                or not 16 <= resolved_bytes <= 4096
            ):
                raise ValidationError(
                    f"GeneratedKey: bytes={resolved_bytes!r} is not a length in 16..4096.",
                    hint="Leave the default, 32 random bytes (64 hex characters).",
                )
        elif method == "ed25519":
            if bytes is not None or curve is not None or bits is not None:
                raise ValidationError(
                    "GeneratedKey: method='ed25519' takes no size or curve parameters.",
                    hint=f"GeneratedKey.ed25519({name!r})",
                )
        elif method == "ecdsa":
            if bytes is not None or bits is not None:
                raise ValidationError(
                    "GeneratedKey: method='ecdsa' takes curve=, not bytes= or bits=.",
                    hint=f"GeneratedKey.ecdsa({name!r}, curve='p256')",
                )
            resolved_curve = "p256" if curve is None else curve
            if not isinstance(resolved_curve, str) or resolved_curve not in _ECDSA_CURVES:
                raise ValidationError(
                    f"GeneratedKey: curve={resolved_curve!r} is not a supported ECDSA curve.",
                    hint=f"Use one of {', '.join(repr(c) for c in _ECDSA_CURVES)}.",
                )
        else:
            if bytes is not None or curve is not None:
                raise ValidationError(
                    "GeneratedKey: method='rsa' takes bits=, not bytes= or curve=.",
                    hint=f"GeneratedKey.rsa({name!r}, bits=3072)",
                )
            resolved_bits = 3072 if bits is None else bits
            if isinstance(resolved_bits, bool) or resolved_bits not in _RSA_BITS:
                raise ValidationError(
                    f"GeneratedKey: bits={resolved_bits!r} is not a supported RSA key size.",
                    hint=f"Use one of {', '.join(str(b) for b in _RSA_BITS)}.",
                )
        object.__setattr__(self, "method", method)
        object.__setattr__(self, "bytes", resolved_bytes)
        object.__setattr__(self, "curve", resolved_curve)
        object.__setattr__(self, "bits", resolved_bits)
        Credential.__init__(self, name, f"{GENERATED_DIRECTORY}/{name}")

    @classmethod
    def hex(cls, name: str, *, bytes: int = 32) -> GeneratedKey:
        """*bytes* random bytes encoded as lowercase hex without a trailing newline."""
        return cls(name, method="hex", bytes=bytes)

    @classmethod
    def base64(cls, name: str, *, bytes: int = 32) -> GeneratedKey:
        """*bytes* random bytes encoded as single-line standard base64."""
        return cls(name, method="base64", bytes=bytes)

    @classmethod
    def raw(cls, name: str, *, bytes: int = 32) -> GeneratedKey:
        """*bytes* raw binary random bytes."""
        return cls(name, method="raw", bytes=bytes)

    @classmethod
    def ed25519(cls, name: str) -> GeneratedKey:
        """An Ed25519 private key in PKCS#8 PEM format."""
        return cls(name, method="ed25519")

    @classmethod
    def ecdsa(cls, name: str, *, curve: EcdsaCurve = "p256") -> GeneratedKey:
        """An ECDSA private key in PKCS#8 PEM format on *curve*
        (``p256``, ``p384``, ``secp256k1``)."""
        return cls(name, method="ecdsa", curve=curve)

    @classmethod
    def rsa(cls, name: str, *, bits: RsaBits = 3072) -> GeneratedKey:
        """An RSA private key in PKCS#8 PEM format of *bits* (``2048``, ``3072``, ``4096``)."""
        return cls(name, method="rsa", bits=bits)

    def __repr__(self) -> str:
        if self.method == "hex":
            extra = "" if self.bytes == 32 else f", bytes={self.bytes}"
            return f"GeneratedKey({self.name!r}{extra})"
        if self.method in ("base64", "raw"):
            extra = "" if self.bytes == 32 else f", bytes={self.bytes}"
            return f"GeneratedKey.{self.method}({self.name!r}{extra})"
        if self.method == "ed25519":
            return f"GeneratedKey.ed25519({self.name!r})"
        if self.method == "ecdsa":
            extra = "" if self.curve == "p256" else f", curve={self.curve!r}"
            return f"GeneratedKey.ecdsa({self.name!r}{extra})"
        extra = "" if self.bits == 3072 else f", bits={self.bits}"
        return f"GeneratedKey.rsa({self.name!r}{extra})"

    @property
    def unit(self) -> str:
        """The oneshot that writes it."""
        return f"tundravm-generated-{self.name}.service"

    @property
    def path(self) -> str:
        """Where a bound service reads it: ``${CREDENTIALS_DIRECTORY}/<name>``, an argv word."""
        return "${CREDENTIALS_DIRECTORY}/" + self.name

    def arg(self, prefix: str) -> CredentialArg:
        """``<prefix>${CREDENTIALS_DIRECTORY}/<name>`` as an argv word that binds this key."""
        return _credential_arg(self, prefix)

    @property
    def ready(self) -> BootReady:
        """ "This boot's value exists": what a bound service requires."""
        return BootReady(self.unit)


@dataclass(frozen=True, slots=True, init=False, repr=False)
class InstanceKey(Credential):
    """This boot's instance key, for a service that signs with it: ``InstanceKey()``.

    Every image generates an ECDSA key on secp256k1 (Ethereum's curve) at boot, fresh each
    boot and on tmpfs only (``/run/tundravm/instance-key.pem``, root:root 0600, SEC1 PEM);
    a service reads it as a systemd credential. ``Service(credentials=[InstanceKey()])``
    renders ``LoadCredential=instance-key:/run/tundravm/instance-key.pem`` with
    ``Requires=`` and ``After=`` on the unit that generates it, and the program reads
    ``$CREDENTIALS_DIRECTORY/instance-key``. In argv or ``environment=`` it is that path, as
    a :class:`Secret` is, and binds itself; a ``timer=`` service may take it too. The public
    key is ``/run/tundravm/instance-key.pub`` and the console line ``run status`` and
    ``attest`` print. The quote does not bind it yet.
    """

    def __init__(self) -> None:
        Credential.__init__(self, instance_key.CREDENTIAL, instance_key.KEY)

    def __repr__(self) -> str:
        return "InstanceKey()"

    @property
    def path(self) -> str:
        """Where a bound service reads it: ``${CREDENTIALS_DIRECTORY}/instance-key``."""
        return "${CREDENTIALS_DIRECTORY}/" + self.name

    def arg(self, prefix: str) -> CredentialArg:
        """``<prefix>${CREDENTIALS_DIRECTORY}/instance-key`` as an argv word that binds it."""
        return _credential_arg(self, prefix)

    @property
    def ready(self) -> BootReady:
        """ "This boot's key exists": what a bound service requires."""
        return BootReady(instance_key.UNIT)
