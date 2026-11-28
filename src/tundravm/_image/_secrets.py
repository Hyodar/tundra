"""Delivered secrets: :class:`Secret` requirements and the :data:`SecretSource` providers
that may supply them; :class:`GeneratedKey` values the image generates at boot instead.

A secret is a requirement of the image, never a value in it: the value arrives at run
time in ``/run/tundravm/credentials/<name>`` and a service reads it as a systemd
credential. By default an operator delivers it over the attested endpoint
(:class:`OperatorPush`); a secret may instead (or also) pull from a hardware-attested
broker (:class:`AttestedPull`), HashiCorp Vault (:class:`Vault`), or a cloud secret
manager (:class:`GcpSecretManager`, :class:`AzureKeyVault`, :class:`AwsSecretsManager`).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass
from typing import TYPE_CHECKING, Literal
from urllib.parse import urlsplit

from tundravm._location import Located
from tundravm._modules import instance_key
from tundravm.errors import ValidationError
from tundravm.models import HostsEntry

from ._component import BootReady
from ._values import Credential, Egress, _seconds, egress_host

if TYPE_CHECKING:
    from tundravm.components._observability import Proxy

__all__ = [
    "CREDENTIALS_DIRECTORY",
    "CREDENTIAL_REFERENCE",
    "GENERATED_DIRECTORY",
    "RUNTIME_DIRECTORY",
    "AttestedPull",
    "AwsSecretsManager",
    "AzureKeyVault",
    "CredentialArg",
    "EcdsaCurve",
    "GcpSecretManager",
    "GeneratedKey",
    "GeneratedKeyMethod",
    "InstanceKey",
    "OperatorPush",
    "PullSource",
    "RsaBits",
    "Secret",
    "SecretBinding",
    "SecretChangeAction",
    "SecretSource",
    "Vault",
    "credential_wait_unit",
]

type GeneratedKeyMethod = Literal["hex", "base64", "raw", "ed25519", "ecdsa", "rsa"]
"""How :class:`GeneratedKey` creates the key or secret at boot."""

type EcdsaCurve = Literal["p256", "p384", "secp256k1"]
"""Named elliptic curves accepted by :meth:`GeneratedKey.ecdsa`."""

type RsaBits = Literal[2048, 3072, 4096]
"""Key sizes accepted by :meth:`GeneratedKey.rsa`."""

type AttestedProtocol = Literal["tundravm", "kbs"]
"""Attested pull protocols accepted by :class:`AttestedPull`."""

type VaultAuth = Literal["tdx", "gcp", "azure", "aws"]
"""Authentication methods accepted by :class:`Vault`."""

type CloudPlatform = Literal["gcp", "azure", "aws"]
"""Cloud platforms whose instance metadata identity a pull source can rely on."""

type SecretChangeAction = Literal["none", "reload", "restart"]
"""Action taken when a refreshed :class:`Secret` changes its value."""

_SYMMETRIC_METHODS = ("hex", "base64", "raw")
_ALL_METHODS = (*_SYMMETRIC_METHODS, "ed25519", "ecdsa", "rsa")
_ECDSA_CURVES = ("p256", "p384", "secp256k1")
_RSA_BITS = (2048, 3072, 4096)
_ATTESTED_PROTOCOLS = ("tundravm", "kbs")
_VAULT_AUTHS = ("tdx", "gcp", "azure", "aws")
_CHANGE_ACTIONS = ("none", "reload", "restart")
_MIN_REFRESH_SECONDS = 30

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
_PROJECT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
_REGION = re.compile(r"[a-z0-9][a-z0-9-]{1,31}")


def credential_wait_unit(name: str) -> str:
    """The boot unit that finishes once the secret *name* has been delivered."""
    return f"credential-{name}.service"


def _check_https_url(owner: str, url: object, *, example: str) -> None:
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValidationError(
            f"{owner}: url {url!r} must be an https:// URL.",
            hint=f"Pass an authenticated https:// URL: {example}.",
        )
    if any(c.isspace() or c in "'\"" for c in url):
        raise ValidationError(
            f"{owner}: url {url!r} must be one word without quotes.",
            hint=f"Pass the URL alone: {example}.",
        )
    try:
        parts = urlsplit(url)
        valid = bool(parts.hostname) and parts.port != 0
    except ValueError:
        valid = False
    if not valid:
        raise ValidationError(
            f"{owner}: url {url!r} names no host, or a port outside 1..65535.",
            hint=f"Pass a valid https:// URL: {example}.",
        )


def _url_destination(url: str) -> str:
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or 443
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _resolve_proxy(owner: object, proxy: object, url: str) -> Proxy | None:
    if proxy is None:
        return None
    from tundravm.components._observability import Proxy, _as_proxy

    kind = type(owner).__name__
    try:
        resolved = _as_proxy(owner, proxy)
    except ValidationError as exc:
        raise ValidationError(
            str(exc.args[0]).replace("Observability:", f"{kind}:"),
            hint=exc.hint,
        ) from None
    assert isinstance(resolved, Proxy)
    if resolved.relay:
        parts = urlsplit(url)
        port = parts.port or 443
        _, _, named = egress_host(owner, f"{parts.hostname}:{port}")
        if parts.scheme != "https" or not named or port != resolved.port:
            raise ValidationError(
                f"{kind}: url {url!r} cannot go through the passthrough proxy at "
                f"{resolved.endpoint}: it needs an https:// URL whose host is a name on "
                f"port {resolved.port}.",
                hint="Pass a named https:// URL on the passthrough proxy's port, or use "
                "Proxy(address, port) for an HTTP CONNECT proxy.",
            )
    return resolved


def _proxy_manifest(proxy: Proxy) -> dict[str, object]:
    data: dict[str, object] = {"address": proxy.address, "port": proxy.port}
    if proxy.tls_name is not None:
        data["tls_name"] = proxy.tls_name
    if proxy.relay:
        data["relay"] = True
    return data


@dataclass(frozen=True, slots=True)
class OperatorPush(Located):
    """Operator-pushed delivery over the attested endpoint (``:8745``): the default source
    for every :class:`Secret`.

    After verifying the instance's TDX quote, an operator delivers the value with
    ``tundravm secrets deliver INSTANCE NAME=@file``. Include ``OperatorPush()`` alongside
    pull sources in ``Secret(name, source=[..., OperatorPush()])`` to keep operator push
    available as a fallback or for local development.
    """

    @property
    def platform(self) -> CloudPlatform | None:
        return None

    @property
    def uses_tdx(self) -> bool:
        return False

    @property
    def uses_imds(self) -> bool:
        return False

    @property
    def proxy_value(self) -> Proxy | None:
        return None

    def egress(self) -> Egress | None:
        return None

    def proxy_hosts(self) -> tuple[HostsEntry, ...]:
        return ()

    def manifest(self) -> dict[str, object]:
        """This source as the runtime manifest records it."""
        return {"kind": "operator-push"}


@dataclass(frozen=True, slots=True)
class AttestedPull(Located):
    """Hardware-attested pull from a key broker or attestation-verifying secret server.

    The guest presents a fresh hardware TDX quote to *url* (for *audience*) and receives
    the secret or LUKS2 volume key only when the broker's policy accepts the measurement.
    Works identically on every TDX host (GCP, Azure, bare-metal, local TDX) without
    trusting cloud instance metadata.

    - *protocol*: ``"tundravm"`` (tundravm's quote-bound broker protocol, default) or
      ``"kbs"`` (Confidential Containers Key Broker Service RCAR protocol).
    - *proxy*: optional fixed-address ``Proxy`` or ``"IP:PORT"`` to reach *url* through
      (the firewall allows the proxy address only, and blocks containers from it).

    ``Volume(unlock=AttestedPull(url, audience=...))`` unlocks a volume unattended;
    ``Secret(name, source=AttestedPull(...))`` (or ``source.secret("remote-name")``) pulls
    a secret from it.
    """

    url: str
    _: KW_ONLY
    audience: str
    protocol: AttestedProtocol = "tundravm"
    proxy: Proxy | str | None = None

    def __post_init__(self) -> None:
        _check_https_url(
            "AttestedPull",
            self.url,
            example="AttestedPull('https://kbs.example', audience='prover')",
        )
        if not isinstance(self.audience, str) or not self.audience or "\n" in self.audience:
            raise ValidationError(
                "AttestedPull: audience must name who the broker releases to.",
                hint="Pass audience='prover': the broker's policy names it.",
            )
        if not isinstance(self.protocol, str) or self.protocol not in _ATTESTED_PROTOCOLS:
            raise ValidationError(
                f"AttestedPull: protocol={self.protocol!r} is not supported.",
                hint="Pass protocol='tundravm' or protocol='kbs'.",
            )
        _resolve_proxy(self, self.proxy, self.url)

    def secret(self, remote: str, *, field: str | None = None) -> SecretBinding:
        """Bind a specific *remote* resource path (and optional JSON *field*) on this broker."""
        return SecretBinding(self, remote, field=field)

    @property
    def platform(self) -> CloudPlatform | None:
        return None

    @property
    def uses_tdx(self) -> bool:
        return True

    @property
    def uses_imds(self) -> bool:
        return False

    @property
    def proxy_value(self) -> Proxy | None:
        return _resolve_proxy(self, self.proxy, self.url)

    def egress(self) -> Egress:
        proxy = self.proxy_value
        dest = proxy.endpoint if proxy is not None else _url_destination(self.url)
        return Egress(hosts=(dest,))

    def proxy_hosts(self) -> tuple[HostsEntry, ...]:
        proxy = self.proxy_value
        return () if proxy is None else proxy.hosts((self.url,))

    def manifest(self) -> dict[str, object]:
        """This source as the runtime and pull manifests record it."""
        data: dict[str, object] = {
            "kind": "attested-pull",
            "url": self.url,
            "audience": self.audience,
            "protocol": self.protocol,
        }
        proxy = self.proxy_value
        if proxy is not None:
            data["proxy"] = _proxy_manifest(proxy)
        return data


@dataclass(frozen=True, slots=True)
class Vault(Located):
    """HashiCorp Vault / OpenBao KV secret source.

    - *auth*: ``"tdx"`` (hardware TDX attestation plugin, cloud-agnostic, default) or a
      cloud instance-identity auth backend (``"gcp"``, ``"azure"``, ``"aws"``).
    - *role*: Vault auth role name (required when *auth* is a cloud method).
    - *mount*: KV secrets engine mount path (default ``"secret"``).
    - *auth_mount*: optional custom auth backend mount path (defaults to *auth*).
    - *proxy*: optional fixed-address ``Proxy`` or ``"IP:PORT"`` to reach *url* through.
    """

    url: str
    _: KW_ONLY
    auth: VaultAuth = "tdx"
    role: str | None = None
    mount: str = "secret"
    auth_mount: str | None = None
    proxy: Proxy | str | None = None

    def __post_init__(self) -> None:
        _check_https_url(
            "Vault",
            self.url,
            example="Vault('https://vault.example:8200', auth='tdx')",
        )
        if not isinstance(self.auth, str) or self.auth not in _VAULT_AUTHS:
            raise ValidationError(
                f"Vault: auth={self.auth!r} is not supported.",
                hint=f"Pass one of {', '.join(repr(a) for a in _VAULT_AUTHS)}.",
            )
        if self.auth != "tdx" and (
            not isinstance(self.role, str) or not self.role or "\n" in self.role
        ):
            raise ValidationError(
                f"Vault: auth={self.auth!r} requires a non-empty role=.",
                hint=f"Pass role='my-role': Vault(..., auth={self.auth!r}, role='my-role').",
            )
        if self.role is not None and (
            not isinstance(self.role, str) or not self.role or "\n" in self.role
        ):
            raise ValidationError(
                f"Vault: role={self.role!r} must be a non-empty single line.",
                hint="Pass a Vault role name such as role='builder'.",
            )
        if (
            not isinstance(self.mount, str)
            or not self.mount
            or self.mount.startswith("/")
            or self.mount.endswith("/")
            or ".." in self.mount.split("/")
            or any(c.isspace() for c in self.mount)
        ):
            raise ValidationError(
                f"Vault: mount={self.mount!r} is not a valid KV mount path.",
                hint="Pass a relative mount path such as mount='secret' or mount='kv/prod'.",
            )
        if self.auth_mount is not None and (
            not isinstance(self.auth_mount, str)
            or not self.auth_mount
            or self.auth_mount.startswith("/")
            or self.auth_mount.endswith("/")
            or ".." in self.auth_mount.split("/")
            or any(c.isspace() for c in self.auth_mount)
        ):
            raise ValidationError(
                f"Vault: auth_mount={self.auth_mount!r} is not a valid auth mount path.",
                hint="Pass a relative auth mount path such as auth_mount='gcp-prod'.",
            )
        _resolve_proxy(self, self.proxy, self.url)

    def secret(self, remote: str, *, field: str | None = None) -> SecretBinding:
        """Bind a specific *remote* Vault path (and optional KV *field*)."""
        return SecretBinding(self, remote, field=field)

    @property
    def platform(self) -> CloudPlatform | None:
        return None if self.auth == "tdx" else self.auth

    @property
    def uses_tdx(self) -> bool:
        return self.auth == "tdx"

    @property
    def uses_imds(self) -> bool:
        return self.auth != "tdx"

    @property
    def proxy_value(self) -> Proxy | None:
        return _resolve_proxy(self, self.proxy, self.url)

    def egress(self) -> Egress:
        proxy = self.proxy_value
        dest = proxy.endpoint if proxy is not None else _url_destination(self.url)
        return Egress(hosts=(dest,), metadata=self.uses_imds)

    def proxy_hosts(self) -> tuple[HostsEntry, ...]:
        proxy = self.proxy_value
        return () if proxy is None else proxy.hosts((self.url,))

    def manifest(self) -> dict[str, object]:
        data: dict[str, object] = {
            "kind": "vault",
            "url": self.url,
            "auth": self.auth,
            "mount": self.mount,
        }
        if self.role is not None:
            data["role"] = self.role
        if self.auth_mount is not None:
            data["auth_mount"] = self.auth_mount
        proxy = self.proxy_value
        if proxy is not None:
            data["proxy"] = _proxy_manifest(proxy)
        return data


@dataclass(frozen=True, slots=True)
class GcpSecretManager(Located):
    """Google Cloud Secret Manager source, authenticated via the GCP instance metadata server.

    - *project*: GCP project ID or number; when omitted, discovered from instance metadata
      at boot so the same image works across projects.
    - *version*: secret version (default ``"latest"``).

    Trust boundary: relies on GCP IMDS service-account tokens rather than hardware TDX
    attestation. Combine with other sources in ``Secret(name, source=[...])`` to keep one
    image portable across clouds.
    """

    project: str | None = None
    _: KW_ONLY
    version: str = "latest"

    def __post_init__(self) -> None:
        if self.project is not None and (
            not isinstance(self.project, str) or not _PROJECT.fullmatch(self.project)
        ):
            raise ValidationError(
                f"GcpSecretManager: project={self.project!r} is not a GCP project ID.",
                hint="Pass a project ID such as project='my-project', or omit it to detect "
                "the project from GCP metadata.",
            )
        if not isinstance(self.version, str) or (
            self.version != "latest" and (not self.version.isdigit() or int(self.version) <= 0)
        ):
            raise ValidationError(
                f"GcpSecretManager: version={self.version!r} must be 'latest' or a positive "
                "version number.",
                hint="Leave version='latest' or pass a numeric version string like '3'.",
            )

    def secret(self, remote: str, *, field: str | None = None) -> SecretBinding:
        """Bind a specific *remote* GCP secret name (and optional JSON *field*)."""
        return SecretBinding(self, remote, field=field)

    @property
    def platform(self) -> CloudPlatform:
        return "gcp"

    @property
    def uses_tdx(self) -> bool:
        return False

    @property
    def uses_imds(self) -> bool:
        return True

    @property
    def proxy_value(self) -> Proxy | None:
        return None

    def egress(self) -> Egress:
        return Egress(hosts=("secretmanager.googleapis.com:443",), metadata=True)

    def proxy_hosts(self) -> tuple[HostsEntry, ...]:
        return ()

    def manifest(self) -> dict[str, object]:
        data: dict[str, object] = {"kind": "gcp-secret-manager", "version": self.version}
        if self.project is not None:
            data["project"] = self.project
        return data


@dataclass(frozen=True, slots=True)
class AzureKeyVault(Located):
    """Azure Key Vault secret source, authenticated via Azure IMDS managed identity.

    - *url*: the Key Vault HTTPS URL (e.g. ``"https://my-vault.vault.azure.net"``).

    Trust boundary: relies on Azure IMDS managed-identity tokens rather than hardware TDX
    attestation. Combine with other sources in ``Secret(name, source=[...])`` to keep one
    image portable across clouds.
    """

    url: str

    def __post_init__(self) -> None:
        _check_https_url(
            "AzureKeyVault",
            self.url,
            example="AzureKeyVault('https://my-vault.vault.azure.net')",
        )

    def secret(self, remote: str, *, field: str | None = None) -> SecretBinding:
        """Bind a specific *remote* Azure Key Vault secret name (and optional JSON *field*)."""
        return SecretBinding(self, remote, field=field)

    @property
    def platform(self) -> CloudPlatform:
        return "azure"

    @property
    def uses_tdx(self) -> bool:
        return False

    @property
    def uses_imds(self) -> bool:
        return True

    @property
    def proxy_value(self) -> Proxy | None:
        return None

    def egress(self) -> Egress:
        return Egress(hosts=(_url_destination(self.url),), metadata=True)

    def proxy_hosts(self) -> tuple[HostsEntry, ...]:
        return ()

    def manifest(self) -> dict[str, object]:
        return {"kind": "azure-key-vault", "url": self.url}


@dataclass(frozen=True, slots=True)
class AwsSecretsManager(Located):
    """AWS Secrets Manager source, authenticated via EC2 IMDSv2 IAM role credentials.

    - *region*: AWS region of the Secrets Manager endpoint (e.g. ``"us-east-1"``).

    Trust boundary: relies on AWS IMDSv2 role credentials rather than hardware TDX
    attestation. Combine with other sources in ``Secret(name, source=[...])`` to keep one
    image portable across clouds.
    """

    _: KW_ONLY
    region: str

    def __post_init__(self) -> None:
        if not isinstance(self.region, str) or not _REGION.fullmatch(self.region):
            raise ValidationError(
                f"AwsSecretsManager: region={self.region!r} is not an AWS region.",
                hint="Pass an AWS region such as AwsSecretsManager(region='us-east-1').",
            )

    def secret(self, remote: str, *, field: str | None = None) -> SecretBinding:
        """Bind a specific *remote* AWS secret ID/ARN (and optional JSON *field*)."""
        return SecretBinding(self, remote, field=field)

    @property
    def platform(self) -> CloudPlatform:
        return "aws"

    @property
    def uses_tdx(self) -> bool:
        return False

    @property
    def uses_imds(self) -> bool:
        return True

    @property
    def proxy_value(self) -> Proxy | None:
        return None

    def egress(self) -> Egress:
        return Egress(
            hosts=(f"secretsmanager.{self.region}.amazonaws.com:443",),
            metadata=True,
        )

    def proxy_hosts(self) -> tuple[HostsEntry, ...]:
        return ()

    def manifest(self) -> dict[str, object]:
        return {"kind": "aws-secrets-manager", "region": self.region}


type PullSource = AttestedPull | Vault | GcpSecretManager | AzureKeyVault | AwsSecretsManager
"""Any secret source that pulls a value from outside the guest."""

_PULL_SOURCE_TYPES = (
    AttestedPull,
    Vault,
    GcpSecretManager,
    AzureKeyVault,
    AwsSecretsManager,
)


@dataclass(frozen=True, slots=True)
class SecretBinding(Located):
    """A pull source bound to a specific *remote* path or secret name (and optional JSON
    *field*), created via ``source.secret("remote-name", field=...)`` when the remote
    identifier differs from the guest :class:`Secret` name."""

    source: PullSource
    remote: str
    _: KW_ONLY
    field: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.source, _PULL_SOURCE_TYPES):
            raise ValidationError(
                f"SecretBinding: source {self.source!r} is not a pull secret source.",
                hint="Use source.secret('remote-name') on AttestedPull, Vault, "
                "GcpSecretManager, AzureKeyVault or AwsSecretsManager.",
            )
        if (
            not isinstance(self.remote, str)
            or not self.remote
            or any(c.isspace() for c in self.remote)
        ):
            raise ValidationError(
                f"SecretBinding: remote={self.remote!r} must be a non-empty single word.",
                hint="Pass the remote secret name or path, e.g. source.secret('prod/db-url').",
            )
        if self.field is not None and (
            not isinstance(self.field, str) or not self.field or "\n" in self.field
        ):
            raise ValidationError(
                f"SecretBinding: field={self.field!r} must be a non-empty single line.",
                hint="Pass the JSON key name inside the secret, e.g. field='password'.",
            )

    @property
    def platform(self) -> CloudPlatform | None:
        return self.source.platform

    @property
    def uses_tdx(self) -> bool:
        return self.source.uses_tdx

    @property
    def uses_imds(self) -> bool:
        return self.source.uses_imds

    @property
    def proxy_value(self) -> Proxy | None:
        return self.source.proxy_value

    def egress(self) -> Egress:
        return self.source.egress()

    def proxy_hosts(self) -> tuple[HostsEntry, ...]:
        return self.source.proxy_hosts()

    def manifest(self) -> dict[str, object]:
        data = self.source.manifest()
        data["remote"] = self.remote
        if self.field is not None:
            data["field"] = self.field
        return data


type SecretSource = OperatorPush | PullSource | SecretBinding
"""Any delivery source a :class:`Secret` accepts in ``source=``."""

_SECRET_SOURCE_TYPES = (OperatorPush, *_PULL_SOURCE_TYPES, SecretBinding)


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

    By default the value is pushed by an operator after attestation
    (``tundravm secrets deliver INSTANCE jwt=@jwt.txt``, equivalent to
    ``source=OperatorPush()``). Pass *source* to pull from one or more sources instead or
    as well: ``AttestedPull(...)``, ``Vault(...)``, ``GcpSecretManager(...)``,
    ``AzureKeyVault(...)``, ``AwsSecretsManager(...)``, a ``source.secret("remote")``
    binding, or a sequence of sources tried in priority order (include ``OperatorPush()``
    to also accept operator delivery).

    Regardless of source, the value lands in ``/run/tundravm/credentials/<name>``
    (root-owned tmpfs, mode 0600) and a service reads it as a systemd credential:
    ``Service(credentials=[jwt])`` renders ``LoadCredential=jwt:/run/tundravm/credentials/jwt``,
    systemd copies the file into the unit's read-only ``$CREDENTIALS_DIRECTORY`` at start,
    and ``jwt.path`` is where the program finds it (``${CREDENTIALS_DIRECTORY}/jwt``).

    *required* secrets hold every bound service until they arrive (``jwt.ready``); an
    optional one starts the service without it, which then reads a credential holding
    one newline (systemd takes no empty fallback).

    For pull-backed secrets, *refresh* sets a periodic re-fetch interval (a systemd time
    span of at least ``"30s"``, such as ``refresh="1h"``) and *on_change* names what
    happens when the fetched bytes change: ``"none"`` (update on tmpfs only, default),
    ``"reload"`` (``systemctl reload`` bound units), or ``"restart"`` (``systemctl restart``
    bound units so ``LoadCredential=`` picks up the new value).
    """

    name: str
    _: KW_ONLY
    required: bool = True
    source: SecretSource | Sequence[SecretSource] | None = None
    refresh: str | None = None
    on_change: SecretChangeAction = "none"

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
        if self.source is not None and not isinstance(self.source, _SECRET_SOURCE_TYPES):
            if isinstance(self.source, Sequence) and not isinstance(self.source, (str, bytes)):
                items = tuple(self.source)
                if not items:
                    raise ValidationError(
                        f"Secret {self.name!r}: source= cannot be empty.",
                        hint="Leave source=None for operator delivery, or pass one or more "
                        "SecretSource values.",
                    )
                for item in items:
                    if not isinstance(item, _SECRET_SOURCE_TYPES):
                        raise ValidationError(
                            f"Secret {self.name!r}: source {item!r} is not a SecretSource.",
                            hint="Pass OperatorPush(), AttestedPull(...), Vault(...), "
                            "GcpSecretManager(...), AzureKeyVault(...), AwsSecretsManager(...) "
                            "or source.secret(...).",
                        )
                if sum(isinstance(item, OperatorPush) for item in items) > 1:
                    raise ValidationError(
                        f"Secret {self.name!r}: source= lists OperatorPush() more than once.",
                        hint="Include OperatorPush() at most once.",
                    )
                if len(set(items)) != len(items):
                    raise ValidationError(
                        f"Secret {self.name!r}: source= lists the same source twice.",
                        hint="List each distinct source once in priority order.",
                    )
                object.__setattr__(self, "source", items[0] if len(items) == 1 else items)
            else:
                raise ValidationError(
                    f"Secret {self.name!r}: source {self.source!r} is not a SecretSource.",
                    hint="Leave source=None for operator delivery, or pass OperatorPush(), "
                    "AttestedPull(...), Vault(...), GcpSecretManager(...), AzureKeyVault(...), "
                    "AwsSecretsManager(...), or a list of them.",
                )
        if not isinstance(self.on_change, str) or self.on_change not in _CHANGE_ACTIONS:
            raise ValidationError(
                f"Secret {self.name!r}: on_change={self.on_change!r} is not supported.",
                hint="Pass on_change='none', 'reload' or 'restart'.",
            )
        if self.refresh is None:
            if self.on_change != "none":
                raise ValidationError(
                    f"Secret {self.name!r}: on_change={self.on_change!r} requires refresh=.",
                    hint="Pass a refresh interval such as refresh='1h' alongside on_change=.",
                )
        else:
            seconds = _seconds(self.refresh) if isinstance(self.refresh, str) else None
            if seconds is None or seconds < _MIN_REFRESH_SECONDS:
                raise ValidationError(
                    f"Secret {self.name!r}: refresh={self.refresh!r} must be a systemd time span "
                    f"of at least {_MIN_REFRESH_SECONDS}s.",
                    hint="Pass a refresh interval such as refresh='5m' or refresh='1h'.",
                )
            if not self.pull_sources:
                raise ValidationError(
                    f"Secret {self.name!r}: refresh={self.refresh!r} needs a pull source; "
                    "OperatorPush() cannot be polled.",
                    hint="Pass a pull source such as AttestedPull(...), Vault(...) or "
                    "GcpSecretManager(), or drop refresh=.",
                )

    @property
    def refresh_seconds(self) -> int | None:
        """*refresh* in whole seconds, or ``None`` when periodic refresh is disabled."""
        if self.refresh is None:
            return None
        return int(_seconds(self.refresh) or 0)

    @property
    def sources(self) -> tuple[SecretSource, ...]:
        """The ordered sources that may deliver this secret (default ``(OperatorPush(),)``)."""
        if self.source is None:
            return (OperatorPush(),)
        if isinstance(self.source, _SECRET_SOURCE_TYPES):
            return (self.source,)
        return tuple(self.source)

    @property
    def allows_push(self) -> bool:
        """Whether the attested endpoint accepts operator delivery for this secret."""
        return any(isinstance(s, OperatorPush) for s in self.sources)

    @property
    def pull_sources(self) -> tuple[PullSource | SecretBinding, ...]:
        """The non-push sources this secret pulls from, in priority order."""
        return tuple(s for s in self.sources if not isinstance(s, OperatorPush))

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
