"""Delivered secrets: :class:`Secret` requirements and the :data:`SecretSource` providers
that may supply them; :class:`GeneratedKey` values the image generates at boot instead.

A secret is a requirement of the image, never a value in it: the value arrives at run
time in ``/run/tundravm/credentials/<name>`` and a service (or encrypted
:class:`~tundravm.storage.Volume`) reads it there. By default an operator delivers it
over the attested endpoint (:class:`OperatorPush`); a secret may instead (or also) pull
from a hardware-attested broker (:class:`AttestedPull`), HashiCorp Vault (:class:`Vault`),
or a cloud secret manager (:class:`GcpSecretManager`, :class:`AzureKeyVault`,
:class:`AwsSecretsManager`), or generate and seal a persistent random key in a vTPM
(:class:`TpmSeal`).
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
    "TPM_PLATFORMS",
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
    "TpmPlatform",
    "TpmSeal",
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

type TpmPlatform = Literal["azure", "gcp", "swtpm"]
"""vTPM platforms accepted by :class:`TpmSeal`."""

TPM_PLATFORMS: dict[str, str] = {
    "azure": "Azure's paravisor vTPM, inside the TD's trust boundary on Azure TDX VMs",
    "gcp": "GCP's vTPM, which Google's hypervisor provides: trusted only as far as the "
    "operator trusts Google",
    "swtpm": "a local swtpm with persisted state, which the host controls: development only",
}
"""The vTPMs a :class:`TpmSeal` can name, with the trust boundary each one is."""

_TARGET_TPM: dict[str, str] = {"azure": "azure", "gcp": "gcp", "qemu": "swtpm"}
"""The vTPM each target boots with."""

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


def _check_relative_path(owner: str, field_name: str, value: object, *, hint: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value.startswith("/")
        or value.endswith("/")
        or ".." in value.split("/")
        or any(c.isspace() for c in value)
    ):
        raise ValidationError(
            f"{owner}: {field_name}={value!r} is not a valid relative path.", hint=hint
        )


class _SecretSourceBase(Located):
    """Shared defaults for every :data:`SecretSource`."""

    __slots__ = ()

    @property
    def uses_tdx(self) -> bool:
        return False

    @property
    def uses_imds(self) -> bool:
        return False

    @property
    def proxy_value(self) -> Proxy | None:
        return None

    def proxy_hosts(self) -> tuple[HostsEntry, ...]:
        return ()


class _PullSourceBase(_SecretSourceBase):
    """Shared ``.secret(remote, field=...)`` helper for pull sources."""

    __slots__ = ()

    @property
    def platform(self) -> CloudPlatform | None:
        return None

    def secret(self, remote: str, *, field: str | None = None) -> SecretBinding:
        """Bind a specific *remote* secret path/name (and optional JSON *field*)."""
        return SecretBinding(self, remote, field=field)  # type: ignore[arg-type]


@dataclass(frozen=True, slots=True)
class OperatorPush(_SecretSourceBase):
    """Operator-pushed delivery over the attested endpoint (``:8745``): the default source
    for every :class:`Secret`.

    After verifying the instance's TDX quote, an operator delivers the value with
    ``tundravm secrets deliver INSTANCE NAME=@file``. Include ``OperatorPush()`` alongside
    pull sources in ``Secret(name, source=[..., OperatorPush()])`` to keep operator push
    available as a fallback or for local development.
    """

    def egress(self) -> Egress | None:
        return None

    def manifest(self) -> dict[str, object]:
        """This source as the runtime manifest records it."""
        return {"kind": "operator-push"}


@dataclass(frozen=True, slots=True)
class AttestedPull(_PullSourceBase):
    """Hardware-attested pull from a key broker or attestation-verifying secret server.

    The guest presents a fresh hardware TDX quote to *url* (for *audience*) and receives
    the secret or LUKS2 volume key only when the broker's policy accepts the measurement.
    Works identically on every TDX host (GCP, Azure, bare-metal, local TDX) without
    trusting cloud instance metadata.

    - *protocol*: ``"tundravm"`` (tundravm's quote-bound broker protocol, default) or
      ``"kbs"`` (Confidential Containers Key Broker Service RCAR protocol).
    - *proxy*: optional fixed-address ``Proxy`` or ``"IP:PORT"`` to reach *url* through
      (the firewall allows the proxy address only, and blocks containers from it).

    ``Secret(name, source=AttestedPull(...))`` (or ``source.secret("remote-name")``) pulls
    a secret or LUKS2 volume key from it unattended.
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

    @property
    def uses_tdx(self) -> bool:
        return True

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
        if (proxy := self.proxy_value) is not None:
            data["proxy"] = _proxy_manifest(proxy)
        return data


@dataclass(frozen=True, slots=True)
class Vault(_PullSourceBase):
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
        _check_relative_path(
            "Vault",
            "mount",
            self.mount,
            hint="Pass a relative mount path such as mount='secret' or mount='kv/prod'.",
        )
        if self.auth_mount is not None:
            _check_relative_path(
                "Vault",
                "auth_mount",
                self.auth_mount,
                hint="Pass a relative auth mount path such as auth_mount='gcp-prod'.",
            )
        _resolve_proxy(self, self.proxy, self.url)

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
        if (proxy := self.proxy_value) is not None:
            data["proxy"] = _proxy_manifest(proxy)
        return data


@dataclass(frozen=True, slots=True)
class GcpSecretManager(_PullSourceBase):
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

    @property
    def platform(self) -> CloudPlatform:
        return "gcp"

    @property
    def uses_imds(self) -> bool:
        return True

    def egress(self) -> Egress:
        return Egress(hosts=("secretmanager.googleapis.com:443",), metadata=True)

    def manifest(self) -> dict[str, object]:
        data: dict[str, object] = {"kind": "gcp-secret-manager", "version": self.version}
        if self.project is not None:
            data["project"] = self.project
        return data


@dataclass(frozen=True, slots=True)
class AzureKeyVault(_PullSourceBase):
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

    @property
    def platform(self) -> CloudPlatform:
        return "azure"

    @property
    def uses_imds(self) -> bool:
        return True

    def egress(self) -> Egress:
        return Egress(hosts=(_url_destination(self.url),), metadata=True)

    def manifest(self) -> dict[str, object]:
        return {"kind": "azure-key-vault", "url": self.url}


@dataclass(frozen=True, slots=True)
class AwsSecretsManager(_PullSourceBase):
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

    @property
    def platform(self) -> CloudPlatform:
        return "aws"

    @property
    def uses_imds(self) -> bool:
        return True

    def egress(self) -> Egress:
        return Egress(
            hosts=(f"secretsmanager.{self.region}.amazonaws.com:443",),
            metadata=True,
        )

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


@dataclass(frozen=True, slots=True)
class TpmSeal(_SecretSourceBase):
    """Generate a random key on first boot and seal it to a vTPM the operator trusts,
    unsealing it into ``/run/tundravm/credentials/<name>`` on subsequent boots.

    ``key-gen`` keeps the key in that vTPM's NV storage rather than on the disk, so a disk
    moved to another instance finds no key there, an image whose ``targets=`` boot another
    vTPM is refused, and a lost vTPM state loses the key. No PCR binds the seal today, so a
    firmware or kernel update that changes the PCRs still unseals the key, as does a
    changed image, and the runtime manifest records *pcrs* for future PCR enforcement.

    Must be the sole source of a :class:`Secret` (cannot be paired with
    :class:`OperatorPush` or pull sources, and cannot use ``refresh=``).

    - *platform*: the vTPMs it may seal to (:data:`TPM_PLATFORMS`): ``"azure"`` (the
      paravisor's), ``"gcp"`` (the hypervisor's) or ``"swtpm"`` (a local swtpm with
      persisted state, development only), one name or a list. Each instance seals its own
      key to the vTPM it boots on; by default (``None``) every vTPM the image's ``targets=``
      boot with is accepted, and naming some refuses a target that boots another. A
      production profile sealing to swtpm is a ``secret-tpm-on-swtpm`` warning.
    - *pcrs*: the PCRs the seal is to be bound to, ``()`` for the vTPM alone.
    - *recovery*: what happens when the vTPM state is lost. ``"none"`` is the only method
      today: the key is gone, and an encrypted volume using it is never reformatted for it.
    """

    _: KW_ONLY
    platform: TpmPlatform | Sequence[TpmPlatform] | None = None
    pcrs: Sequence[int] = ()
    recovery: Literal["none"] = "none"

    def __post_init__(self) -> None:
        if self.platform is None:
            self._check_pcrs()
            return
        named = (self.platform,) if isinstance(self.platform, str) else self.platform
        if not isinstance(named, Sequence) or not named:
            raise ValidationError(
                "TpmSeal: platform= names no vTPM.",
                hint=f"Name one of {', '.join(TPM_PLATFORMS)}, or a list of them.",
            )
        for name in named:
            if name not in TPM_PLATFORMS:
                raise ValidationError(
                    f"TpmSeal: platform {name!r} is not a vTPM tundravm knows.",
                    hint=f"Name one of: {', '.join(TPM_PLATFORMS)}.",
                )
        if len(set(named)) != len(named):
            raise ValidationError(
                "TpmSeal: platform= names a vTPM twice.", hint="List each platform once."
            )
        object.__setattr__(self, "platform", tuple(named))
        self._check_pcrs()

    def _check_pcrs(self) -> None:
        if isinstance(self.pcrs, (str, bytes)) or not isinstance(self.pcrs, Sequence):
            raise ValidationError(
                "TpmSeal: pcrs= takes a list of PCR indexes, e.g. [7].",
                hint="Pass pcrs=[7], or pcrs=[] to bind to the vTPM alone.",
            )
        object.__setattr__(self, "pcrs", tuple(self.pcrs))
        for pcr in self.pcrs:
            if isinstance(pcr, bool) or not isinstance(pcr, int) or not 0 <= pcr <= 23:
                raise ValidationError(
                    f"TpmSeal: PCR {pcr!r} is not an index in 0..23.",
                    hint="A TPM 2.0 has PCRs 0 to 23.",
                )
        if len(set(self.pcrs)) != len(self.pcrs):
            raise ValidationError(
                "TpmSeal: pcrs= names a PCR twice.",
                hint="List each PCR once.",
            )
        if self.recovery != "none":
            raise ValidationError(
                f"TpmSeal: recovery {self.recovery!r} is not offered.",
                hint="recovery='none' is the only method today: losing the vTPM state loses "
                "the sealed key. Use OperatorPush() for a key an operator can supply again.",
            )

    @property
    def platforms(self) -> tuple[TpmPlatform, ...]:
        """The vTPMs *platform* names, in order; empty when it names none (every one)."""
        if self.platform is None:
            return ()
        return (self.platform,) if isinstance(self.platform, str) else tuple(self.platform)

    def vtpms(self, targets: Sequence[str]) -> tuple[str, ...]:
        """The vTPMs an image built for *targets* seals to: the named ones, else the vTPM
        each target boots with."""
        if self.platforms:
            return self.platforms
        return tuple(dict.fromkeys(_TARGET_TPM[t] for t in targets if t in _TARGET_TPM))

    def refusal(self, targets: Sequence[str]) -> str | None:
        """Why *targets* cannot boot a secret sealed this way, or ``None`` when they can."""
        if self.platform is None:
            return None
        foreign = [t for t in targets if _TARGET_TPM.get(t) not in self.platforms]
        if not foreign:
            return None
        boots = ", ".join(f"{t} boots with {_TARGET_TPM.get(t, 'no vTPM')}" for t in foreign)
        seals = ", ".join(f"{p} ({TPM_PLATFORMS[p]})" for p in self.platforms)
        return f"it seals to {seals}, but {boots}"

    def egress(self) -> Egress | None:
        return None

    def manifest(self) -> dict[str, object]:
        """This source as the runtime manifest records it."""
        return {
            "kind": "tpm-seal",
            "platforms": list(self.platforms) if self.platform is not None else None,
            "pcrs": list(self.pcrs),
            "recovery": self.recovery,
        }


type SecretSource = OperatorPush | PullSource | SecretBinding | TpmSeal
"""Any delivery source a :class:`Secret` accepts in ``source=``."""

_SECRET_SOURCE_TYPES = (OperatorPush, *_PULL_SOURCE_TYPES, SecretBinding, TpmSeal)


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
    to also accept operator delivery). Pass ``source=TpmSeal(...)`` alone to generate a
    random key on first boot and persist it in vTPM NV storage across reboots.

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
                            "GcpSecretManager(...), AzureKeyVault(...), AwsSecretsManager(...), "
                            "TpmSeal(...) or source.secret(...).",
                        )
                if len(items) > 1 and any(isinstance(item, TpmSeal) for item in items):
                    raise ValidationError(
                        f"Secret {self.name!r}: TpmSeal(...) must be the sole source.",
                        hint="TpmSeal(...) generates and seals a random key in vTPM NV; pass "
                        f"Secret({self.name!r}, source=TpmSeal(...)) without other sources.",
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
                    "AwsSecretsManager(...), TpmSeal(...), or a list of pull/push sources.",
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
                    "OperatorPush() and TpmSeal(...) cannot be polled.",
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
    def tpm_seal(self) -> TpmSeal | None:
        """The :class:`TpmSeal` source when this secret is generated and vTPM-sealed, else
        ``None``."""
        first = self.sources[0]
        return first if isinstance(first, TpmSeal) else None

    @property
    def pull_sources(self) -> tuple[PullSource | SecretBinding, ...]:
        """The remote pull sources this secret fetches from, in priority order."""
        return tuple(s for s in self.sources if isinstance(s, (*_PULL_SOURCE_TYPES, SecretBinding)))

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
    ``GeneratedKey.hex("jwt", bytes=32)``.

    For values only the image's own services share (such as an Engine API JWT secret) or
    ephemeral per-boot signing/TLS keys, so nobody outside the guest ever holds them. A root
    oneshot (``tundravm-generated-<name>.service``, no network, no capabilities) writes the
    key to ``/run/tundravm/secrets/<name>`` (root-owned tmpfs, mode 0600), fresh every boot
    and kept if the unit runs again. A service binds it as it binds a :class:`Secret` (in
    argv, in ``environment=`` or with ``credentials=``), renders
    ``LoadCredential=<name>:/run/tundravm/secrets/<name>`` and requires the oneshot.

    Every key explicitly states its generation method and size/parameters:

    - :meth:`hex` — *bytes* random bytes as lowercase hex (``16..4096``)
    - :meth:`base64` — *bytes* random bytes as single-line base64 (``16..4096``)
    - :meth:`raw` — *bytes* raw binary bytes (``16..4096``)
    - :meth:`ed25519` — Ed25519 private key in PKCS#8 PEM
    - :meth:`ecdsa` — ECDSA private key in PKCS#8 PEM (``p256``, ``p384``, ``secp256k1``)
    - :meth:`rsa` — RSA private key in PKCS#8 PEM (``2048``, ``3072``, ``4096`` bits)
    """

    method: GeneratedKeyMethod
    bytes: int | None = None
    curve: EcdsaCurve | None = None
    bits: RsaBits | None = None

    def __init__(
        self,
        name: str,
        *,
        method: GeneratedKeyMethod,
        bytes: int | None = None,
        curve: EcdsaCurve | None = None,
        bits: RsaBits | None = None,
    ) -> None:
        if not isinstance(name, str) or not _NAME.fullmatch(name):
            raise ValidationError(
                f"GeneratedKey: {name!r} is not a key name.",
                hint="Use lower-case letters, digits, '-', '_' and '.': "
                "GeneratedKey.hex('jwt', bytes=32).",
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
            if (
                bytes is None
                or isinstance(bytes, bool)
                or not isinstance(bytes, int)
                or not 16 <= bytes <= 4096
            ):
                raise ValidationError(
                    f"GeneratedKey: bytes={bytes!r} must be an integer length in 16..4096.",
                    hint=f"Pass an explicit length: GeneratedKey.{method}({name!r}, bytes=32).",
                )
            resolved_bytes = bytes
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
            if not isinstance(curve, str) or curve not in _ECDSA_CURVES:
                raise ValidationError(
                    f"GeneratedKey: curve={curve!r} is not a supported ECDSA curve.",
                    hint=f"Use one of {', '.join(repr(c) for c in _ECDSA_CURVES)}.",
                )
            resolved_curve = curve
        else:
            if bytes is not None or curve is not None:
                raise ValidationError(
                    "GeneratedKey: method='rsa' takes bits=, not bytes= or curve=.",
                    hint=f"GeneratedKey.rsa({name!r}, bits=3072)",
                )
            if isinstance(bits, bool) or bits not in _RSA_BITS:
                raise ValidationError(
                    f"GeneratedKey: bits={bits!r} is not a supported RSA key size.",
                    hint=f"Use one of {', '.join(str(b) for b in _RSA_BITS)}.",
                )
            resolved_bits = bits
        object.__setattr__(self, "method", method)
        object.__setattr__(self, "bytes", resolved_bytes)
        object.__setattr__(self, "curve", resolved_curve)
        object.__setattr__(self, "bits", resolved_bits)
        Credential.__init__(self, name, f"{GENERATED_DIRECTORY}/{name}")

    @classmethod
    def hex(cls, name: str, *, bytes: int) -> GeneratedKey:
        """*bytes* random bytes encoded as lowercase hex without a trailing newline."""
        return cls(name, method="hex", bytes=bytes)

    @classmethod
    def base64(cls, name: str, *, bytes: int) -> GeneratedKey:
        """*bytes* random bytes encoded as single-line standard base64."""
        return cls(name, method="base64", bytes=bytes)

    @classmethod
    def raw(cls, name: str, *, bytes: int) -> GeneratedKey:
        """*bytes* raw binary random bytes."""
        return cls(name, method="raw", bytes=bytes)

    @classmethod
    def ed25519(cls, name: str) -> GeneratedKey:
        """An Ed25519 private key in PKCS#8 PEM format."""
        return cls(name, method="ed25519")

    @classmethod
    def ecdsa(cls, name: str, *, curve: EcdsaCurve) -> GeneratedKey:
        """An ECDSA private key in PKCS#8 PEM format on *curve*
        (``p256``, ``p384``, ``secp256k1``)."""
        return cls(name, method="ecdsa", curve=curve)

    @classmethod
    def rsa(cls, name: str, *, bits: RsaBits) -> GeneratedKey:
        """An RSA private key in PKCS#8 PEM format of *bits* (``2048``, ``3072``, ``4096``)."""
        return cls(name, method="rsa", bits=bits)

    def __repr__(self) -> str:
        if self.method in _SYMMETRIC_METHODS:
            return f"GeneratedKey.{self.method}({self.name!r}, bytes={self.bytes})"
        if self.method == "ed25519":
            return f"GeneratedKey.ed25519({self.name!r})"
        if self.method == "ecdsa":
            return f"GeneratedKey.ecdsa({self.name!r}, curve={self.curve!r})"
        return f"GeneratedKey.rsa({self.name!r}, bits={self.bits})"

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
