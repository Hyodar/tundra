"""The runtime contracts (volumes, secrets, ingress) checked and lowered onto today's stack.

An image's :class:`~tundravm.storage.Volume`, :class:`~tundravm.secrets.Secret` and ingress
values become the declarations the tools and systemd already understand:

- a volume is a ``Disk`` (``disk-setup``, found by its ``/dev/disk/by-id/`` name,
  formatted only while uninitialised), plus a boot step that creates the directories
  services bind, owned by them; encrypted volumes take their LUKS2 key from their
  :class:`~tundravm.secrets.Secret` at ``/run/tundravm/credentials/<secret>`` (and a
  ``TpmSeal`` secret lowers to a vTPM-persisted ``Key`` via ``key-gen``); on Azure a udev
  rule gives that name to the data disk at the volume's LUN (its position, or the LUN the
  lockfile pins once locked);
- the secrets are entries of one ``Secrets`` block whose targets are files under
  ``/run/tundravm/credentials``, written by the attested endpoint on a session whose TLS
  key a fresh quote bound (for ``OperatorPush``), pulled by ``secret-fetch`` (for pull
  sources), or generated and sealed in vTPM NV by ``key-gen`` (for ``TpmSeal``), plus one
  boot unit per required secret that finishes once it has arrived;
- a :class:`~tundravm.secrets.GeneratedKey` is a root boot oneshot that generates a secret
  or key under ``/run/tundravm/secrets``, which every service binding it requires;
- any operator-pushed secret (including an operator-pushed volume key), an ``AttestedTLS``
  ingress, or firewall modes brings the control plane: that ``Secrets`` block is the
  attested endpoint on the management port (evidence, credentials, the operator's SSH key),
  and ``SshAccess(from_delivery=True)`` lets only that key in, as root, or as the
  ``Login(owner=True)`` of an ``SshAccess`` declaring logins, where root takes none. On a
  TDX boot the endpoint takes SSH keys (root's and a login's) only from an owner an
  encrypted volume's copy confirmed, so a TDX image without an operator-pushed encrypted
  volume gets no delivered SSH key at all (bake them with ``SshAccess(keys=)``);
- an ingress is a ``socat`` TLS relay unit with its firewall port; an ``AttestedTLS`` one
  also has a root oneshot making its key pair and certificate each boot, which the relay
  reads as credentials and the endpoint's quotes bind;
- a ``Login(keys=Secret(...))`` adds that secret, which the endpoint also writes to the
  login's ``authorized_keys.d`` file, on TDX from a confirmed owner only;
- each profile's endpoint takes, and its boot waits for, only the secrets its own units read
  (:func:`reads`), so a development profile whose observability stays in the guest never
  waits for the export's credential;
- ``/etc/tundravm/runtime.json`` records all of it for the tools that deliver.

Nothing here writes a secret or a key into the image.
"""

from __future__ import annotations

import dataclasses
import json
import posixpath
import shlex
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, cast

from tundravm._location import declared_at, display_location
from tundravm._modules import attested_tls, container_ssh
from tundravm._modules import tdxs as _tdxs
from tundravm._modules.base import RUNTIME_MANIFEST
from tundravm._modules.init import HELD_TARGET
from tundravm._platforms import azure
from tundravm.declarative import model as dm
from tundravm.declarative import utils as du
from tundravm.declarative._network import EGRESS_RESOLVE_UNIT
from tundravm.declarative.systemd import Dynamic, Hardening, Root
from tundravm.errors import ValidationError
from tundravm.models import HostsEntry

from ._component import Component, composed
from ._ingress import TLS, AttestedTLS
from ._secrets import (
    CREDENTIALS_DIRECTORY,
    GENERATED_DIRECTORY,
    RUNTIME_DIRECTORY,
    TPM_PLATFORMS,
    GeneratedKey,
    PullSource,
    Secret,
    SecretBinding,
)
from ._service import Service
from ._storage import Volume, VolumeDirectory
from ._values import MANAGEMENT_PORT, Egress, egress_host, host_entries

if TYPE_CHECKING:
    from tundravm.components.access import Login
    from tundravm.components.container import Container

__all__ = [
    "CONTROL_PLANE",
    "RUNTIME_FRAGMENT",
    "RUNTIME_MANIFEST",
    "SECRETS_PULL_CONFIG",
    "SECRETS_PULL_HOSTS",
    "SECRET_FETCH_BIN",
    "SECRET_FETCH_UNIT",
    "SECRET_FETCH_USER",
    "Reads",
    "Runtime",
    "RuntimeFragment",
    "bound",
    "check_bindings",
    "account_groups",
    "check_owner_login",
    "container_ports",
    "key_files",
    "reads",
    "services_of",
]

"""What the image needs at run time, for the tools that deliver it."""

SECRETS_PULL_CONFIG = "/etc/tundravm/secrets-pull.json"
"""Declarative manifest of pull-delivered secrets and volumes for the in-guest fetcher."""

SECRETS_PULL_HOSTS = "secrets-pull-proxy"
"""The ``Hosts`` declaration mapping secret-pull proxy names to fixed addresses."""

SECRET_FETCH_USER = "secret-fetch"
"""Dedicated system user whose sockets are permitted to reach configured secret pull sources."""

SECRET_FETCH_BIN = "/usr/bin/secret-fetch"
"""Where the in-guest pull client binary is installed when any secret or volume pulls."""

SECRET_FETCH_UNIT = "tundravm-secret-fetch.service"
"""The sandboxed systemd service that pulls configured secrets and attested volume keys."""

CONTROL_PLANE = "tundravm"
"""The ``Secrets`` block that is the control plane: the attested endpoint."""


class RuntimeFragment(dm.Fragment):
    """The fragment the runtime contracts lower into: shipped by tundravm, so lint reads
    its units as the library's, like any :mod:`tundravm.components` fragment."""

    __slots__ = ()


RUNTIME_FRAGMENT = "tundravm-runtime"
"""Its name, which the tree's ``mkosi.conf.d`` file for its packages carries."""


def services_of(items: Iterable[object]) -> Iterator[Service]:
    """Every public :class:`Service` in *items*, components expanded."""
    for item in items:
        if isinstance(item, Service):
            yield item
        elif isinstance(item, Component):
            yield from services_of(composed(item))


class _ProfileLike(Protocol):
    @property
    def add(self) -> Sequence[object]: ...
    @property
    def changes(self) -> Sequence[object]: ...


class _ImageLike(Protocol):
    @property
    def services(self) -> Sequence[Service]: ...
    @property
    def components(self) -> Sequence[Component]: ...
    @property
    def ssh(self) -> object: ...
    @property
    def observability(self) -> object: ...
    @property
    def profiles(self) -> Mapping[str, _ProfileLike]: ...
    @property
    def ingress(self) -> Sequence[AttestedTLS | TLS]: ...
    @property
    def volumes(self) -> Sequence[Volume]: ...
    @property
    def secrets(self) -> Sequence[Secret]: ...


def _image_items(image: object) -> tuple[object, ...]:
    """The services and components of the image and of every profile it declares, each
    profile's edits of them included."""
    from ._change import Edit

    img = cast(_ImageLike, image)
    items: list[object] = [*img.services, *img.components]
    if img.ssh is not None:
        items.append(img.ssh)
    if img.observability is not None:
        items.append(img.observability)
    for profile in img.profiles.values():
        items.extend(profile.add)
        items.extend(change.edited for change in profile.changes if isinstance(change, Edit))
    return tuple(items)


def _image_services(image: object) -> tuple[Service, ...]:
    """The services of the image and of every profile it declares, each profile's edits of
    them included."""
    return tuple(services_of(_image_items(image)))


def _logins(items: Iterable[object]) -> Iterator[du.Login]:
    """Every ``Login`` of an ``SshAccess`` in *items*, components expanded."""
    from tundravm.components.access import SshAccess

    for item in items:
        if isinstance(item, SshAccess):
            yield from item.logins
        elif isinstance(item, Component):
            yield from _logins(composed(item))


def _every_container(items: Iterable[object]) -> Iterator[Container]:
    """Every ``Container`` in *items*, components expanded."""
    from tundravm.components.container import Container

    for item in items:
        if isinstance(item, Container):
            yield item
        elif isinstance(item, Component):
            yield from _every_container(composed(item))


def account_groups(image: object) -> frozenset[str]:
    """The groups an account makes for itself: each ``Login``'s (useradd's own group) and
    each ``Container``'s, which a ``group=`` directory may name and nothing declares again."""
    items = _image_items(image)
    return frozenset(
        (*(login.name for login in _logins(items)), *(c.group for c in _every_container(items)))
    )


def container_binds(image: object) -> tuple[tuple[VolumeDirectory, str, bool], ...]:
    """``(directory, container's group, writable)`` of each volume directory a container
    binds (``Bind(data.directory("input"))``)."""
    return tuple(
        (item.directory, container.group, item.writable)
        for container in _every_container(_image_items(image))
        for item in container.binds
        if item.directory is not None
    )


def _containers(items: Iterable[object]) -> Iterator[Container]:
    """Every ``Container`` running an sshd (``ssh=``) in *items*, components expanded."""
    from tundravm.components.container import Container

    for item in items:
        if isinstance(item, Container):
            if item.ssh is not None:
                yield item
        elif isinstance(item, Component):
            yield from _containers(composed(item))


def key_files(image: object) -> tuple[tuple[str, str, str | None], ...]:
    """``(secret, path, key_options)`` for each ``Login(keys=Secret(...))`` and
    ``ContainerSsh(keys=Secret(...))``: the attested endpoint also writes that secret, a
    public key list, to the login's ``authorized_keys`` file (with its options) or the
    container's keys directory."""
    items = _image_items(image)
    logins = [
        (login.keys.name, login.key_file, login.options)
        for login in _logins(items)
        if isinstance(login.keys, Secret)
    ]
    containers = [
        (container.ssh.keys.name, container_ssh.authorized_keys(container.name), None)
        for container in _containers(items)
        if container.ssh is not None and isinstance(container.ssh.keys, Secret)
    ]
    return tuple(dict.fromkeys((*logins, *containers)))


def container_owners(image: object) -> tuple[str, ...]:
    """The containers whose sshd takes the owner's key (``ContainerSsh(owner=True)``)."""
    return tuple(
        sorted(
            container.name
            for container in _containers(_image_items(image))
            if container.ssh is not None and container.ssh.owner
        )
    )


def container_ports(image: object) -> tuple[tuple[str, int], ...]:
    """``(name, port)`` of each container's sshd, whose host keys every quote binds."""
    found = {
        container.name: container.ssh.port
        for container in _containers(_image_items(image))
        if container.ssh is not None
    }
    return tuple(sorted(found.items()))


def check_owner_login(image: object, ssh: object) -> None:
    """Refuse a ``Login(owner=True)`` outside the image's own ``SshAccess``: the control plane
    hands the owner's key only to the one in ``components=``."""
    from tundravm.components.access import SshAccess

    own = {login.name for login in ssh.logins} if isinstance(ssh, SshAccess) else set()
    for login in _logins(_image_items(image)):
        if login.owner and login.name not in own:
            raise ValidationError(
                f"Login {login.name}: owner=True takes the key attest hands over, which only "
                "the image's own SshAccess receives, and this one is declared elsewhere.",
                hint="Pass its SshAccess in Image(components=[...]).",
            )


def _first[T: (Volume, Secret)](kind: str, found: dict[str, T], value: T) -> None:
    known = found.setdefault(value.name, value)
    if known != value:
        where = [display_location(declared_at(v)) for v in (known, value)]
        lines = f" (at {where[0]} and {where[1]})" if all(where) else ""
        named = f'{type(value).__name__}("{value.name}")'
        raise ValidationError(
            f"Image: two different values are {named}{lines}: {known!r} and {value!r}.",
            hint=f"Declare it once, {value.name} = {named[:-1]}, ...), and pass that value "
            "everywhere it is used.",
        )


def bound(image: object) -> tuple[tuple[Volume, ...], tuple[Secret, ...]]:
    """The volumes the image's services keep state on and the secrets they bind (each
    encrypted volume's key and each ``TLS`` certificate too), in order of first use: what
    ``image.volumes`` and ``image.secrets`` are."""
    img = cast(_ImageLike, image)
    volumes: dict[str, Volume] = {}
    secrets: dict[str, Secret] = {}

    def record_volume(volume: Volume) -> None:
        _first("volume", volumes, volume)
        if volume.key is not None:
            _first("secret", secrets, volume.key)

    for service in _image_services(img):
        for directory in service.volume_directories:
            record_volume(directory.volume)
        for secret in service.secrets:
            _first("secret", secrets, secret)
    for login in _logins(_image_items(img)):
        if isinstance(login.keys, Secret):
            _first("secret", secrets, login.keys)
    for container in _containers(_image_items(img)):
        if container.ssh is not None and isinstance(container.ssh.keys, Secret):
            _first("secret", secrets, container.ssh.keys)
    for directory, _group, _writable in container_binds(img):
        record_volume(directory.volume)
    for way in img.ingress:
        if isinstance(way, TLS):
            _first("secret", secrets, way.certificate)
    return tuple(volumes.values()), tuple(secrets.values())


@dataclass(frozen=True, slots=True)
class Reads:
    """What one profile's units read of the image's secrets: the secrets, in the image's
    order, and the services that bind them."""

    secrets: tuple[Secret, ...] = ()
    services: tuple[Service, ...] = ()


def reads(image: object, items: Iterable[object], services: Iterable[Service]) -> Reads:
    """The secrets of ``image.secrets`` one profile reads: what its *services* bind, every
    encrypted volume's key, the keys a ``Login`` or a container's sshd among its *items*
    takes, and each ``TLS`` certificate. A secret nothing there reads stays out: the
    profile's endpoint does not take it and its boot does not wait for it."""
    img = cast(_ImageLike, image)
    items, services = tuple(items), tuple(services)
    names = {secret.name for service in services for secret in service.secrets}
    names.update(volume.key.name for volume in img.volumes if volume.key is not None)
    names.update(login.keys.name for login in _logins(items) if isinstance(login.keys, Secret))
    names.update(
        container.ssh.keys.name
        for container in _containers(items)
        if container.ssh is not None and isinstance(container.ssh.keys, Secret)
    )
    names.update(way.certificate.name for way in img.ingress if isinstance(way, TLS))
    return Reads(
        tuple(secret for secret in img.secrets if secret.name in names),
        tuple(service for service in services if service.secrets),
    )


def check_bindings(image: object) -> None:
    """Every shared directory says who shares it, and no service exposes what an ingress
    fronts."""
    img = cast(_ImageLike, image)
    services = _image_services(img)
    owners: dict[str, list[str]] = {}
    for service in services:
        for state in service.volume_directories:
            owners.setdefault(state.path, []).append(service.name)
            if len(set(owners[state.path])) > 1 and state.group is None:
                raise ValidationError(
                    f"Image: {state.path} is the state of {' and '.join(owners[state.path])}, "
                    "but says nothing about sharing it.",
                    hint="Give each service its own directory, or share one through a group: "
                    "volume.directory(name, group='eth').",
                )
    exposed = {
        (port.port, port.protocol): service.name for service in services for port in service.expose
    }
    for way in img.ingress:
        owner = exposed.get((way.upstream.port, "tcp"))
        if owner is not None:
            raise ValidationError(
                f"Image: {type(way).__name__}({way.port}) fronts {way.upstream.url}, but "
                f"service {owner!r} also exposes port {way.upstream.port}, so the ingress "
                "is not the only path to it.",
                hint=f"Drop expose=[TCP({way.upstream.port})] from {owner!r}.",
            )
        if (way.port, "tcp") in exposed:
            raise ValidationError(
                f"Image: ingress port {way.port} is also exposed by service "
                f"{exposed[(way.port, 'tcp')]!r}.",
                hint="Drop the port from the service's expose=: the ingress opens it.",
            )


@dataclass(slots=True)
class Runtime:
    """The runtime contracts of one image, ready to lower."""

    volumes: tuple[Volume, ...]
    secrets: tuple[Secret, ...]
    """Every secret some profile reads: with one, every profile runs the endpoint."""
    ingress: tuple[AttestedTLS | TLS, ...]
    services: tuple[Service, ...]
    tools: dm.Git | dm.Local
    rootfs: str
    key_files: tuple[tuple[str, str, str | None], ...] = ()
    """``(secret, path, key_options)``: a login's or a container's delivered keys, written to its
    ``authorized_keys`` file (``0644``: Dropbear/sshd reads it as the login) beside the secret's own
    location."""
    containers: tuple[tuple[str, int], ...] = ()
    """``(name, port)`` of each container's sshd, whose host keys the quote binds."""
    container_owners: tuple[str, ...] = ()
    """The containers whose sshd takes the owner's key beside the account that does."""
    binds: tuple[tuple[VolumeDirectory, str, bool], ...] = ()
    """``(directory, group, writable)``: a volume directory a container binds, which its
    group may traverse (and write, when *writable*)."""
    ssh: Component | None = None
    """The image's own ``SshAccess``, which the control plane runs with ``from_delivery``
    on instead of a second one."""
    switchable: bool = False
    """The firewall has modes, which an operator switches over the attested endpoint."""
    azure: bool = False
    """The image targets Azure: each volume is the data disk at its LUN. Lowering numbers
    them by position; compiling against a lockfile keeps the LUNs it pins (``volumes``)."""
    filtered: bool = True
    """The image's firewall filters outbound traffic (not ``Network(egress=Open())``)."""
    read: Reads = Reads()
    """What the image's own profile reads, which its endpoint takes, its boot waits for and
    its manifest records; every other profile edits them to its own (:meth:`changes`)."""

    @property
    def owner_login_obj(self) -> Login | None:
        """The ``Login(owner=True)`` of the image's ``SshAccess``, which takes the owner's key
        instead of root."""
        from tundravm.components.access import SshAccess

        if not isinstance(self.ssh, SshAccess):
            return None
        return next((login for login in self.ssh.logins if login.owner), None)

    @property
    def owner_login(self) -> str | None:
        """The name of :attr:`owner_login_obj`, or ``None``."""
        owner = self.owner_login_obj
        return owner.name if owner is not None else None

    def terminal(self, development: bool) -> bool:
        """Whether the owner login's delivered key may have a terminal: in a *development*
        build, when the login has ``dev=True`` commands."""
        from tundravm.components.access import SshAccess

        if not development or not isinstance(self.ssh, SshAccess):
            return False
        return any(login.owner and login.developed for login in self.ssh.logins)

    @property
    def root_delivery(self) -> bool:
        """Whether root takes the delivered key: unless the image's ``SshAccess`` declares a
        login and does not ask for it with ``from_delivery=True``."""
        from tundravm.components.access import SshAccess

        if not isinstance(self.ssh, SshAccess) or not self.ssh.logins:
            return True
        return bool(self.ssh.from_delivery)

    @property
    def control_plane(self) -> bool:
        """Whether the image runs the attested endpoint: an operator-pushed secret
        (including an operator-pushed volume key), an attested TLS ingress whose
        certificate its quotes bind, or firewall modes to switch."""
        return (
            any(secret.allows_push for secret in self.secrets)
            or bool(self.attested)
            or self.switchable
        )

    def pull_sources_of(self, secrets: Iterable[Secret]) -> tuple[PullSource | SecretBinding, ...]:
        """Every distinct pull source referenced by *secrets*."""
        found: list[PullSource | SecretBinding] = []
        for secret in secrets:
            for source in secret.pull_sources:
                if source not in found:
                    found.append(source)
        return tuple(found)

    def has_pull(self, secrets: Iterable[Secret]) -> bool:
        """Whether *secrets* pulls from an external source."""
        return bool(self.pull_sources_of(secrets))

    def pull_egress(self, secrets: Iterable[Secret]) -> Egress | None:
        """Combined egress required by the pull sources of *secrets*, or ``None`` when
        there are none."""
        combined: Egress | None = None
        for source in self.pull_sources_of(secrets):
            part = source.egress()
            combined = part if combined is None else combined | part
        return combined

    def pull_proxy_hosts(self, secrets: Iterable[Secret]) -> tuple[HostsEntry, ...]:
        """``/etc/hosts`` entries required by TLS/passthrough proxies on pull sources."""
        entries: list[HostsEntry] = []
        for source in self.pull_sources_of(secrets):
            for entry in source.proxy_hosts():
                if entry not in entries:
                    entries.append(entry)
        return tuple(entries)

    def pull_proxy_addresses(self) -> tuple[str, ...]:
        """Fixed IP addresses of every proxy used by any pull source across the image."""
        addresses: list[str] = []
        for source in self.pull_sources_of(self.secrets):
            proxy = source.proxy_value
            if proxy is not None and proxy.address not in addresses:
                addresses.append(proxy.address)
        return tuple(addresses)

    @property
    def attested(self) -> tuple[AttestedTLS, ...]:
        """The attested TLS ingress, in port order: the quote binds each one's key."""
        return tuple(
            sorted(
                (way for way in self.ingress if isinstance(way, AttestedTLS)),
                key=lambda way: way.port,
            )
        )

    def _profile_secrets(self, resolved: dm.Resolved) -> tuple[Secret, ...]:
        """The secrets active in *resolved*, from its runtime manifest when present."""
        manifest_file = next(
            (
                item
                for item in resolved.items
                if isinstance(item, dm.File) and item.path == RUNTIME_MANIFEST
            ),
            None,
        )
        if manifest_file is not None and isinstance(manifest_file.content, str):
            payload = json.loads(manifest_file.content)
            names = {entry["name"] for entry in payload.get("secrets", ())}
            return tuple(secret for secret in self.secrets if secret.name in names)
        return self.read.secrets

    def check(self, resolved: dm.Resolved) -> tuple[dm.Diagnostic, ...]:
        """Runtime trust and portability diagnostics: ``volume-unencrypted``,
        ``secret-tpm-on-cloud``, ``secret-source-target-gap`` and ``secret-imds-trust``."""
        found: list[dm.Diagnostic] = []
        for volume in self.volumes:
            if not volume.is_encrypted and resolved.production:
                found.append(
                    dm.Diagnostic(
                        "volume-unencrypted",
                        "warning",
                        f"volume {volume.name!r} is unencrypted (Volume.unencrypted): "
                        "its disk is stored in plaintext on the host",
                        subject=volume.name,
                        location=display_location(declared_at(volume)),
                        hint="Use Volume.encrypted(name, key=Secret(...)) for data that must "
                        "stay confidential from the host, or keep Volume.unencrypted(...) when "
                        "the disk holds only public or regenerable state.",
                    )
                )
        for secret in self._profile_secrets(resolved):
            if secret.tpm_seal is not None:
                seal = secret.tpm_seal
                vtpms = seal.vtpms(resolved.targets)
                if "swtpm" in vtpms and resolved.production:
                    found.append(
                        dm.Diagnostic(
                            "secret-tpm-on-swtpm",
                            "warning",
                            f"secret {secret.name!r} seals to swtpm on the qemu target, "
                            "which the host controls",
                            subject=secret.name,
                            location=display_location(declared_at(secret)),
                            hint="Build the production profile for a cloud target, or name "
                            'the vTPMs you trust: TpmSeal(platform=["azure", "gcp"]).',
                        )
                    )
                clouds = [p for p in vtpms if p in resolved.targets]
                if clouds:
                    found.append(
                        dm.Diagnostic(
                            "secret-tpm-on-cloud",
                            "info",
                            f"secret {secret.name!r} is sealed to "
                            f"{'; '.join(TPM_PLATFORMS[p] for p in clouds)}, and today's "
                            "key-gen binds it to no PCR",
                            subject=secret.name,
                            location=display_location(declared_at(secret)),
                            hint="To release the secret only to an instance that attested, "
                            "use OperatorPush() (an operator sends it each boot) or "
                            "AttestedPull(url, audience=...) (a key broker does, unattended).",
                        )
                    )
                continue
            pull_sources = secret.pull_sources
            if not secret.allows_push and not any(
                source.platform is None for source in pull_sources
            ):
                covered = {
                    source.platform for source in pull_sources if source.platform is not None
                }
                missing = [target for target in resolved.targets if target not in covered]
                if missing:
                    found.append(
                        dm.Diagnostic(
                            "secret-source-target-gap",
                            "warning",
                            f"secret {secret.name!r} has no source for target(s) "
                            f"{', '.join(missing)}",
                            subject=secret.name,
                            location=display_location(declared_at(secret)),
                            hint="Add a source for the uncovered target, add a cloud-agnostic "
                            "source (OperatorPush(), AttestedPull(url, audience=...) or "
                            "Vault(url, auth='tdx')), or narrow Image(targets=[...]).",
                        )
                    )
            imds = [source for source in pull_sources if source.uses_imds]
            if imds:
                kinds = ", ".join(dict.fromkeys(str(source.manifest()["kind"]) for source in imds))
                found.append(
                    dm.Diagnostic(
                        "secret-imds-trust",
                        "info",
                        f"secret {secret.name!r} pulls through cloud metadata identity ({kinds}), "
                        "which trusts the cloud platform rather than a hardware TDX quote",
                        subject=secret.name,
                        location=display_location(declared_at(secret)),
                        hint="To gate release on hardware TDX attestation, use "
                        "AttestedPull(url, audience=...) or Vault(url, auth='tdx').",
                    )
                )
        return tuple(found)

    # ── Per service ──────────────────────────────────────────────────

    def waits(self, service: Service) -> tuple[str, ...]:
        """The boot units *service* waits for: its required secrets, the generated ones and
        its volume."""
        units = [secret.ready.unit for secret in service.secrets if secret.required]
        units += [item.unit for item in service.bindings if isinstance(item, GeneratedKey)]
        units += [item.ready.unit for item in service.volume_directories]
        return tuple(dict.fromkeys(units))

    def optional(self, service: Service) -> tuple[str, ...]:
        """``SetCredential=`` lines: an optional secret reads as one newline until it
        arrives. systemd refuses an empty ``SetCredential=`` value (``Invalid syntax``), and
        without the fallback a missing ``LoadCredential=`` file fails the start."""
        return tuple(f"{s.name}:\\n" for s in service.secrets if not s.required)

    # ── The image ────────────────────────────────────────────────────

    def generated(self) -> tuple[GeneratedKey, ...]:
        """The generated keys the services bind, one per name, in order of first use."""
        found: dict[str, GeneratedKey] = {}
        for service in self.services:
            for item in service.bindings:
                if not isinstance(item, GeneratedKey):
                    continue
                known = found.setdefault(item.name, item)
                if known != item:
                    raise ValidationError(
                        f"Image: two different generated keys are called {item.name!r}: "
                        f"{known!r} and {item!r}.",
                        hint="Declare the GeneratedKey once and pass that value to every "
                        "service that reads it.",
                    )
        return tuple(found.values())

    def declarations(self) -> tuple[dm.Declaration | Component, ...]:
        """Everything the contracts add to the image (a component is lowered as one)."""
        found: list[dm.Declaration | Component] = []
        if self.owner_login is not None and not self.control_plane:
            raise ValidationError(
                f"Login {self.owner_login}: owner=True takes the key attest hands over, and "
                "this image runs no attested endpoint to take it.",
                hint="Give the image a Volume.encrypted(..., key=Secret(...)), whose owner it is, "
                "or keys= of its own.",
            )
        for name in self.container_owners:
            if not self.control_plane or not (self.root_delivery or self.owner_login):
                raise ValidationError(
                    f"Container({name!r}): ContainerSsh(owner=True) takes the key attest hands "
                    "over, and "
                    + (
                        "this image runs no attested endpoint to take it."
                        if not self.control_plane
                        else "this image's SshAccess hands it to no account."
                    ),
                    hint="Give the image a Volume.encrypted(..., key=Secret(...)) and a "
                    "Login(owner=True), or keys= of its own.",
                )
        if (
            self.volumes
            or self.control_plane
            or any(secret.tpm_seal is not None for secret in self.secrets)
        ):
            found.append(dm.RuntimeTools(self.tools))
        found.extend(self.tpm_keys(self.read.secrets))
        for volume in self.volumes:
            found.extend(self.volume(volume))
        if self.azure and self.volumes:
            luns = azure.assign_luns({}, [volume.name for volume in self.volumes])
            rules = azure.volume_rules({v.serial: luns[v.name] for v in self.volumes})
            found.append(dm.File(azure.VOLUME_RULES_PATH, rules))
        found.extend(_generate(item) for item in self.generated())
        if self.control_plane:
            found.extend(self.delivery())
        found.extend(self.waits_for(self.read.secrets))
        if self.has_pull(self.secrets):
            found.append(dm.User(SECRET_FETCH_USER, system=True))
            go = dm.Go(package="./cmd/secret-fetch", output="secret-fetch")
            found.append(
                dm.Build(
                    "secret-fetch",
                    self.tools,
                    using=go,
                    install=(dm.Install(go.artifact, SECRET_FETCH_BIN),),
                )
            )
        pull_cfg = self.pull_config(self.read)
        if pull_cfg is not None:
            found.append(dm.File(SECRETS_PULL_CONFIG, pull_cfg))
        pull_hosts = self.pull_proxy_hosts(self.read.secrets)
        if pull_hosts:
            found.append(dm.Hosts(SECRETS_PULL_HOSTS, pull_hosts))
        pull_svc = self.pull_service(self.read)
        if pull_svc is not None:
            found.append(pull_svc)
        found.extend(self.pull_appliers(self.read))
        if self.attested:
            found.append(dm.File(attested_tls.SCRIPT_PATH, attested_tls.SCRIPT, mode=0o755))
        for way in self.ingress:
            found.extend(self.relay(way))
        if self.volumes or self.secrets or self.ingress:
            found.append(dm.File(RUNTIME_MANIFEST, self.manifest(self.read)))
        return tuple(found)

    def tpm_keys(self, secrets: Iterable[Secret]) -> Iterator[dm.Key]:
        """The vTPM-persisted ``Key`` of each ``TpmSeal`` secret in *secrets*, writing to
        ``/run/tundravm/credentials/<name>``."""
        for secret in secrets:
            if secret.tpm_seal is not None:
                yield dm.Key(secret.name, output=secret.location, persist_in_tpm=True)

    def volume(self, volume: Volume) -> Iterator[dm.Declaration]:
        """The disk (LUKS2 when encrypted, plain ext4 when unencrypted) and the step that
        prepares the directories."""
        key = volume.key
        if key is None:
            disk_key: dm.Ref | Path | None = None
            waits = False
        elif key.tpm_seal is not None:
            disk_key = dm.Key.ref(key.name)
            waits = False
        else:
            disk_key = Path(key.location)
            waits = True
        yield dm.Disk(
            volume.name,
            mount=volume.mount,
            device=volume.device,
            key=disk_key,
            format="on_initialize",
            directories=(),
            owner=volume.pins_owner,
            waits=waits,
        )
        lines = [f"# tundravm: the directories services keep on volume {volume.name}"]
        for path, (owner, group, mode) in sorted(self.directories(volume).items()):
            lines.append(
                f"/usr/bin/install -d -o {owner} -g {group} -m {mode:04o} {shlex.quote(path)}"
            )
        yield dm.BootStep(volume.step, "\n".join(lines) + "\n", after=(dm.Ready("disks"),))

    def directories(self, volume: Volume) -> dict[str, tuple[str, str, int]]:
        """``path -> (owner, group, mode)`` of each directory a service binds on *volume*."""
        found: dict[str, tuple[str, str, int]] = {}
        users: dict[str, set[str]] = {}
        for service, state in (
            (each, state) for each in self.services for state in each.volume_directories
        ):
            if state.volume != volume:
                continue
            user = service.user or service.stem
            users.setdefault(state.path, set()).add(user)
            if state.group is None:
                found[state.path] = (user, user, state.mode)
            elif len(users[state.path]) == 1:
                found[state.path] = (user, state.group, state.mode)
            else:
                found[state.path] = ("root", state.group, state.mode)
        binders: dict[str, str] = {}
        for directory, group, writable in self.binds:
            if directory.volume != volume:
                continue
            first = binders.setdefault(directory.path, group)
            if first != group:
                raise ValidationError(
                    f"Image: {directory.path} is bound by containers {first} and {group}, "
                    "and only one container's group can own it.",
                    hint="Give each container a directory of its own.",
                )
            owner = found.get(directory.path, (group,))[0]
            found[directory.path] = (owner, group, 0o2770 if writable else 0o2750)
        return found

    def delivery(self) -> Iterator[dm.Declaration | Component]:
        """The control plane: the attested endpoint, SSH for the delivered key (root's, or the
        owner login's), and the credential waits of the required secrets; an optional secret
        has none, so the boot completes without it."""
        from tundravm.components.access import SshAccess

        owner = self.owner_login_obj
        yield dm.Secrets(
            CONTROL_PLANE,
            entries=self.entries(self.read.secrets),
            port=MANAGEMENT_PORT,
            ssh_directory="/root/.ssh" if self.root_delivery else None,
            ssh_key_path=None,
            ssh_login=owner.name if owner is not None else None,
            ssh_authorized_keys=owner.key_file if owner is not None else None,
            ssh_command=owner.program_path if owner is not None else None,
            attested_tls=tuple(way.port for way in self.attested),
            containers=self.containers,
            container_owners=self.container_owners,
        )
        if isinstance(self.ssh, SshAccess):
            yield dataclasses.replace(self.ssh, from_delivery=self.root_delivery)
        else:
            yield SshAccess(from_delivery=True)

    def entries(self, secrets: Iterable[Secret]) -> tuple[dm.Secret, ...]:
        """The endpoint's entry of each operator-pushed secret in *secrets*: its credential
        file, and the ``authorized_keys`` files of the logins and containers it is the keys
        of."""
        return tuple(
            dm.Secret(
                secret.name,
                (
                    dm.SecretFile(secret.location, mode=0o600),
                    *(
                        dm.SecretFile(p, mode=0o644, key_options=opts)
                        for s, p, opts in self.key_files
                        if s == secret.name
                    ),
                ),
                required=secret.required,
            )
            for secret in secrets
            if secret.allows_push
        )

    def waits_for(self, secrets: Iterable[Secret]) -> Iterator[dm.Task]:
        """The boot unit of each required one of *secrets*, which finishes once it arrived."""
        volume_keys = {volume.key.name for volume in self.volumes if volume.key is not None}
        for secret in secrets:
            if secret.required:
                held = secret.name in volume_keys and secret.tpm_seal is None
                yield _wait(
                    secret.ready.unit,
                    f"Wait for secret {secret.name}",
                    f"until [ -e {shlex.quote(secret.location)} ]; do sleep 1; done",
                    wanted_by=HELD_TARGET if held else None,
                )

    def bound_units(self, read: Reads) -> dict[str, list[str]]:
        """Map each secret name to the sorted list of systemd units that bind it."""
        bound: dict[str, list[str]] = {}
        for volume in self.volumes:
            if volume.key is not None:
                bound.setdefault(volume.key.name, []).append("runtime-init-disks.service")
        for service in read.services:
            for secret in service.secrets:
                bound.setdefault(secret.name, []).append(service.unit_name)
        for way in self.ingress:
            if isinstance(way, TLS):
                bound.setdefault(way.certificate.name, []).append(way.unit)
        return {name: sorted(set(units)) for name, units in bound.items()}

    def pull_config(self, read: Reads) -> str | None:
        """``/etc/tundravm/secrets-pull.json`` for the profile reading *read*, or ``None``
        when nothing pulls."""
        if not self.has_pull(read.secrets):
            return None
        units_by_secret = self.bound_units(read)
        secrets = []
        for secret in read.secrets:
            if not secret.pull_sources:
                continue
            entry: dict[str, object] = {
                "name": secret.name,
                "required": secret.required,
                "location": secret.location,
                "allows_push": secret.allows_push,
                "key_files": [p for s, p, _ in self.key_files if s == secret.name],
                "sources": [source.manifest() for source in secret.pull_sources],
            }
            if secret.refresh_seconds is not None:
                entry["refresh_seconds"] = secret.refresh_seconds
                entry["on_change"] = secret.on_change
                entry["units"] = units_by_secret.get(secret.name, [])
            secrets.append(entry)
        payload: dict[str, object] = {"schema": 1, "secrets": secrets}
        return json.dumps(payload, indent=2, sort_keys=True) + "\n"

    def pull_appliers(self, read: Reads) -> tuple[dm.Declaration, ...]:
        """Unprivileged-triggered path/service appliers for secrets with ``refresh=`` and
        ``on_change="reload" | "restart"``.

        ``secret-fetch`` stays unprivileged and writes ``.changed-<name>`` beside the
        credential only on a subsequent refresh whose bytes differ; systemd's ``.path``
        unit then runs the zero-network root oneshot that reloads or restarts only the
        exact units bound to that secret.
        """
        units_by_secret = self.bound_units(read)
        found: list[dm.Declaration] = []
        for secret in read.secrets:
            if secret.refresh_seconds is None or secret.on_change == "none":
                continue
            targets = tuple(units_by_secret.get(secret.name, ()))
            if not targets:
                continue
            stem = f"tundravm-secret-apply-{secret.name}"
            marker = f"{CREDENTIALS_DIRECTORY}/.changed-{secret.name}"
            path_text = (
                "[Unit]\n"
                f"Description=Watch for rotation of secret {secret.name}\n\n"
                "[Path]\n"
                f"PathChanged={marker}\n"
                f"Unit={stem}.service\n\n"
                "[Install]\n"
                "WantedBy=multi-user.target\n"
            )
            found.append(dm.Unit(f"{stem}.path", path_text, enabled=True))
            found.append(
                dm.Service(
                    f"{stem}.service",
                    ("/usr/bin/systemctl", "--no-block", secret.on_change, *targets),
                    description=f"Apply rotated secret {secret.name} ({secret.on_change})",
                    type="oneshot",
                    restart="no",
                    user=Root(),
                    enabled=False,
                    needs=(),
                    hardening=Hardening.strict(network="unix"),
                )
            )
        return tuple(found)

    def pull_service(self, read: Reads) -> dm.Service | None:
        """``tundravm-secret-fetch.service`` for the profile reading *read*, or ``None``
        when nothing pulls."""
        from tundravm.components._network import egress_rules

        sources = self.pull_sources_of(read.secrets)
        if not sources:
            return None
        uses_tdx = any(source.uses_tdx for source in sources)
        pull_egress = self.pull_egress(read.secrets)
        needs_resolve = (
            self.filtered
            and pull_egress is not None
            and any(
                pinned is None and egress_host(pull_egress, text)[2]
                for host in pull_egress.hosts
                for text, pinned in host_entries(pull_egress, host)
            )
        )
        pulled_names = {secret.name for secret in read.secrets if secret.pull_sources}
        key_dirs = tuple(
            dict.fromkeys(
                posixpath.dirname(path) for name, path, _ in self.key_files if name in pulled_names
            )
        )
        write_paths = key_dirs
        prep = tuple(
            f"+/usr/bin/install -d -o {SECRET_FETCH_USER} -g root -m 0755 {shlex.quote(directory)}"
            for directory in key_dirs
        )
        wants = (
            "network-online.target",
            *(("tdxs.socket",) if uses_tdx else ()),
            *((EGRESS_RESOLVE_UNIT,) if needs_resolve else ()),
        )
        own_egress = (
            () if pull_egress is None else egress_rules(((SECRET_FETCH_UNIT, pull_egress),))
        )
        return dm.Service(
            SECRET_FETCH_UNIT,
            (SECRET_FETCH_BIN, "--config", SECRETS_PULL_CONFIG),
            description="Pull guest secrets",
            type="notify",
            user=SECRET_FETCH_USER,
            groups=(_tdxs.Tdxs().group,) if uses_tdx else (),
            wants=wants,
            after=wants,
            runtime="tundravm/credentials",
            write_paths=write_paths,
            needs=(),
            hardening=Hardening.preset("static"),
            egress=own_egress,
            exec_start_pre=prep,
            directives={
                "Service": {
                    "RuntimeDirectoryMode": "0750",
                    "RuntimeDirectoryPreserve": "yes",
                }
            },
        )

    def changes(
        self, parent: Reads, own: Reads, local: tuple[bool, bool] = (False, False)
    ) -> tuple[tuple[dm.Edit | dm.Remove, ...], tuple[dm.Declaration, ...]]:
        """What turns a profile's runtime from the one that reads *parent* into the one that
        reads *own* (*local*: whether each is a development one): the edits of the
        endpoint's entries, of its terminal for the owner login's key, of the manifests and
        pull hosts, the removal of each wait it no longer needs, and the declarations it
        adds."""
        terminal = self.terminal(local[1])
        if parent == own and terminal == self.terminal(local[0]):
            return (), ()
        found: list[dm.Edit | dm.Remove] = []
        added: list[dm.Declaration] = []
        if self.control_plane:
            fields: dict[str, object] = {}
            entries = self.entries(own.secrets)
            if entries != self.entries(parent.secrets):
                fields["entries"] = entries
            if terminal != self.terminal(local[0]):
                fields["ssh_terminal"] = terminal
            if fields:
                found.append(dm.Secrets.ref(CONTROL_PLANE).edit(**fields))
        if self.volumes or self.secrets or self.ingress:
            manifest = self.manifest(own)
            if manifest != self.manifest(parent):
                found.append(dm.File.ref(RUNTIME_MANIFEST).edit(content=manifest))
        before_pull = self.pull_config(parent)
        after_pull = self.pull_config(own)
        if before_pull != after_pull:
            if before_pull is None and after_pull is not None:
                added.append(dm.File(SECRETS_PULL_CONFIG, after_pull))
            elif before_pull is not None and after_pull is None:
                found.append(dm.File.ref(SECRETS_PULL_CONFIG).remove())
            elif after_pull is not None:
                found.append(dm.File.ref(SECRETS_PULL_CONFIG).edit(content=after_pull))
        before_hosts = self.pull_proxy_hosts(parent.secrets)
        after_hosts = self.pull_proxy_hosts(own.secrets)
        if before_hosts != after_hosts:
            if not before_hosts:
                added.append(dm.Hosts(SECRETS_PULL_HOSTS, after_hosts))
            elif not after_hosts:
                found.append(dm.Hosts.ref(SECRETS_PULL_HOSTS).remove())
            else:
                found.append(dm.Hosts.ref(SECRETS_PULL_HOSTS).edit(entries=after_hosts))
        before_svc = self.pull_service(parent)
        after_svc = self.pull_service(own)
        if before_svc != after_svc:
            if before_svc is None and after_svc is not None:
                added.append(after_svc)
            elif before_svc is not None and after_svc is None:
                found.append(before_svc.ref.remove())
            elif before_svc is not None and after_svc is not None:
                if (edit := _edit_diff(before_svc, after_svc)) is not None:
                    found.append(edit)
        before_appliers = {decl.ref: decl for decl in self.pull_appliers(parent)}
        after_appliers = {decl.ref: decl for decl in self.pull_appliers(own)}
        for ref, old in before_appliers.items():
            if ref not in after_appliers:
                found.append(dm.Remove(ref))
            elif old != after_appliers[ref]:
                if (edit := _edit_diff(old, after_appliers[ref])) is not None:
                    found.append(edit)
        added.extend(decl for ref, decl in after_appliers.items() if ref not in before_appliers)
        before_tpm = {key.name: key for key in self.tpm_keys(parent.secrets)}
        after_tpm = {key.name: key for key in self.tpm_keys(own.secrets)}
        found.extend(key.ref.remove() for name, key in before_tpm.items() if name not in after_tpm)
        added.extend(key for name, key in after_tpm.items() if name not in before_tpm)
        before = {task.name: task for task in self.waits_for(parent.secrets)}
        after = {task.name: task for task in self.waits_for(own.secrets)}
        found.extend(task.ref.remove() for name, task in before.items() if name not in after)
        added.extend(task for name, task in after.items() if name not in before)
        return tuple(found), tuple(added)

    def relay(self, way: AttestedTLS | TLS) -> Iterator[dm.Declaration]:
        """The TLS listener relaying *way*'s port to its upstream, started once the
        upstream's readiness holds; an attested one with the root oneshot that makes its
        key pair each boot (:mod:`._modules.attested_tls`), whose script
        :meth:`declarations` ships once."""
        yield dm.Package("socat")
        name = way.unit.removesuffix(".service")
        upstream = f"TCP:{way.upstream.address}"
        ready = _upstream_ready(way)
        hardening = Hardening.preset(
            "static",
            capabilities=("CAP_NET_BIND_SERVICE",) if way.port < 1024 else (),
        )
        if isinstance(way, AttestedTLS):
            yield dm.Package(attested_tls.PACKAGE)
            key_unit = attested_tls.unit(way.port)
            yield dm.Task(
                key_unit.removesuffix(".service"),
                ("/bin/sh", attested_tls.SCRIPT_PATH, str(way.port)),
                description=f"Generate this boot's TLS key for :{way.port}",
                user=Root(),
                timeout="60s",
                needs=(),
                hardening=Hardening.strict(protect_system="full", network="none"),
                directives={"Service": {"StandardOutput": "journal+console"}},
            )
            listen = (
                f"OPENSSL-LISTEN:{way.port},reuseaddr,fork,verify=0,"
                "cert=${CREDENTIALS_DIRECTORY}/cert,key=${CREDENTIALS_DIRECTORY}/key"
            )
            yield dm.Service(
                name,
                ("/usr/bin/socat", listen, upstream),
                description=f"Attested TLS on :{way.port} to {way.upstream.url}",
                credentials={
                    "cert": attested_tls.certificate(way.port),
                    "key": attested_tls.key(way.port),
                },
                requires=(key_unit, *ready),
                after=(key_unit, *ready),
                ports=(dm.Port(way.port),),
                needs=(),
                hardening=hardening,
            )
            return
        listen = f"OPENSSL-LISTEN:{way.port},reuseaddr,fork,verify=0,cert={way.certificate.path}"
        yield dm.Service(
            name,
            ("/usr/bin/socat", listen, upstream),
            description=f"TLS on :{way.port} to {way.upstream.url}",
            credentials={way.certificate.name: way.certificate.location},
            requires=(way.certificate.ready.unit, *ready),
            after=(way.certificate.ready.unit, *ready),
            ports=(dm.Port(way.port),),
            needs=(),
            hardening=hardening,
        )

    def manifest(self, read: Reads) -> str:
        """``/etc/tundravm/runtime.json`` of the profile that reads *read*."""
        bound = self.bound_units(read)
        secrets = []
        for secret in read.secrets:
            entry: dict[str, object] = {
                "name": secret.name,
                "required": secret.required,
                "location": secret.location,
                "sources": [source.manifest() for source in secret.sources],
                "units": bound.get(secret.name, []),
            }
            if secret.refresh is not None:
                entry["refresh"] = secret.refresh
                entry["on_change"] = secret.on_change
            secrets.append(entry)
        volumes = []
        for lun, volume in enumerate(self.volumes):
            entry = volume.manifest()
            entry["device"] = volume.device
            if self.azure:
                entry["lun"] = lun
            entry["directories"] = sorted(self.directories(volume))
            volumes.append(entry)
        payload = {
            "schema": 1,
            "management_port": MANAGEMENT_PORT,
            "control_plane": (
                "attested endpoint: TLS bound to the quote" if self.control_plane else None
            ),
            "rootfs": self.rootfs,
            "volumes": volumes,
            "secrets": secrets,
            "ingress": [way.manifest() for way in self.ingress],
        }
        return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _edit_diff(before: dm.Declaration, after: dm.Declaration) -> dm.Edit | None:
    """Return a ``dm.Edit`` capturing the non-key field differences between two declarations."""
    keys = dm.key_fields(type(after).__name__)
    diff = {
        f.name: getattr(after, f.name)
        for f in dataclasses.fields(after)
        if f.init and f.name not in keys and getattr(before, f.name) != getattr(after, f.name)
    }
    return dm.Edit(before.ref, diff) if diff else None


def _upstream_ready(way: AttestedTLS | TLS) -> tuple[str, ...]:
    """The unit that proves *way*'s upstream ready, which the relay requires and follows:
    the service's probe, or the service itself under ``Notify``; none when the upstream
    declares no readiness."""
    ready = way.upstream.ready
    service = None if ready is None else ready.service
    if service is None or service.readiness is None:
        return ()
    return (service.probe_unit or service.unit_name,)


_OPENSSL_CURVES = {
    "p256": "prime256v1",
    "p384": "secp384r1",
    "secp256k1": "secp256k1",
}


def _generate_command(secret: GeneratedKey, path: str) -> str:
    """The shell command that writes *secret* to ``<path>.tmp``."""
    tmp = f"{path}.tmp"
    if secret.method == "hex":
        return f"od -An -v -N{secret.bytes} -tx1 /dev/urandom | tr -d ' \\n' > {tmp}"
    if secret.method == "base64":
        return f"head -c {secret.bytes} /dev/urandom | base64 -w0 > {tmp}"
    if secret.method == "raw":
        return f"head -c {secret.bytes} /dev/urandom > {tmp}"
    if secret.method == "ed25519":
        return f"openssl genpkey -algorithm ED25519 -out {tmp}"
    if secret.method == "ecdsa":
        assert secret.curve is not None
        curve = _OPENSSL_CURVES[secret.curve]
        return f"openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:{curve} -out {tmp}"
    assert secret.bits is not None
    return f"openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:{secret.bits} -out {tmp}"


def _generate(secret: GeneratedKey) -> dm.Task:
    """The root oneshot that writes *secret* once per boot, on tmpfs only."""
    path = shlex.quote(secret.source)
    body = _generate_command(secret, path)
    script = (
        f"mkdir -p -m 0711 {RUNTIME_DIRECTORY} && mkdir -p -m 0700 {GENERATED_DIRECTORY} && "
        f"if [ ! -s {path} ]; then {body} && [ -s {path}.tmp ] && mv {path}.tmp {path}; fi"
    )
    return dm.Task(
        secret.unit.removesuffix(".service"),
        ("/bin/sh", "-c", script),
        description=f"Generate this boot's secret {secret.name}",
        user=Root(),
        timeout="60s",
        needs=(),
        hardening=Hardening.strict(protect_system="full", network="none"),
    )


def _wait(unit: str, description: str, script: str, *, wanted_by: str | None = None) -> dm.Task:
    """A boot oneshot that finishes once *script*'s loop ends; it never times out."""
    return dm.Task(
        unit.removesuffix(".service"),
        ("/bin/sh", "-c", script),
        description=description,
        user=Dynamic(),
        timeout=None,
        needs=(),
        hardening=Hardening.preset("static"),
        wanted_by=wanted_by,
    )
