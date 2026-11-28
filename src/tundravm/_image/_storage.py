"""Persistent volumes: :class:`Volume`, how it is unlocked, and the directories on it.

A volume is a logical disk with a stable identity (plan section 6.2): the image says
what it is called, where it mounts and how its LUKS2 key arrives; capacity and the
attachment itself are deployment configuration. Today's ``key-gen`` and ``disk-setup``
(tools/) are the in-image half: the volume lowers onto them in
:mod:`tundravm._image._runtime`.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Sequence
from dataclasses import KW_ONLY, dataclass, field
from typing import Literal

from tundravm._location import Located
from tundravm.errors import ValidationError

from .._keywords import Keywords
from ._component import BootReady
from ._metrics import VolumeMetrics
from ._secrets import RUNTIME_DIRECTORY, AttestedProtocol, AttestedPull

__all__ = [
    "DEFAULT_MOUNT",
    "SERIAL_PREFIX",
    "TPM_PLATFORMS",
    "OperatorKey",
    "TpmSeal",
    "Unlock",
    "Volume",
    "VolumeDirectory",
]

SERIAL_PREFIX = "tundravm-"
"""Every volume's attachment name starts with it: a QEMU ``serial=``, a GCP device name, the
name an Azure image gives the data disk at the volume's LUN."""

TPM_PLATFORMS: dict[str, str] = {
    "azure": "Azure's paravisor vTPM, inside the TD's trust boundary on Azure TDX VMs",
    "gcp": "GCP's vTPM, which Google's hypervisor provides: trusted only as far as the "
    "operator trusts Google",
    "swtpm": "a local swtpm with persisted state, which the host controls: development only",
}
"""The vTPMs a :class:`TpmSeal` can name, with the trust boundary each one is."""

_TARGET_TPM: dict[str, str] = {"azure": "azure", "gcp": "gcp", "qemu": "swtpm"}
"""The vTPM each target boots with."""

_VOLUME_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,10}")
_DIRECTORY = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")
_GROUP = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
DEFAULT_MOUNT = "/persistent/<name>"
"""Where a volume mounts unless ``mount=`` says otherwise, ``<name>`` its name."""

_RESERVED_MOUNTS = ("/", "/usr", "/etc", "/boot", "/efi", "/run", "/proc", "/sys", "/dev")


@dataclass(frozen=True, slots=True)
class OperatorKey(Keywords):
    """Unlock with a passphrase an operator supplies on every boot (flashbots' model).

    ``tundravm secrets unlock INSTANCE VOLUME`` sends it over the attested channel once
    the instance has proved what it runs; nothing about it is in the image. The volume
    stays closed, and every service bound to it waits, until it arrives. Today the image
    waits on a FIFO (``/run/tundravm/unlock/<volume>``, ``key-gen``'s pipe strategy) that
    the attested endpoint writes (``POST /unlock``) on a session a fresh quote bound. The
    volume's LUKS2 header pins who operates the instance: the SSH key of the first signed
    write, whose signature over the session's quote binding every later write needs, after every
    reboot (``tundravm secrets rotate`` hands it to another key; a lost key means a new
    volume). The control plane still answers before the volume opens.
    """

    def manifest(self) -> dict[str, object]:
        """The unlock as the runtime manifest records it."""
        return {"kind": "operator-key"}


@dataclass(frozen=True, slots=True)
class TpmSeal(Keywords):
    """Unlock with a random key sealed to a vTPM the operator trusts, so the platform, not an
    attested release, decides who opens the volume. ``key-gen`` keeps the key in that vTPM's
    NV storage rather than on the disk, so a disk moved to another instance finds no key
    there, an image whose ``targets=`` boot another vTPM is refused, and a lost vTPM state
    loses the data. No PCR binds the seal today, so a firmware or kernel update that changes
    the PCRs still opens the volume, as does a changed image, and the runtime manifest
    records *pcrs* for gate 3 to enforce.

    Nothing about the trust boundary is implied, so every field is stated:

    - *platform*: the vTPM it seals to (:data:`TPM_PLATFORMS`): ``"azure"`` (the
      paravisor's), ``"gcp"`` (the hypervisor's) or ``"swtpm"`` (a local swtpm with
      persisted state, development only). They are not interchangeable, since one payload
      boots on every target and a key sealed on one platform does not open on another.
    - *pcrs*: the PCRs the seal is to be bound to, ``[]`` for the vTPM alone.
    - *recovery*: what happens when the vTPM state is lost. ``"none"`` is the only method
      today: the data is gone, and the volume is never reformatted for it (plan 6.2: an
      unlock failure is never permission to format).
    """

    _: KW_ONLY
    platform: Literal["azure", "gcp", "swtpm"]
    pcrs: Sequence[int]
    recovery: Literal["none"] = "none"

    def __post_init__(self) -> None:
        if self.platform not in TPM_PLATFORMS:
            raise ValidationError(
                f"TpmSeal: platform {self.platform!r} is not a vTPM tundravm knows.",
                hint=f"Name one of: {', '.join(TPM_PLATFORMS)}.",
            )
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
                "the volume. Use unlock=OperatorKey() for a key an operator can supply again.",
            )

    def refusal(self, targets: Sequence[str]) -> str | None:
        """Why *targets* cannot boot a volume sealed this way, or ``None`` when they can."""
        foreign = [target for target in targets if _TARGET_TPM.get(target) != self.platform]
        if not foreign:
            return None
        boots = ", ".join(f"{t} boots with {_TARGET_TPM.get(t, 'no vTPM')}" for t in foreign)
        return f"it seals to {self.platform} ({TPM_PLATFORMS[self.platform]}), but {boots}"

    def manifest(self) -> dict[str, object]:
        """The unlock as the runtime manifest records it."""
        return {
            "kind": "tpm-seal",
            "platform": self.platform,
            "pcrs": list(self.pcrs),
            "recovery": self.recovery,
        }


type Unlock = OperatorKey | TpmSeal | AttestedPull
"""How a :class:`Volume`'s LUKS2 key arrives."""


@dataclass(frozen=True, slots=True)
class Volume(Located):
    """A persistent, encrypted volume: ``Volume("data", unlock=...)``.

    The image says what the volume is called, how it unlocks and, when ``/persistent/<name>``
    will not do, where it mounts (*mount*); its
    size and the disk itself are deployment configuration (``deploy --volume
    data=create:100GiB``). The attachment is found by name: QEMU's ``serial=`` or GCP's
    device name ``tundravm-<name>`` (:attr:`serial`), through ``/dev/disk/by-id/``, never
    by probe order. On Azure the disk at the volume's LUN, its position among the image's
    volumes, gets that name; a disk whose header names another volume is not opened. It
    is LUKS2 with an *filesystem* inside (ext4, the one ``disk-setup``
    formats), formatted only while it carries no initialisation token: an unlock failure
    is never permission to format. Backup, resize and rollback protection are not
    provided.

    *unlock* is the trust decision and has no default: :class:`OperatorKey` (a passphrase
    over the attested channel each boot), :class:`TpmSeal` (a key sealed to a stated vTPM)
    or :class:`AttestedPull` (released by a key broker after attestation).

    ``volume.directory("app")`` is a directory on it, which a service binds as its
    state (``Service(state=data.directory("app"))``) and a component takes as a field;
    ``volume.ready`` waits until the volume is open and its directories exist.
    """

    name: str
    _: KW_ONLY
    unlock: Unlock
    mount: str = DEFAULT_MOUNT
    """Where it mounts: ``/persistent/<name>`` unless given."""
    filesystem: Literal["ext4"] = "ext4"

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _VOLUME_NAME.fullmatch(self.name):
            raise ValidationError(
                f"Volume: {self.name!r} is not a volume name.",
                hint="Use 1 to 11 of a-z, 0-9 and '-': it becomes the attachment name "
                f"{SERIAL_PREFIX}<name>, which QEMU limits to 20 bytes.",
            )
        if self.mount == DEFAULT_MOUNT:
            object.__setattr__(self, "mount", DEFAULT_MOUNT.replace("<name>", self.name))
        if not isinstance(self.mount, str) or not self.mount.startswith("/"):
            raise ValidationError(
                f"Volume {self.name!r}: mount {self.mount!r} must be absolute.",
                hint=f"Leave mount= out for /persistent/{self.name}.",
            )
        mount = posixpath.normpath(self.mount)
        if any(mount == r or (r != "/" and mount.startswith(r + "/")) for r in _RESERVED_MOUNTS):
            raise ValidationError(
                f"Volume {self.name!r}: {mount} is part of the measured system.",
                hint=f"Leave mount= out for /persistent/{self.name}.",
            )
        object.__setattr__(self, "mount", mount)
        if not isinstance(self.unlock, (OperatorKey, TpmSeal, AttestedPull)):
            raise ValidationError(
                f"Volume {self.name!r}: unlock {self.unlock!r} is not an unlock policy.",
                hint="Pass unlock=OperatorKey(), TpmSeal(platform=..., pcrs=..., "
                "recovery='none') or AttestedPull(url, audience=...).",
            )
        if self.filesystem != "ext4":
            raise ValidationError(
                f"Volume {self.name!r}: filesystem {self.filesystem!r} is not offered.",
                hint="disk-setup formats ext4 only: filesystem='ext4'.",
            )

    @property
    def serial(self) -> str:
        """The attachment name: QEMU's ``serial=``, GCP's device name, Azure's LUN link."""
        return f"{SERIAL_PREFIX}{self.name}"

    @property
    def device(self) -> str:
        """The ``/dev/disk/by-id/`` glob that finds the attachment on every target."""
        return f"/dev/disk/by-id/*-{self.serial}"

    @property
    def pipe(self) -> str:
        """The FIFO an operator (or a broker client) writes the passphrase into."""
        return f"{RUNTIME_DIRECTORY}/unlock/{self.name}"

    @property
    def step(self) -> str:
        """The runtime-init step that prepares the volume's directories once it is open."""
        return f"volume-{self.name}"

    @property
    def ready(self) -> BootReady:
        """ "It is open, mounted, and its directories exist"."""
        return BootReady(f"runtime-init-{self.step}.service")

    @property
    def metrics(self) -> VolumeMetrics:
        """Its filesystem's series as PromQL selectors, for a ``RecordingRule``:
        ``data.metrics.available.over("128Gi")``."""
        return VolumeMetrics(self.mount)

    @classmethod
    def operator(
        cls,
        name: str,
        *,
        mount: str = DEFAULT_MOUNT,
        filesystem: Literal["ext4"] = "ext4",
    ) -> Volume:
        """A persistent volume unlocked by the operator after attestation
        (``Volume(name, unlock=OperatorKey())``)."""
        return cls(name, unlock=OperatorKey(), mount=mount, filesystem=filesystem)

    @classmethod
    def tpm(
        cls,
        name: str,
        *,
        platform: Literal["azure", "gcp", "swtpm"],
        pcrs: Sequence[int] = (),
        recovery: Literal["none"] = "none",
        mount: str = DEFAULT_MOUNT,
        filesystem: Literal["ext4"] = "ext4",
    ) -> Volume:
        """A persistent volume unlocked by a vTPM seal on *platform*."""
        return cls(
            name,
            unlock=TpmSeal(platform=platform, pcrs=pcrs, recovery=recovery),
            mount=mount,
            filesystem=filesystem,
        )

    @classmethod
    def pull(
        cls,
        name: str,
        url: str,
        *,
        audience: str,
        protocol: AttestedProtocol = "tundravm",
        mount: str = DEFAULT_MOUNT,
        filesystem: Literal["ext4"] = "ext4",
    ) -> Volume:
        """A persistent volume unlocked by hardware-attested pull from *url*."""
        return cls(
            name,
            unlock=AttestedPull(url, audience=audience, protocol=protocol),
            mount=mount,
            filesystem=filesystem,
        )

    def directory(
        self, name: str, *, mode: int = 0o750, group: str | object | None = None
    ) -> VolumeDirectory:
        """The directory *name* on this volume, for a service's (or component's) state.

        One service owns it, with *mode*; *group* is who else reads it: the directory is
        ``<service>:<group>`` and setgid (``0o2750``), so what the service writes there
        belongs to *group* and is group-readable (``UMask=0027``). Several services share it
        only through *group* (``root:<group>``, each joins it). *group* accepts a group name,
        a ``Login`` (using its account group), or a ``Container`` (using its group).
        """
        return VolumeDirectory(self, name, mode=mode, group=_group_name(group))

    def manifest(self) -> dict[str, object]:
        """The volume as the runtime manifest records it."""
        return {
            "name": self.name,
            "mount": self.mount,
            "serial": self.serial,
            "filesystem": self.filesystem,
            "unlock": self.unlock.manifest(),
        }


def _group_name(group: object) -> str | None:
    """Resolve *group* for :meth:`Volume.directory`: a group name, a ``Login`` or a
    ``Container`` (whose ``.group`` names its account group); anything else passes through
    so :class:`VolumeDirectory` reports its standard validation error."""
    if group is None or isinstance(group, str):
        return group
    from tundravm.components._container import Container
    from tundravm.declarative.utils import Login

    if isinstance(group, Login):
        return group.name
    if isinstance(group, Container):
        return group.group
    return group  # type: ignore[return-value]


@dataclass(frozen=True, slots=True)
class VolumeDirectory(Keywords):
    """A directory on a :class:`Volume`: ``data.directory("app")``, bound as a state.
    ``state.file("output.log")`` is the absolute path of a file in it.

    The image creates it once the volume is open, owned by the one service that binds it
    (or ``root:<group>`` when it is shared), and the service waits for that before it
    starts. Its absolute :attr:`path` is the service's working directory and
    ``$STATE_DIRECTORY``. A *group* adds the setgid bit to *mode* (``0o2750`` by default),
    so a file written there belongs to the group whoever writes it.
    """

    volume: Volume = field(repr=False)
    name: str
    _: KW_ONLY
    mode: int = 0o750
    group: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.volume, Volume):
            raise ValidationError(
                "VolumeDirectory: volume must be a Volume.",
                hint="Use volume.directory('name').",
            )
        if not isinstance(self.name, str) or not _DIRECTORY.fullmatch(self.name):
            raise ValidationError(
                f"Volume {self.volume.name!r}: {self.name!r} is not a directory name.",
                hint="Use a relative path such as 'app' or 'state/app'.",
            )
        if ".." in self.name.split("/"):
            raise ValidationError(
                f"Volume {self.volume.name!r}: {self.name!r} leaves the volume.",
                hint="Name a directory inside the volume, without '..'.",
            )
        if isinstance(self.mode, bool) or not isinstance(self.mode, int):
            raise ValidationError(
                f"VolumeDirectory: mode {self.mode!r} must be an octal int.",
                hint="Pass mode=0o750.",
            )
        if not 0 <= self.mode <= 0o7777:
            raise ValidationError(
                f"VolumeDirectory: mode {oct(self.mode)} is not a mode.",
                hint="Pass a permission mode such as 0o750 or 0o2770.",
            )
        if self.group is not None and (
            not isinstance(self.group, str) or not _GROUP.fullmatch(self.group)
        ):
            raise ValidationError(
                f"VolumeDirectory: group {self.group!r} is not a group name.",
                hint="Pass a group name such as group='eth'.",
            )
        if self.group is not None:
            object.__setattr__(self, "mode", self.mode | 0o2000)

    @property
    def path(self) -> str:
        """The absolute path: the volume's mount plus :attr:`name`."""
        return posixpath.join(self.volume.mount, self.name)

    @property
    def ready(self) -> BootReady:
        """The volume's readiness: it exists once the volume is open."""
        return self.volume.ready

    def file(self, name: str) -> str:
        """The absolute path of a file or subdirectory inside: ``state.file("output.log")``."""
        if not isinstance(name, str) or not _DIRECTORY.fullmatch(name):
            raise ValidationError(
                f"VolumeDirectory {self.path}: {name!r} is not a path inside it.",
                hint='Use a relative path such as "output.log" or "logs/output.log".',
            )
        if ".." in name.split("/"):
            raise ValidationError(
                f"VolumeDirectory {self.path}: {name!r} leaves the directory.",
                hint="Name a file inside the directory, without '..'.",
            )
        return posixpath.join(self.path, name)

    def arg(self, prefix: str) -> str:
        """``<prefix><path>`` as an argv word: ``state.arg("--datadir=")``."""
        if not isinstance(prefix, str) or "\n" in prefix:
            raise ValidationError(
                f"VolumeDirectory {self.path}: prefix {prefix!r} must be one line of text.",
                hint='Pass a flag prefix such as state.arg("--datadir=").',
            )
        return f"{prefix}{self.path}"

    def __str__(self) -> str:
        return self.path
