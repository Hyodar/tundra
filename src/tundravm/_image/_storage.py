"""Persistent volumes: :class:`Volume` (encrypted or unencrypted) and directories on it.

A volume is a logical disk with a stable identity (plan section 6.2): the image says
what it is called, where it mounts, and whether it is LUKS2-encrypted (with a
:class:`~tundravm.secrets.Secret` supplying its key) or explicitly unencrypted; capacity
and the attachment itself are deployment configuration. Today's ``disk-setup`` (and
``key-gen`` for :class:`~tundravm.secrets.TpmSeal` keys) in ``tools/`` are the in-image
half: the volume lowers onto them in :mod:`tundravm._image._runtime`.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import KW_ONLY, dataclass, field
from typing import Literal

from tundravm._location import Located
from tundravm.errors import ValidationError

from .._keywords import Keywords
from ._component import BootReady
from ._metrics import VolumeMetrics
from ._secrets import Secret

__all__ = [
    "DEFAULT_MOUNT",
    "SERIAL_PREFIX",
    "Volume",
    "VolumeDirectory",
]

SERIAL_PREFIX = "tundravm-"
"""Every volume's attachment name starts with it: a QEMU ``serial=``, a GCP device name, the
name an Azure image gives the data disk at the volume's LUN."""

_VOLUME_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,10}")
_DIRECTORY = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")
_GROUP = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
DEFAULT_MOUNT = "/persistent/<name>"
"""Where a volume mounts unless ``mount=`` says otherwise, ``<name>`` its name."""

_RESERVED_MOUNTS = ("/", "/usr", "/etc", "/boot", "/efi", "/run", "/proc", "/sys", "/dev")


@dataclass(frozen=True, slots=True)
class Volume(Located):
    """A persistent volume: ``Volume.encrypted("data", key=Secret("data-key"))`` or
    ``Volume.unencrypted("cache")``.

    The image says what the volume is called, whether it is encrypted (and which
    :class:`~tundravm.secrets.Secret` holds its LUKS2 key), and where it mounts (*mount*,
    defaulting to ``/persistent/<name>``); its size and the disk itself are deployment
    configuration (``deploy --volume data=create:100GiB``). The attachment is found by
    name: QEMU's ``serial=`` or GCP's device name ``tundravm-<name>`` (:attr:`serial`),
    through ``/dev/disk/by-id/``, never by probe order. On Azure the disk at the volume's
    LUN gets that name: its position when first locked, which the lockfile then pins
    (``volumes``) however the image reorders them. A formatted disk is found by its own
    label ``tvm-<name>`` first, so it survives a moved attachment.

    Encrypted volumes format as LUKS2 with *filesystem* inside (ext4, the one
    ``disk-setup`` formats), formatted only while carrying no initialisation token: an open
    failure is never permission to format. When *key* uses operator push alone
    (:class:`~tundravm.secrets.OperatorPush`), the LUKS2 header automatically pins the
    operator's SSH key on the first signed delivery (``tundravm secrets rotate`` hands it
    to another key; a lost key means a new volume). Unencrypted volumes mount plain ext4
    and trigger the ``volume-unencrypted`` warning in production profiles.

    ``volume.directory("app")`` is a directory on it, which a service binds as its
    state (``Service(state=data.directory("app"))``) and a component takes as a field;
    ``volume.ready`` waits until the volume is open and its directories exist.
    """

    name: str
    _: KW_ONLY
    key: Secret | None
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
        if self.key is not None:
            if not isinstance(self.key, Secret):
                raise ValidationError(
                    f"Volume {self.name!r}: key {self.key!r} must be a Secret or None.",
                    hint=f"Use Volume.encrypted({self.name!r}, key=Secret('{self.name}-key')) "
                    f"or Volume.unencrypted({self.name!r}).",
                )
            if not self.key.required:
                raise ValidationError(
                    f"Volume {self.name!r}: encryption key secret {self.key.name!r} must be "
                    "required.",
                    hint="Drop required=False from the key Secret: an encrypted volume cannot "
                    "open without its key.",
                )
            if self.key.refresh is not None:
                raise ValidationError(
                    f"Volume {self.name!r}: encryption key secret {self.key.name!r} cannot use "
                    "refresh=.",
                    hint="LUKS2 volume keys are read once at boot to open the volume; drop "
                    "refresh= from the key Secret.",
                )
        if self.filesystem != "ext4":
            raise ValidationError(
                f"Volume {self.name!r}: filesystem {self.filesystem!r} is not offered.",
                hint="disk-setup formats ext4 only: filesystem='ext4'.",
            )

    @property
    def is_encrypted(self) -> bool:
        """Whether the volume is LUKS2-encrypted (has a :attr:`key` secret)."""
        return self.key is not None

    @property
    def pins_owner(self) -> bool:
        """Whether the volume's LUKS2 header pins the operator's SSH key: automatic when
        its encryption key is delivered solely by :class:`~tundravm.secrets.OperatorPush`."""
        return self.key is not None and self.key.allows_push and not self.key.pull_sources

    @property
    def serial(self) -> str:
        """The attachment name: QEMU's ``serial=``, GCP's device name, Azure's LUN link."""
        return f"{SERIAL_PREFIX}{self.name}"

    @property
    def device(self) -> str:
        """The ``/dev/disk/by-id/`` glob that finds the attachment on every target."""
        return f"/dev/disk/by-id/*-{self.serial}"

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
    def encrypted(
        cls,
        name: str,
        *,
        key: Secret,
        mount: str = DEFAULT_MOUNT,
        filesystem: Literal["ext4"] = "ext4",
    ) -> Volume:
        """A LUKS2-encrypted persistent volume unlocked by *key* (a
        :class:`~tundravm.secrets.Secret` following the normal secret lifecycle)."""
        if not isinstance(key, Secret):
            raise ValidationError(
                f"Volume.encrypted({name!r}): key must be a Secret, got {key!r}.",
                hint=f"Pass key=Secret('{name}-key'), or use Volume.unencrypted({name!r}).",
            )
        return cls(name, key=key, mount=mount, filesystem=filesystem)

    @classmethod
    def unencrypted(
        cls,
        name: str,
        *,
        mount: str = DEFAULT_MOUNT,
        filesystem: Literal["ext4"] = "ext4",
    ) -> Volume:
        """An explicitly unencrypted persistent volume (plain ext4 on the attached disk).

        Emits the ``volume-unencrypted`` warning in production profiles.
        """
        return cls(name, key=None, mount=mount, filesystem=filesystem)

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
        data: dict[str, object] = {
            "name": self.name,
            "mount": self.mount,
            "serial": self.serial,
            "filesystem": self.filesystem,
            "encrypted": self.is_encrypted,
        }
        if self.key is not None:
            data["key"] = self.key.name
            data["owner"] = self.pins_owner
        return data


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
