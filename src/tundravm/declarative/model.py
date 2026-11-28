"""Immutable declaration values of the declarative frontend (design doc section 2).

Every record is a frozen, slotted dataclass. ``__post_init__`` rejects malformed
values at declaration time (empty names, relative paths, unknown phases,
out-of-range modes) plus the structural rules of the design
(``Disk.key`` holds a ``Key`` ref, ``Secrets.store`` a ``Disk`` ref).
Lists passed for tuple fields are frozen into tuples.
"""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import posixpath
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import KW_ONLY, MISSING, dataclass, field
from dataclasses import fields as dataclass_fields
from pathlib import Path
from typing import ClassVar, Literal, get_args, overload

from tundravm._location import Located, anchored, caller_location
from tundravm._source import CargoBuild as Cargo
from tundravm._source import DotnetBuild as Dotnet
from tundravm._source import FrozenMap, refuse_auth, refuse_url_credential
from tundravm._source import GoBuild as Go
from tundravm._units.directives import UNIT_SUFFIXES, check_value
from tundravm.diagnostics import Diagnostic
from tundravm.errors import ValidationError
from tundravm.models import HostsEntry, unit_name
from tundravm.policy import Policy

from .._keywords import Keywords, subject
from .systemd import (
    SERVICE_OWNED,
    Condition,
    Dynamic,
    Extra,
    Hardening,
    Root,
    UnitTarget,
    condition_entries,
    mount_unit,
    require_extra,
    require_targets,
)

Target = Literal["qemu", "azure", "gcp"]
"""Where an image boots: ``"qemu"`` a local QEMU disk, ``"azure"`` an Azure confidential VM
disk (``.vhd``), ``"gcp"`` a Google Cloud confidential VM image (``.tar.gz``)."""
Phase = Literal[
    "sync",
    "skeleton",
    "prepare",
    "build",
    "extra",
    "postinst",
    "finalize",
    "postoutput",
    "clean",
    "repart",
    "boot",
]
Pairs = tuple[tuple[str, str], ...]
"""Unit directives as ``(key, value)`` pairs, in the order a unit file lists them."""
type Check = Callable[[Resolved], tuple[Diagnostic, ...]]

TARGETS: tuple[str, ...] = get_args(Target)
PHASES: tuple[str, ...] = get_args(Phase)
BASE_VARIANT = "base"
"""The reserved ``Variant.inherits`` name that stands for ``Recipe.items``."""
BUILTIN_STEPS: tuple[str, ...] = ("keys", "disks", "secrets")
"""The runtime-init steps the compiler emits for keys, disks and secrets, in their rank."""
ALL_STEPS = "*"
"""The step name of :data:`RUNTIME_INIT`: the whole runtime-init chain."""

_ENV_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_UNIT_NAME = re.compile(r"[A-Za-z0-9:_.@\\-]+")
_GROUP_NAME = re.compile(r"[a-z_][a-z0-9_-]*\$?")
_ENTRY_NAME = re.compile(r"[A-Za-z0-9_.-]+")
_BUILD_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_CACHE_NAMESPACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+@/-]*")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


_NAME_HINTS = {
    "ref": 'Git(url, "v1.2.3"): a tag, a branch or a commit, which `tundravm lock` pins.',
}
"""Fixes for an empty string that are better than a placeholder."""


def _fail(owner: object, message: str, *, hint: str | None = None) -> ValidationError:
    return ValidationError(f"{subject(owner)}: {message}", hint=hint)


def _toolchain_name(using: Go | Cargo | Dotnet) -> str:
    """The public alias of a build toolchain (its class is the internal ``GoBuild``, ...)."""
    return "Go" if isinstance(using, Go) else "Cargo" if isinstance(using, Cargo) else "Dotnet"


def _freeze(owner: object, *names: str) -> None:
    """Turn list values of the tuple fields *names* into tuples."""
    for name in names:
        value = getattr(owner, name)
        if isinstance(value, list):
            object.__setattr__(owner, name, tuple(value))


def _require_name(owner: object, value: str, what: str = "name") -> None:
    if not isinstance(value, str) or not value.strip():
        raise _fail(
            owner,
            f"{what} must be a non-empty string, got {value!r}.",
            hint=_NAME_HINTS.get(what, f'Pass {what}="...".'),
        )


def _require_absolute(owner: object, path: str, what: str = "path") -> None:
    if not isinstance(path, str) or not path.startswith("/"):
        raise _fail(
            owner,
            f"{what} {path!r} must be an absolute path.",
            hint=f'Spell it from the root: "/{str(path).lstrip("./")}".',
        )


def _require_bool(owner: object, value: object, what: str) -> None:
    if not isinstance(value, bool):
        raise _fail(
            owner,
            f"{what} must be True or False, got {value!r}.",
            hint=f"Pass {what}=True or {what}=False.",
        )


def _require_relative(owner: object, path: str, what: str) -> None:
    parts = path.rstrip("/").split("/")
    if not path or path.startswith("/") or ".." in parts:
        raise _fail(
            owner,
            f"{what} {path!r} must be relative and stay inside the tree.",
            hint="Name a path inside the tree, such as 'bin/app', without '..'.",
        )


def _require_mode(owner: object, mode: int | None) -> None:
    if mode is None:
        return
    if isinstance(mode, bool) or not isinstance(mode, int) or not 0 <= mode <= 0o7777:
        raise _fail(
            owner,
            f"mode {mode!r} must be an int between 0 and 0o7777.",
            hint="Pass an octal int such as mode=0o644.",
        )


def _require_choice(owner: object, value: object, choices: tuple[str, ...], what: str) -> None:
    if value not in choices:
        raise _fail(owner, f"invalid {what} {value!r}.", hint=f"Expected one of: {choices}.")


def _freeze_map(owner: object, name: str) -> FrozenMap[object]:
    """Copy the mapping field *name* into a :class:`FrozenMap`; anything else is refused."""
    value = getattr(owner, name)
    if not isinstance(value, Mapping):
        raise _fail(
            owner,
            f"{name}= must be a mapping, got {value!r}.",
            hint=f"Pass a dict: {name}={{'KEY': 'value'}}.",
        )
    for key in value:
        _require_name(owner, key, f"{name} key")
    frozen: FrozenMap[object] = FrozenMap(value)
    object.__setattr__(owner, name, frozen)
    return frozen


def _snapshot(value: object) -> object:
    """*value* with its mappings as :class:`FrozenMap` and its lists and sets frozen, nested too.

    What an :class:`Edit` stores, so changing what the caller passed changes nothing.
    """
    if isinstance(value, Mapping):
        return FrozenMap({key: _snapshot(item) for key, item in value.items()})
    if type(value) in (list, tuple):
        return tuple(_snapshot(item) for item in value)  # type: ignore[attr-defined]
    if type(value) in (set, frozenset):
        return frozenset(value)  # type: ignore[call-overload]
    return value


def _require_env(owner: object, name: str = "env") -> None:
    for key, value in _freeze_map(owner, name).items():
        if not _ENV_KEY.fullmatch(key):
            raise _fail(
                owner,
                f"invalid environment variable name {key!r}.",
                hint='Use letters, digits and "_", not starting with a digit: "APP_PORT".',
            )
        if not isinstance(value, str) or "\n" in value:
            raise _fail(
                owner,
                f"environment value for {key!r} must be one line of text.",
                hint="Pass one line of text; ship longer values as a file.",
            )


def _require_names(owner: object, values: Sequence[str], what: str) -> None:
    for value in values:
        _require_name(owner, value, what)


def _require_items(owner: Fragment | Recipe | Platform, items: tuple[object, ...]) -> None:
    if not isinstance(items, tuple):
        raise _fail(
            owner,
            f"{owner.name!r} items must be a list or tuple, got {items!r}.",
            hint="Pass a list: items=[...].",
        )
    for item in items:
        if not isinstance(item, (Fragment, *DECLARATION_TYPES)):
            raise _fail(
                owner,
                f"{owner.name!r} item {item!r} is not a declaration or fragment.",
                hint="Unpack generators with *(...) and nest fragments directly.",
            )


# ── Root and composition ────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Fragment(Located):
    """A named group of declarations and nested fragments (what a module returns)."""

    name: str
    items: tuple[Declaration | Fragment, ...] = ()
    requires: tuple[str, ...] = ()
    checks: tuple[Check, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "items", "requires", "checks")
        _require_name(self, self.name)
        _require_items(self, self.items)
        _require_names(self, self.requires, "required fragment name")
        for check in self.checks:
            if not callable(check):
                raise _fail(
                    self,
                    f"{self.name!r} check {check!r} is not callable.",
                    hint="Pass a function that takes the resolved image and returns findings.",
                )


EMPTY_FRAGMENT = Fragment("empty")


@dataclass(frozen=True, slots=True)
class Variant(Located):
    """An overlay on the variant it ``inherits``: ``"base"`` is ``Recipe.items``, ``None`` is
    standalone. ``outputs`` names the targets it builds (empty: inherited, ``qemu`` at the root).

    ``changes`` edit or remove inherited declarations by identity (``key.ref.edit(size=32)``,
    ``Unit.ref("ssh.service").remove()``) before ``add`` adds its own.
    """

    name: str
    inherits: str | None = BASE_VARIANT
    add: Fragment = EMPTY_FRAGMENT
    changes: tuple[VariantChange, ...] = ()
    outputs: tuple[Target, ...] = ()
    release: bool = True
    """Whether its builds are production builds; ``False`` for a development variant
    (``DevTools``), which ``release`` then skips unless named with ``--allow-ineligible``.
    Only ``False`` is part of the recipe digest."""

    def __post_init__(self) -> None:
        if isinstance(self.outputs, str):
            raise _fail(
                self,
                f"outputs= of {self.name!r} must be a sequence of targets, got {self.outputs!r}.",
                hint=f"Pass outputs=({self.outputs!r},).",
            )
        _freeze(self, "changes", "outputs")
        _require_name(self, self.name)
        if not isinstance(self.release, bool):
            raise _fail(
                self,
                f"release= of {self.name!r} must be True or False.",
                hint="Pass release=True or release=False.",
            )
        if self.name == BASE_VARIANT:
            raise _fail(
                self,
                f"{BASE_VARIANT!r} is the image's own content, not a profile name.",
                hint="Name the profile something else.",
            )
        if self.inherits is not None:
            _require_name(self, self.inherits, "inherits")
            if self.inherits == self.name:
                raise _fail(
                    self,
                    f"profile {self.name!r} cannot inherit itself.",
                    hint="Extend another profile, or leave inherits= out.",
                )
        if not isinstance(self.add, Fragment):
            raise _fail(
                self,
                f"add= of profile {self.name!r} holds {self.add!r}, not content.",
                hint="Profile(add=[Package(...), Service(...)])",
            )
        _check_changes(self)
        for target in self.outputs:
            _require_choice(self, target, TARGETS, "output")
        if len(set(self.outputs)) != len(self.outputs):
            raise _fail(
                self, f"profile {self.name!r} lists an output twice.", hint="List each target once."
            )


def _check_changes(variant: Variant) -> None:
    """Each change is an ``Edit`` or ``Remove``, and none touches what another already does."""
    touched: dict[Ref, set[str] | None] = {}
    for change in variant.changes:
        if not isinstance(change, (Edit, Remove)):
            raise _fail(
                variant,
                f"changes= of {variant.name!r} holds {change!r}, not an edit or a removal.",
                hint="Use value.ref.edit(FIELD=...) or value.ref.remove() "
                '(Unit.ref("ssh.service").remove() without the value).',
            )
        target = change.target
        seen = touched.get(target, set())
        if target in touched and (seen is None or isinstance(change, Remove)):
            raise _fail(
                variant,
                f"profile {variant.name!r} changes {target} twice.",
                hint="Keep one change per declaration in a profile.",
            )
        if isinstance(change, Remove):
            touched[target] = None
            continue
        assert seen is not None
        for name in change.fields:
            if name in seen:
                raise _fail(
                    variant,
                    f"profile {variant.name!r} edits {target}.{name} twice.",
                    hint="Set each field once in a profile's edits.",
                )
            seen.add(name)
        touched[target] = seen


@dataclass(frozen=True, slots=True)
class Mkosi:
    """Compiler configuration: the payload's root layout and the generated helper files.

    The tree is always mkosi-native: the OS is the ``payload`` subimage (a UKI), the main
    image is the QEMU raw disk around it, each cloud target a wrapper subimage, and each
    content variant a profile under ``payload/mkosi.profiles/``.

    ``root`` picks the payload's root filesystem: ``initramfs`` (the OS in the UKI's
    ``.initrd``) or ``verity`` (an erofs root and its dm-verity hash partition beside the
    ESP, the root hash on the UKI's command line). ``version_script`` emits
    ``mkosi.version``; ``strip_os_release`` strips ``IMAGE_VERSION`` from ``os-release``
    (``None``: when ``Platform.epoch`` is set).

    The build mechanics below have defaults a recipe rarely changes; each is one
    mkosi key, which ``Setting`` must not repeat.
    """

    root: Literal["initramfs", "verity"] = "initramfs"
    root_size: str | None = None
    """The initramfs root's tmpfs cap (``"4G"``, ``"50%"``), applied at boot through
    ``/etc/fstab`` and ``systemd-remount-fs``. ``None``: the kernel's, half the memory."""
    uki_max_size: str | None = None
    """The largest UKI an initramfs root may grow to (``"384M"``), which every disk's ESP is
    sized to hold. ``None``: ``"256M"``. The verity root's ESP is a fixed 128 MiB."""
    version_script: bool = False
    strip_os_release: bool | None = None
    seed: str | None = None
    """The seed of the image's partition UUIDs (mkosi ``Seed=``, a UUID). ``None``: the
    compiler's fixed seed; set it only to reproduce a tree built with another one."""
    output_dir: str | None = None
    """Where mkosi writes the images, relative to the tree (``OutputDirectory=``). ``None``:
    ``mkosi.output``, which ``tundravm build`` overrides with its workspace."""
    compress: Literal["zstd", "xz", "gz"] | None = None
    """Compress the payload image (``CompressOutput=``). ``None``: uncompressed."""
    manifest: Literal["json", "changelog"] = "json"
    """The package manifest written next to the payload (``ManifestFormat=``)."""
    build_network: bool = False
    """Whether build scripts and source builds reach the network (``WithNetwork=``). Off by
    default: source builds compile host-fetched checkouts."""

    def __post_init__(self) -> None:
        _require_choice(self, self.root, ("initramfs", "verity"), "root")
        if self.root_size is not None or self.uki_max_size is not None:
            from tundravm._image._rootfs import RootFS

            RootFS(
                self.root,
                "erofs" if self.root == "verity" else None,
                self.root_size,
                self.uki_max_size,
            )
        for what in ("seed", "output_dir"):
            if (value := getattr(self, what)) is not None:
                _require_name(self, value, what)
        if self.seed is not None and not _UUID.fullmatch(self.seed):
            raise _fail(
                self,
                f"seed {self.seed!r} must be a UUID.",
                hint="Pass a UUID such as '6f0c4a49-3cfb-4f4a-9a43-1d1f1f3c2c1e', or leave "
                "seed= out.",
            )
        if self.compress is not None:
            _require_choice(self, self.compress, ("zstd", "xz", "gz"), "compress")
        _require_choice(self, self.manifest, ("json", "changelog"), "manifest")
        _require_bool(self, self.build_network, "build_network")


Boot = Literal["systemd", "uki"]
BOOT_PACKAGES: dict[str, tuple[str, ...]] = {
    "systemd": ("systemd", "systemd-sysv", "udev", "kmod", "systemd-boot-efi"),
    "uki": ("kmod", "systemd", "systemd-boot-efi"),
}
"""The packages each ``Debian(boot=...)`` mode installs, after the kernel package.

``systemd`` boots systemd as init (``systemd-sysv``) with ``udev``; ``uki`` is a
unified kernel image whose ``/init`` the image supplies: ``kmod``, systemd's tools
and the UKI's EFI stub (``systemd-boot-efi``).
"""


@dataclass(frozen=True, slots=True)
class Platform(Located):
    """What a recipe builds on: a distribution *release*, its archive and its boot set.

    ``mirror`` and ``tools_mirror`` are mirror roots that mkosi completes itself
    (``debian`` or ``archive/debian/<snapshot>``); with a ``snapshot`` and no
    ``mirror`` mkosi reads ``https://snapshot.debian.org``. ``epoch`` is
    ``SOURCE_DATE_EPOCH`` (``None``: a non-reproducible build). ``items`` are
    declarations and fragments every variant gets, standalone ones included, after
    :attr:`packages`; their provenance level is ``platform``. Spell a platform with
    a distribution's class, :class:`Debian`.
    """

    distribution: ClassVar[str] = ""
    release: str
    _: KW_ONLY
    arch: Literal["x86_64", "aarch64"] = "x86_64"
    snapshot: str | None = None
    """A distribution snapshot ID (``20261018T082309Z`` for Debian): mkosi's ``Snapshot=``."""
    mirror: str | None = None
    tools_mirror: str | None = None
    epoch: int | None = 0
    items: tuple[Declaration | Fragment, ...] = ()

    def __post_init__(self) -> None:
        if not self.distribution:
            raise _fail(
                self, "name a distribution: Debian('trixie').", hint='Pass base=Debian("trixie").'
            )
        _freeze(self, "items")
        _require_name(self, self.release, "release")
        if "/" in self.release:
            raise _fail(
                self,
                f"release {self.release!r} is a release name, not a base.",
                hint=f"Pass the release alone: {type(self).__name__}('trixie').",
            )
        _require_choice(self, self.arch, ("x86_64", "aarch64"), "arch")
        for what, url in (("mirror", self.mirror), ("tools_mirror", self.tools_mirror)):
            if url is not None:
                _require_name(self, url, what)
        if self.snapshot is not None:
            _require_name(self, self.snapshot, "snapshot")
            if "/" in self.snapshot or any(ch.isspace() for ch in self.snapshot):
                raise _fail(
                    self,
                    f"snapshot {self.snapshot!r} must be a snapshot ID, not a URL.",
                    hint="Pass the ID alone, e.g. snapshot='20261018T082309Z'; the mirror "
                    "root goes in mirror= (default https://snapshot.debian.org).",
                )
        if self.epoch is not None and (isinstance(self.epoch, bool) or self.epoch < 0):
            raise _fail(
                self,
                f"epoch {self.epoch!r} must be a non-negative int or None.",
                hint="Pass epoch=0 or a later SOURCE_DATE_EPOCH, or leave it out for the "
                "snapshot's.",
            )
        _require_items(self, self.items)

    @property
    def name(self) -> str:
        """``debian/trixie``: the distribution and release, mkosi's ``Distribution``/``Release``."""
        return f"{self.distribution}/{self.release}"

    @property
    def packages(self) -> tuple[str, ...]:
        """The package names the platform installs in every variant."""
        return ()

    def contribution(self) -> tuple[Declaration | Fragment, ...]:
        """What the platform declares in every variant: :attr:`packages` (located where the
        platform was written), then ``items``."""
        with anchored(self.declared_at):
            packages = tuple(Package(name) for name in self.packages)
        return (*packages, *self.items)


def _check_kernel_modules(platform: Debian) -> None:
    """``Debian(kernel_modules=...)``: ``"all"`` or module names, for a distribution kernel."""
    from tundravm.kernel_modules import MODULE_NAME

    value = platform.kernel_modules
    if value == "all":
        return
    if isinstance(value, str) or not isinstance(value, Sequence):
        raise _fail(
            platform,
            f"kernel_modules must be 'all' or a tuple of names, got {value!r}.",
            hint="Pass Kernel.default(modules=[...]) to keep more of Debian's modules.",
        )
    object.__setattr__(platform, "kernel_modules", tuple(value))
    for name in value:
        if not isinstance(name, str) or not MODULE_NAME.fullmatch(name):
            raise _fail(
                platform,
                f"kernel_modules entry {name!r} is not a module name.",
                hint="Name a module as modprobe takes it, e.g. 'vmw_vsock_virtio_transport' "
                "(no globs, no .ko suffix).",
            )
    if value and platform.kernel_package is None:
        raise _fail(
            platform,
            "kernel_modules selects modules of kernel_package, which this platform does not "
            "install.",
            hint="A built Kernel(...) has no loadable modules: build the drivers in "
            "(its config_file) instead.",
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class Debian(Platform):
    """A Debian *release*: ``Debian("trixie", snapshot="20261018T082309Z")``.

    ``boot`` picks the boot set (:data:`BOOT_PACKAGES`) installed after
    ``kernel_package`` (``None``: the image declares its own ``Kernel``);
    ``boot=None`` installs neither, for a non-bootable image. ``efi_stub`` pins the
    UKI's EFI stub to that ``systemd-boot-efi`` version, from the platform's own
    archive (:attr:`efi_archive`), so the stub and the packages cannot disagree.
    """

    distribution: ClassVar[str] = "debian"
    boot: Boot | None = "systemd"
    kernel_package: str | None = "linux-image-amd64"
    efi_stub: str | None = None
    clean_package_metadata: bool = True
    """Remove apt's and dpkg's package metadata from the finished image
    (mkosi ``CleanPackageMetadata=``); ``False`` keeps ``apt``/``dpkg`` usable in it."""
    kernel_modules: tuple[str, ...] | Literal["all"] = ()
    """The modules of ``kernel_package`` the image keeps (mkosi ``KernelModules=``, which adds
    their dependencies): the curated set of each variant's outputs
    (:mod:`tundravm.kernel_modules`) plus these names; ``"all"`` keeps every module."""
    kernel_cmdline: tuple[str, ...] = ()
    """Kernel parameters appended to the command line the compiler writes (mkosi
    ``KernelCommandLine=``), whichever kernel boots."""

    def __post_init__(self) -> None:
        Platform.__post_init__(self)
        _require_bool(self, self.clean_package_metadata, "clean_package_metadata")
        _check_kernel_modules(self)
        object.__setattr__(self, "kernel_cmdline", tuple(self.kernel_cmdline))
        for parameter in self.kernel_cmdline:
            if not isinstance(parameter, str) or parameter.split() != [parameter]:
                raise _fail(
                    self,
                    f"kernel_cmdline entry {parameter!r} is not one parameter.",
                    hint="Pass each parameter as its own entry: cmdline=['quiet', "
                    "'transparent_hugepage=madvise'].",
                )
        if self.boot is not None:
            _require_choice(self, self.boot, tuple(BOOT_PACKAGES), "boot")
        if self.kernel_package is not None:
            _require_name(self, self.kernel_package, "kernel_package")
        if self.efi_stub is not None:
            _require_name(self, self.efi_stub, "efi_stub")
            if self.efi_archive is None:
                raise _fail(
                    self,
                    "efi_stub needs the archive it comes from: the platform pins no snapshot.",
                    hint="Pass snapshot='20261018T082309Z' (a snapshot of the release that "
                    "ships that systemd-boot-efi version).",
                )

    @property
    def packages(self) -> tuple[str, ...]:
        """``kernel_package`` and the ``boot`` set; nothing when ``boot`` is ``None``."""
        if self.boot is None:
            return ()
        kernel = () if self.kernel_package is None else (self.kernel_package,)
        return (*kernel, *BOOT_PACKAGES[self.boot])

    @property
    def efi_archive(self) -> str | None:
        """Where :attr:`efi_stub` comes from: the snapshot (under ``mirror`` when set)."""
        if self.snapshot is None:
            return None
        if self.mirror is None:
            return self.snapshot
        return f"{self.mirror.rstrip('/')}/archive/debian/{self.snapshot}"

    def contribution(self) -> tuple[Declaration | Fragment, ...]:
        """:attr:`packages`, the pinned EFI stub, then ``items``."""
        from .utils import EfiStub

        stub: tuple[Fragment, ...] = ()
        with anchored(self.declared_at):
            if self.efi_stub is not None and self.efi_archive is not None:
                stub = (EfiStub(snapshot=self.efi_archive, version=self.efi_stub),)
            packages = tuple(Package(name) for name in self.packages)
        return (*packages, *stub, *self.items)


@dataclass(frozen=True, slots=True)
class Recipe:
    """The whole image: its platform, recipe-wide settings, its own items and the variants.

    ``platform`` (``Debian("trixie", ...)``) is the distribution and archive, and
    declares its packages and ``items`` in every variant first (provenance level
    ``platform``). ``items`` are the declarations and fragments every variant that
    inherits ``"base"`` (the default) starts from; their provenance level is ``common``.
    """

    name: str
    items: tuple[Declaration | Fragment, ...] = ()
    variants: tuple[Variant, ...] = (Variant("default", outputs=("qemu",)),)
    platform: Platform = field(default_factory=lambda: Debian("trixie", boot=None))
    """The distribution, its archive and what it declares (default: bare Debian trixie)."""
    mkosi: Mkosi = Mkosi()
    policy: Policy | None = None

    def __post_init__(self) -> None:
        _freeze(self, "items", "variants")
        _require_name(self, self.name)
        _require_items(self, self.items)
        if not self.variants:
            raise _fail(
                self,
                "the image declares no profile.",
                hint="Declare the image's production profile.",
            )
        names: set[str] = set()
        for variant in self.variants:
            if not isinstance(variant, Variant):
                raise _fail(
                    self,
                    f"profiles= holds {variant!r}, not a Profile.",
                    hint='Image(profiles={"dev": Profile(...)})',
                )
            if variant.name in names:
                raise _fail(
                    self,
                    f"profile {variant.name!r} is declared twice.",
                    hint="Give each profile its own name.",
                )
            names.add(variant.name)
        if not isinstance(self.platform, Platform):
            raise _fail(
                self,
                f"platform= holds {self.platform!r}, not a Platform.",
                hint="Pass a distribution: platform=Debian('trixie').",
            )
        if not isinstance(self.mkosi, Mkosi):
            raise _fail(self, "mkosi= must be a Mkosi value.", hint="Pass Image(mkosi=Mkosi(...)).")
        if self.policy is not None and not isinstance(self.policy, Policy):
            raise _fail(
                self,
                "policy= must be a tundravm.Policy value.",
                hint="Pick the policy with tundravm build --offline or tundravm lock.",
            )

    def variant(self, name: str) -> Variant:
        """The variant called *name*; ``ValidationError`` when there is none."""
        for variant in self.variants:
            if variant.name == name:
                return variant
        known = ", ".join(v.name for v in self.variants)
        raise ValidationError(f"Unknown profile {name!r}.", hint=f"Declared profiles: {known}.")


# ── References and changes ──────────────────────────────────────────────

_KEY_FIELDS: dict[str, tuple[str, ...]] = {
    "Package": ("name", "role"),
    "File": ("stage", "path"),
    "FileTree": ("stage", "path"),
    "Template": ("stage", "path"),
    "Setting": ("section", "key"),
    "Debloat": (),
    "RuntimeTools": (),
    "Kernel": (),
    "Mount": ("where",),
    "Firewall": (),
}
"""Identity fields of the declaration types that are not identified by ``name`` alone."""


def key_fields(kind: str) -> tuple[str, ...]:
    """The fields that identify a *kind* declaration, in identity order."""
    return _KEY_FIELDS.get(kind, ("name",))


def _key_part(kind: str, name: str, value: object) -> str:
    if name in ("path", "where"):
        return posixpath.normpath(str(value))
    if kind in ("Unit", "Service", "Task"):
        return unit_name(str(value))
    return str(value)


def _declaration_type(owner: object, kind: str) -> type:
    for cls in DECLARATION_TYPES:
        if cls.__name__ == kind:
            return cls
    raise _fail(
        owner,
        f"{kind!r} is not a declaration type.",
        hint="Name a declaration such as Service, File or Package.",
    )


@dataclass(frozen=True, slots=True)
class Ref:
    """A declaration named by its identity: ``kind`` plus the natural key ``identity``.

    ``value.ref`` is a value's ref, ``Unit.ref("ssh.service")`` one built from the
    key. ``Disk.key`` and ``Secrets.store`` hold refs; resolution binds each to the
    variant's final value (:meth:`Resolved.bind`). ``edit`` and ``remove`` make the
    :class:`Variant` ``changes`` that target it.
    """

    kind: str
    identity: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "identity")
        _declaration_type(self, self.kind)
        keys = key_fields(self.kind)
        if len(self.identity) != len(keys) or not all(isinstance(p, str) for p in self.identity):
            raise _fail(
                self,
                f"a {self.kind} ref holds {', '.join(keys) or 'nothing'}, got {self.identity!r}.",
                hint=f"Use {self.kind}.ref(...) or value.ref.",
            )

    def __str__(self) -> str:
        return f"{self.kind}({', '.join(self.identity)})" if self.identity else self.kind

    def edit(self, **fields: object) -> Edit:
        """A change that sets *fields* of the inherited declaration this ref names."""
        return Edit(self, fields)

    def remove(self) -> Remove:
        """A change that drops the inherited declaration this ref names."""
        return Remove(self)


@dataclass(frozen=True, slots=True)
class Edit(Located):
    """Set ``fields`` of the inherited declaration ``target``: ``key.ref.edit(size=32)``.

    Fields must exist on the target's type and may not be identity fields.
    """

    target: Ref
    fields: Mapping[str, object]

    def __post_init__(self) -> None:
        if not isinstance(self.target, Ref):
            raise _fail(
                self,
                f"target must be a Ref, got {self.target!r}.",
                hint="Use value.ref.edit(...) or value.ref.remove().",
            )
        frozen = _freeze_map(self, "fields")
        if not frozen:
            raise _fail(
                self,
                f"the edit of {self.target} sets no field.",
                hint="Set at least one keyword: value.ref.edit(environment={...}).",
            )
        values = {k: _snapshot(v) for k, v in frozen.items()}
        object.__setattr__(self, "fields", FrozenMap(values))
        cls = _declaration_type(self, self.target.kind)
        known = [f.name for f in dataclass_fields(cls) if f.init]
        for name in values:
            if name in key_fields(self.target.kind):
                raise _fail(
                    self,
                    f"{name!r} identifies {self.target}; an edit cannot change it.",
                    hint=f"Remove {self.target} and add the new declaration instead.",
                )
            if name not in known:
                raise _fail(
                    self,
                    f"{self.target.kind} has no field {name!r}.",
                    hint=f"{self.target.kind} fields: {', '.join(known)}.",
                )


@dataclass(frozen=True, slots=True)
class Remove(Located):
    """Drop the inherited declaration ``target``: ``Unit.ref("ssh.service").remove()``."""

    target: Ref

    def __post_init__(self) -> None:
        if not isinstance(self.target, Ref):
            raise _fail(
                self, f"target must be a Ref, got {self.target!r}.", hint="Use value.ref.remove()."
            )


type VariantChange = Edit | Remove
"""What :attr:`Variant.changes` holds."""


def _type_ref(cls: type, *args: object, **kwargs: object) -> Ref:
    """``cls.ref(*args, **kwargs)``: the key fields bound like ``cls``'s constructor."""
    kind = cls.__name__
    keys = key_fields(kind)
    params = [f for f in dataclass_fields(cls) if f.name in keys]
    if len(args) > len(params):
        raise ValidationError(
            f"{kind}.ref() takes {len(params)} key argument(s), got {len(args)}.",
            hint=f"{kind} is identified by {', '.join(keys) or 'its type alone'}.",
        )
    values: dict[str, object] = dict(zip((f.name for f in params), args, strict=False))
    for name, value in kwargs.items():
        if name not in keys or name in values:
            raise ValidationError(
                f"{kind}.ref() got an unexpected or repeated argument {name!r}.",
                hint=f"{kind} is identified by {', '.join(keys) or 'its type alone'}.",
            )
        values[name] = value
    for param in params:
        if param.name not in values:
            if param.default is MISSING:
                raise ValidationError(
                    f"{kind}.ref() needs {param.name}.",
                    hint=f"{kind} is identified by {', '.join(keys)}.",
                )
            values[param.name] = param.default
    return Ref(kind, tuple(_key_part(kind, name, values[name]) for name in keys))


class _RefAccessor:
    """``value.ref`` is the value's :class:`Ref`; ``Type.ref(*key)`` builds one from the key."""

    @overload
    def __get__(self, obj: None, owner: type) -> Callable[..., Ref]: ...
    @overload
    def __get__(self, obj: object, owner: type | None = None) -> Ref: ...
    def __get__(self, obj: object, owner: type | None = None) -> Ref | Callable[..., Ref]:
        if obj is None:
            assert owner is not None
            return functools.partial(_type_ref, owner)
        kind = type(obj).__name__
        return Ref(kind, tuple(_key_part(kind, k, getattr(obj, k)) for k in key_fields(kind)))


class Declared(Located):
    """Base of the declaration types: each value has a :class:`Ref` (``value.ref``)."""

    __slots__ = ()
    ref = _RefAccessor()


@dataclass(frozen=True, slots=True)
class Ready:
    """A readiness handle: "runtime-init step *step* has run".

    ``key.ready``, ``disk.ready``, ``secrets.ready`` and ``step.ready`` (a
    :class:`BootStep`) are the handles ``BootStep(after=/before=)`` and
    ``Unit``/``Service(needs=)`` take; :data:`RUNTIME_INIT` stands for every step.
    """

    step: str

    def __post_init__(self) -> None:
        if not isinstance(self.step, str) or not (
            self.step == ALL_STEPS or _ENTRY_NAME.fullmatch(self.step)
        ):
            raise _fail(
                self,
                f"invalid step name {self.step!r}.",
                hint="Wait for a readiness handle: volume.ready, secret.ready or other.ready.",
            )

    def __str__(self) -> str:
        return self.step


RUNTIME_INIT = Ready(ALL_STEPS)
"""``needs=[RUNTIME_INIT]``: wait for the whole runtime-init chain (``runtime-init.service``)."""


def _require_steps(owner: object, what: str, *, sentinel: bool = False) -> None:
    """Normalize field *what* of *owner* to a tuple of :class:`Ready` handles.

    Accepts ``Ready`` handles, :class:`BootStep` values and step names; only
    *sentinel* fields (``needs``) take :data:`RUNTIME_INIT`.
    """
    values = getattr(owner, what)
    if isinstance(values, (str, Ready, BootStep)) or not isinstance(values, (tuple, list)):
        raise _fail(
            owner,
            f"{what} must be a list of readiness handles, got {values!r}.",
            hint=f"Pass a list: {what}=[other.ready].",
        )
    handles: list[Ready] = []
    for value in values:
        if isinstance(value, BootStep):
            value = value.ready
        elif isinstance(value, str):
            value = Ready(value)
        if not isinstance(value, Ready):
            raise _fail(
                owner,
                f"{what} entry {value!r} is not a readiness handle.",
                hint="Pass volume.ready, secret.ready or another service's .ready.",
            )
        if isinstance(value, UnitReady) and not sentinel:
            raise _fail(
                owner,
                f"{what} cannot wait for unit {value.unit}.",
                hint="Order services with requires=[other.ready].",
            )
        if value == RUNTIME_INIT and not sentinel:
            raise _fail(owner, f"{what} cannot name RUNTIME_INIT.", hint="Name the steps.")
        handles.append(value)
    object.__setattr__(owner, what, tuple(dict.fromkeys(handles)))


# ── Declarations ────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Package(Declared):
    name: str
    role: Literal["runtime", "build"] = "runtime"

    def __post_init__(self) -> None:
        _require_name(self, self.name)
        if any(ch.isspace() for ch in self.name):
            raise _fail(
                self,
                f"package name {self.name!r} contains whitespace.",
                hint='Name one package per entry: packages=["curl", "jq"].',
            )
        _require_choice(self, self.role, ("runtime", "build"), "role")


def packages(*names: str, role: Literal["runtime", "build"] = "runtime") -> Fragment:
    """``Package(name, role)`` for each of *names*, as one immutable fragment.

    It goes wherever a ``Fragment`` does (``Recipe.items``, a ``Fragment``'s items,
    ``Variant.add``) and is named after the call, ``packages(curl, jq)`` (with
    ``, role=build`` for build packages), so provenance shows where the packages
    came from without an invented fragment name.
    """
    if not names:
        raise ValidationError(
            "packages() needs at least one package name.",
            hint="Pass the names: packages('curl', 'jq').",
        )
    suffix = "" if role == "runtime" else f", role={role}"
    return Fragment(
        f"packages({', '.join(names)}{suffix})",
        items=tuple(Package(name, role) for name in names),
    )


@dataclass(frozen=True, slots=True)
class File(Declared):
    """*content* at *path*; ``allow_secret`` silences ``secret-in-file`` for it.

    Spell it :meth:`File.text` for text and :meth:`File.copy` for a host file; the
    constructor takes either (a ``Path`` *content* is read when the recipe lowers)
    and ``bytes``. ``mode=None`` is for a copied file only: ``0755`` when the
    source has an execute bit, else ``0644`` (the bits git records).
    """

    path: str
    content: str | bytes | Path
    mode: int | None = 0o644
    stage: Literal["skeleton", "extra"] = "extra"
    allow_secret: bool = False

    def __post_init__(self) -> None:
        _require_absolute(self, self.path)
        if not isinstance(self.content, (str, bytes, Path)):
            raise _fail(
                self,
                f"content of {self.path!r} must be str, bytes or Path.",
                hint=f'File.text("{self.path}", "...") or File.copy("host/file", "{self.path}")',
            )
        _require_mode(self, self.mode)
        if self.mode is None and not isinstance(self.content, Path):
            raise _fail(
                self,
                f"mode=None keeps a copied file's execute bit; {self.path!r} is not copied.",
                hint="Pass a mode such as mode=0o644.",
            )
        _require_choice(self, self.stage, ("skeleton", "extra"), "stage")
        _require_bool(self, self.allow_secret, "allow_secret")

    @classmethod
    def text(
        cls,
        path: str,
        text: str,
        *,
        mode: int = 0o644,
        stage: Literal["skeleton", "extra"] = "extra",
        allow_secret: bool = False,
    ) -> File:
        """The text *text* at *path*, written as UTF-8."""
        if not isinstance(text, str):
            raise ValidationError(
                f"File.text({path!r}) takes str text, got {type(text).__name__}.",
                hint="Use File.copy(path, source) for a host file, File(path, data) for bytes.",
            )
        return cls(path, text, mode, stage, allow_secret)

    @classmethod
    def copy(
        cls,
        path: str,
        source: Path,
        *,
        mode: int | None = None,
        stage: Literal["skeleton", "extra"] = "extra",
        allow_secret: bool = False,
    ) -> File:
        """The host file *source*, read when the recipe lowers, at *path*.

        ``mode=None`` ships ``0755`` if *source* has an execute bit, else ``0644``.
        """
        if not isinstance(source, Path):
            raise ValidationError(
                f"File.copy({path!r}) takes a pathlib.Path source, got {source!r}.",
                hint="Use File.text(path, text) for text, or Resources.file() for a path.",
            )
        return cls(path, source, mode, stage, allow_secret)


@dataclass(frozen=True, slots=True)
class FileTree(Declared):
    """The host tree *source* at *path*.

    ``mode=None`` keeps each file's and empty directory's permission bits;
    a ``mode`` sets every file to it. ``symlinks="preserve"`` ships links as
    links, ``"follow"`` ships what they point to. ``allow_secret`` silences
    ``secret-in-file`` for every file it imports.
    """

    path: str
    source: Path
    exclude: tuple[str, ...] = ()
    mode: int | None = None
    stage: Literal["skeleton", "extra"] = "extra"
    symlinks: Literal["preserve", "follow"] = "preserve"
    allow_secret: bool = False

    def __post_init__(self) -> None:
        _freeze(self, "exclude")
        _require_absolute(self, self.path)
        if not isinstance(self.source, Path):
            raise _fail(
                self,
                f"source of {self.path!r} must be a pathlib.Path.",
                hint=f'Tree("host/dir", "{self.path}")',
            )
        _require_names(self, self.exclude, "exclude pattern")
        _require_mode(self, self.mode)
        _require_choice(self, self.stage, ("skeleton", "extra"), "stage")
        _require_choice(self, self.symlinks, ("preserve", "follow"), "symlinks")
        _require_bool(self, self.allow_secret, "allow_secret")


@dataclass(frozen=True, slots=True)
class Group(Declared):
    name: str
    system: bool = True
    gid: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _GROUP_NAME.fullmatch(self.name):
            raise _fail(
                self,
                f"invalid group name {self.name!r}.",
                hint='Use lower case letters, digits, "-" and "_": Group("app").',
            )
        if self.gid is not None and self.gid < 0:
            raise _fail(
                self,
                f"gid {self.gid} must not be negative.",
                hint=f'Group("{self.name}", gid=1000), or leave gid= out.',
            )


@dataclass(frozen=True, slots=True)
class User(Declared):
    """An account ``useradd`` creates at build. *owner* names the declaration it belongs to
    (``Login('ops')``, ``Container('web')``): no other declares it again, and no service
    runs as it by default."""

    name: str
    system: bool = True
    home: str | None = None
    shell: str = "/usr/sbin/nologin"
    uid: int | None = None
    primary_group: str | int | None = None
    groups: Sequence[str] = ()
    owner: str | None = None

    def __post_init__(self) -> None:
        _freeze(self, "groups")
        if not isinstance(self.name, str) or not _GROUP_NAME.fullmatch(self.name):
            raise _fail(
                self,
                f"invalid user name {self.name!r}.",
                hint='Use lower case letters, digits, "-" and "_": User("app").',
            )
        if self.home is not None:
            _require_absolute(self, self.home, "home")
        _require_absolute(self, self.shell, "shell")
        if self.uid is not None and self.uid < 0:
            raise _fail(
                self,
                f"uid {self.uid} must not be negative.",
                hint=f'User("{self.name}", uid=1000), or leave uid= out.',
            )
        if isinstance(self.primary_group, str):
            _require_name(self, self.primary_group, "primary_group")
        elif isinstance(self.primary_group, int) and self.primary_group < 0:
            raise _fail(
                self,
                f"primary_group {self.primary_group} must not be negative.",
                hint=f'User("{self.name}", primary_group="{self.name}"), or a gid of 0 or more.',
            )
        _require_names(self, self.groups, "group")


def account_clash(name: str, first: str | None, second: str | None) -> tuple[str, str] | None:
    """The problem and the fix when two declarations whose owners are *first* and *second*
    (``User(owner=)``) both declare the account *name*; ``None`` when neither owns it."""
    owners = [owner or "a User" for owner in (first, second)]
    if first is None and second is None:
        return None
    return (
        f"{owners[0]} and {owners[1]} both declare the account {name!r}: one would run as "
        "the other, with its keys, sudo rules and files",
        'Give each its own name: Container(..., user="<name>-container"), or a Login of '
        "another name.",
    )


@dataclass(frozen=True, slots=True)
class Unit(Declared):
    """A systemd unit: ``content`` ships the unit file, ``None`` controls a packaged one.

    ``needs`` lists the runtime-init steps (readiness handles) the unit waits
    for: ``After=``/``Requires=`` their units, in a shipped unit's own file or
    a packaged unit's ``<name>.d/10-tundravm-needs.conf`` drop-in.
    ``dropin`` changes a packaged unit the Debian way, through a typed :class:`DropIn`
    (``<name>.d/<dropin.name>.conf``); a unit that ships text is edited in its text.
    ``allow_secret`` silences ``secret-in-env`` for the shipped unit file.
    ``ports`` names the ports the unit's program binds beyond loopback (a packaged
    ``ssh.service`` listening on 22): the variant's ``Firewall`` opens them like a
    ``Service``'s.
    """

    name: str
    content: str | Path | None = None
    enabled: bool | None = None
    masked: bool | None = None
    needs: Sequence[Ready] = ()
    allow_secret: bool = False
    dropin: DropIn | None = None
    ports: tuple[Port | int, ...] = ()

    def __post_init__(self) -> None:
        _require_ports(self, "ports")
        _require_steps(self, "needs", sentinel=True)
        if not isinstance(self.name, str) or not _UNIT_NAME.fullmatch(self.name):
            raise _fail(
                self, f"invalid unit name {self.name!r}.", hint='Name the unit like "app.service".'
            )
        _require_bool(self, self.allow_secret, "allow_secret")
        if self.content is not None:
            if not isinstance(self.content, (str, Path)):
                raise _fail(
                    self,
                    f"content of {self.name!r} must be str or Path.",
                    hint="Pass the unit's text, or a Path to a unit file.",
                )
            if "." not in self.name:
                raise _fail(
                    self,
                    f"unit {self.name!r} ships a file and needs its type suffix.",
                    hint=f"Use {self.name + '.service'!r}.",
                )
            if self.dropin is not None:
                raise _fail(
                    self,
                    f"unit {self.name!r} ships its text; a drop-in only changes packaged units.",
                    hint="Edit the unit text, or drop content= to change the packaged unit.",
                )
        elif self.enabled is None and self.masked is None and self.dropin is None:
            raise _fail(
                self,
                f"unit {self.name!r} has no content and neither enables, disables nor masks it.",
                hint="Pass the unit's text, or enable, disable or mask the unit a package ships.",
            )
        if self.dropin is not None:
            if not isinstance(self.dropin, DropIn):
                raise _fail(
                    self,
                    f"dropin= must be a DropIn, got {self.dropin!r}.",
                    hint="Pass unit=DropIn(...).",
                )
            own = UNIT_SUFFIXES.get("." + unit_name(self.name).rpartition(".")[2], "")
            for section in self.dropin.sections():
                if section not in ("Unit", "Install", own):
                    raise _fail(
                        self,
                        f"drop-in {self.dropin.name!r} writes [{section}], "
                        f"which unit {self.name!r} does not have.",
                        hint="Write the directives of a section the unit has, or [Unit] and "
                        "[Install].",
                    )

    @classmethod
    def from_file(
        cls,
        name: str,
        source: Path,
        *,
        enabled: bool | None = None,
        masked: bool | None = None,
        needs: Sequence[Ready] = (),
        allow_secret: bool = False,
    ) -> Unit:
        """The unit file *source* (UTF-8, read when the recipe lowers) shipped as *name*."""
        if not isinstance(source, Path):
            raise ValidationError(
                f"the unit file of {name!r} must be a pathlib.Path, got {source!r}.",
                hint="Pass Path(__file__).parent / NAME, or write Service(name, argv) instead.",
            )
        return cls(name, source, enabled, masked, needs, allow_secret)

    @classmethod
    def parse(
        cls, text: str, *, name: str, mode: Literal["exact", "semantic"] = "exact"
    ) -> Declaration:
        """The typed declaration unit *text* (file *name*: ``app.service``,
        ``app.service.d/20-x.conf``) converts to: ``Service``, ``Task``, ``Mount`` or
        ``Unit(dropin=DropIn(...))``. ``exact`` is typed only when it renders *text* byte
        for byte, else ``Unit(name, text)``; ``semantic`` keeps the directives and values
        (unowned ones in ``extra=``). ``tundravm convert --from systemd`` prints it, and pairs
        sockets and timers with their services."""
        from tundravm._units.parse import parse

        return parse(text, name=name, mode=mode)


@dataclass(frozen=True, slots=True)
class Service(Declared):
    """A generated systemd service: the compiler renders the unit from these fields.

    Every field maps to one directive (``docs/manual.md``, Services). The defaults are
    opinionated: ``Type=exec``, ``Restart=on-failure`` with ``RestartSec=5s``, the
    ``Hardening.strict()`` sandbox (``hardening=None``) and a dedicated system user named
    after the service, declared for you unless the variant declares it (``user="root"``
    renders ``User=root``, ``user=Root()`` no ``User=`` line; both linted
    ``service-runs-as-root``). ``type=None``/``restart_sec=None`` omit the
    line; ``remain_after_exit`` renders ``RemainAfterExit=yes`` (a ``Task`` is the usual
    spelling of a oneshot). ``security`` is
    what a parsed unit file sets in place of ``hardening`` (``"strict"``: the historical
    nine lines; ``"default"``/``"none"``: ``Hardening.none()``). ``state`` is also the default
    ``WorkingDirectory=``.
    ``requires``/``wants``/``binds_to`` also order the unit ``After=`` them. ``needs`` lists the
    runtime-init steps the unit waits for (the default, :data:`RUNTIME_INIT`, is the whole
    chain when the variant has one; ``needs=()`` starts it without waiting). ``enabled=False``
    renders no ``[Install]`` and enables nothing. ``extra`` is the escape hatch for
    directives no field covers (linted ``unit-extra`` when a public ``Service`` keyword
    covers one); ``directives`` holds the ones the public keywords lower to
    (``resources=``, ``shutdown=``), rendered the same way and never linted. ``Unit``
    ships verbatim text.
    ``allow_secret`` silences ``secret-in-env`` for the rendered unit, every field.
    ``conditions`` renders ``Condition*=`` lines (``Condition.virtualization("microsoft")``):
    systemd skips the unit, without failing, where one does not hold. Every unit lowered
    from a ``Service`` requires the execution gate, ``tdx-evidence.service``
    (``tundravm._modules.execution``): a production profile without TDX starts none.
    """

    name: str
    exec_start: str | tuple[str, ...]
    _: KW_ONLY
    description: str | None = None
    user: str | Dynamic | Root | None = None
    group: str | None = None
    working_dir: str | None = None
    env: Mapping[str, str] = field(default_factory=FrozenMap)
    env_file: str | tuple[str, ...] | None = None
    exec_start_pre: tuple[str, ...] = ()
    after: tuple[UnitTarget, ...] = ()
    requires: tuple[UnitTarget, ...] = ()
    wants: tuple[UnitTarget, ...] = ()
    wanted_by: str | None = None
    type: Literal["simple", "exec", "oneshot", "notify", "forking"] | None = "exec"
    restart: Literal["always", "on-failure", "on-abnormal", "no"] = "on-failure"
    limits: Mapping[str, str | int] = field(default_factory=FrozenMap)
    kill_mode: Literal["control-group", "mixed", "process", "none"] | None = None
    timeout_stop: str | None = None
    security: Literal["strict", "default", "none"] | None = None
    needs: Sequence[Ready] = (RUNTIME_INIT,)
    allow_secret: bool = False
    groups: tuple[str, ...] = ()
    exec_start_post: tuple[str, ...] = ()
    exec_reload: str | None = None
    credentials: Mapping[str, str | SecretFile] = field(default_factory=FrozenMap)
    state: str | None = None
    logs: str | None = None
    runtime: str | None = None
    cache: str | None = None
    write_paths: tuple[str, ...] = ()
    restart_sec: str | None = "5s"
    timeout_start: str | None = None
    hardening: Hardening | None = None
    before: tuple[UnitTarget, ...] = ()
    part_of: tuple[UnitTarget, ...] = ()
    binds_to: tuple[UnitTarget, ...] = ()
    conflicts: tuple[UnitTarget, ...] = ()
    enabled: bool = True
    extra: Extra = field(default_factory=FrozenMap)
    directives: Extra = field(default_factory=FrozenMap)
    socket: Listen | None = None
    remain_after_exit: bool = False
    conditions: tuple[Condition, ...] = ()
    ports: tuple[Port | int, ...] = ()
    egress: tuple[EgressRule, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "exec_start", "exec_start_pre", "conditions")
        _require_egress(self)
        _require_ports(self, "ports")
        condition_entries(self, self.conditions)
        _require_steps(self, "needs", sentinel=True)
        _require_bool(self, self.allow_secret, "allow_secret")
        _require_bool(self, self.enabled, "enabled")
        _require_bool(self, self.remain_after_exit, "remain_after_exit")
        if not isinstance(self.name, str) or not _UNIT_NAME.fullmatch(self.name):
            raise _fail(
                self,
                f"invalid service name {self.name!r}.",
                hint='Use letters, digits, "-", "_" and "@": Service("app", [...]).',
            )
        if self.name.endswith(".target") or (
            "." in self.name and not self.name.endswith(".service")
        ):
            raise _fail(
                self,
                f"service {self.name!r} must be a .service unit.",
                hint=f'Service("{self.name.partition(".")[0]}", [...]): the .service is implied.',
            )
        if isinstance(self.exec_start, str):
            _require_name(self, self.exec_start, "exec_start")
        elif not self.exec_start:
            raise _fail(
                self,
                f"service {self.name!r} has an empty exec_start.",
                hint=f'Service("{self.name.removesuffix(".service")}", ["/usr/bin/app"])',
            )
        else:
            _require_names(self, self.exec_start, "exec_start argument")
        for what in ("wanted_by", "timeout_stop"):
            value = getattr(self, what)
            if value is not None:
                _require_name(self, value, what)
        _require_names(self, self.exec_start_pre, "exec_start_pre")
        _require_unit_fields(self)
        if self.type is not None:
            _require_choice(
                self, self.type, ("simple", "exec", "oneshot", "notify", "forking"), "type"
            )
        _require_choice(self, self.restart, _RESTARTS, "restart")
        if self.kill_mode is not None:
            _require_choice(
                self, self.kill_mode, ("control-group", "mixed", "process", "none"), "kill_mode"
            )
        if self.security is not None:
            _require_choice(self, self.security, ("strict", "default", "none"), "security")
        if self.hardening is not None and self.security is not None:
            raise _fail(
                self,
                f"service {self.name!r} sets both security= and hardening=.",
                hint="Keep hardening= and drop security=: hardening= sets the whole sandbox.",
            )
        stem = self.default_user
        if self.user is None and not (_GROUP_NAME.fullmatch(stem) and len(stem) <= 32):
            raise _fail(
                self,
                f"service {self.name!r} would run as user {stem!r}, which is not a valid "
                "user name.",
                hint="Pass user=, a user the image declares, or rename the service.",
            )
        if not self.enabled and self.wanted_by is not None:
            raise _fail(
                self,
                f"service {self.name!r} is not enabled but names wanted_by={self.wanted_by!r}.",
                hint="Drop wanted_by=, or keep enabled=True.",
            )
        require_extra(self, ("Unit", "Service", "Install"), SERVICE_OWNED)
        require_extra(self, ("Service",), SERVICE_OWNED, name="directives")
        for section, keys in self.directives.items():
            if twice := sorted(set(keys) & set(self.extra.get(section, {}))):
                raise _fail(
                    self,
                    f"extra= sets {section}.{twice[0]}, which a keyword renders.",
                    hint="Set it with its keyword, and drop it from unit=DropIn(...).",
                )
        _require_socket(self)

    @property
    def default_user(self) -> str:
        """The system user ``user=None`` runs as: the unit name's stem (``app``)."""
        return unit_name(self.name).removesuffix(".service").removesuffix("@")

    @property
    def sandbox(self) -> Hardening | None:
        """The hardening this service renders; ``None`` is the historical
        ``security="strict"`` block (nine lines)."""
        if self.hardening is not None:
            return self.hardening
        if self.security == "strict":
            return None
        return Hardening.none() if self.security is not None else Hardening.strict()


_RESTARTS = ("always", "on-failure", "on-abnormal", "no")
_RELATIONS = ("after", "requires", "wants", "before", "part_of", "binds_to", "conflicts")
_DIRECTORIES = ("state", "logs", "runtime", "cache")


def egress_owner(owner: Service | Task) -> tuple[str, str | None]:
    """Whose sockets *owner*'s ``egress`` rules accept: ``(user, None)``, or ``("root",
    group)`` for a root unit, which the firewall tells from other root processes by its own
    primary group."""
    user = owner.user
    if user is None:
        stem = owner.default_user if isinstance(owner, Service) else owner.unit
        return stem.removesuffix(".service"), None
    if isinstance(user, Root) or user == "root":
        assert owner.group is not None
        return "root", owner.group
    assert isinstance(user, str)
    return user, None


def _require_egress(owner: Service | Task) -> None:
    """``egress`` holds rules, and names an owner the firewall can match when it loads: a
    named user, or root with a group of its own."""
    _freeze(owner, "egress")
    for rule in owner.egress:
        if not isinstance(rule, EgressRule):
            raise _fail(
                owner,
                f"egress rule {rule!r} is not an EgressRule.",
                hint="Service(..., egress=Egress(ports=[TCP(443)], hosts=[...]))",
            )
    if not owner.egress:
        return
    if isinstance(owner.user, Dynamic):
        raise _fail(
            owner,
            f"{owner.name!r} has egress= and runs as a transient user: the firewall names a "
            "socket's owner when it loads at boot, before any transient user exists.",
            hint="Run it as its own system user (leave user= out), which the firewall names.",
        )
    if (isinstance(owner.user, Root) or owner.user == "root") and owner.group is None:
        raise _fail(
            owner,
            f"{owner.name!r} runs as root with egress=, which would open it to every root process.",
            hint="Drop user= so it runs as its own user, or give it a group= of its own: the "
            "firewall then accepts root with that group only.",
        )


def _require_unit_fields(owner: Service | DropIn) -> None:
    """Validate the fields ``Service`` and :class:`DropIn` share; freeze lists and maps."""
    _freeze(owner, "groups", "exec_start_post", "write_paths")
    if isinstance(owner.env_file, list):
        object.__setattr__(owner, "env_file", tuple(owner.env_file))
    require_targets(owner, *_RELATIONS)
    if owner.user is not None and not isinstance(owner.user, (Dynamic, Root)):
        _require_name(owner, owner.user, "user")
    if owner.group is not None:
        _require_name(owner, owner.group, "group")
    for group in owner.groups:
        if not isinstance(group, str) or not _GROUP_NAME.fullmatch(group):
            raise _fail(
                owner,
                f"invalid group name {group!r} in groups=.",
                hint='groups=["tdx"]: each a group name.',
            )
    if owner.working_dir is not None:
        _require_absolute(owner, owner.working_dir, "working_dir")
    _require_env(owner)
    files = (owner.env_file,) if isinstance(owner.env_file, str) else owner.env_file or ()
    if not isinstance(files, tuple):
        raise _fail(
            owner,
            f"env_file= must be a path or a list of paths, got {files!r}.",
            hint="Pass environment={...} on the Service instead.",
        )
    for path in files:
        _require_absolute(owner, path.removeprefix("-") if isinstance(path, str) else path)
    _require_names(owner, owner.exec_start_post, "exec_start_post")
    if owner.exec_reload is not None:
        _require_name(owner, owner.exec_reload, "exec_reload")
    for name, target in _freeze_map(owner, "credentials").items():
        if not _ENTRY_NAME.fullmatch(name):
            raise _fail(owner, f"invalid credential name {name!r}.", hint="Use 'api-token'.")
        if not isinstance(target, SecretFile):
            _require_absolute(owner, target, f"credential {name!r}")  # type: ignore[arg-type]
    for what in _DIRECTORIES:
        value = getattr(owner, what)
        if value is not None:
            _require_name(owner, value, what)
            _require_relative(owner, value, what)
            if any(ch.isspace() for ch in value):
                raise _fail(
                    owner,
                    f"{what} {value!r} must be one directory name.",
                    hint=f'{what}="app": one directory name, made under its systemd root.',
                )
    for path in owner.write_paths:
        optional = isinstance(path, str) and path.startswith("-")
        _require_absolute(owner, path[1:] if optional else path, "write_paths entry")
    for what, key in (("restart_sec", "RestartSec"), ("timeout_start", "TimeoutStartSec")):
        value = getattr(owner, what)
        if value is not None and (
            not isinstance(value, str) or check_value("Service", key, value) is not None
        ):
            raise _fail(owner, f"{what} {value!r} is not a systemd time span.", hint="Use '5s'.")
    for resource, value in _freeze_map(owner, "limits").items():
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            raise _fail(
                owner,
                f"limit {resource!r} must be a str or int, got {value!r}.",
                hint='Resources(memory_max="2G", tasks_max=4096)',
            )
    if owner.hardening is not None and not isinstance(owner.hardening, Hardening):
        raise _fail(
            owner,
            f"hardening= must be a Hardening, got {owner.hardening!r}.",
            hint="Use Hardening.strict(), Hardening.relaxed() or Hardening.none().",
        )


@dataclass(frozen=True, slots=True)
class DropIn(Keywords):
    """A typed drop-in over a service's unit: ``Service(..., unit=DropIn(...))``.

    Renders ``/usr/lib/systemd/system/<unit>.d/<name>.conf`` with the fields that are set
    (each defaults to "unchanged"); the field meanings are ``Service``'s. ``exec_start``
    writes the ``ExecStart=`` reset line first. ``hardening`` is opt-in here: hardening a
    unit someone else wrote can break it. It is a patch over the packaged unit's sandbox:
    ``Hardening(jit=True)`` writes only ``MemoryDenyWriteExecute=no``; a preset
    (``Hardening.strict()``, ``.relaxed()``, ``.none()``) sets every field, so it replaces
    the sandbox outright. Set switches render ``yes`` or ``no`` and set lists start with
    their empty reset (``Hardening.patch_entries``).
    """

    name: str = "20-tundravm"
    _: KW_ONLY
    description: str | None = None
    exec_start: str | Sequence[str] | None = None
    exec_start_pre: Sequence[str] = ()
    exec_start_post: Sequence[str] = ()
    exec_reload: str | None = None
    user: str | Dynamic | None = None
    group: str | None = None
    groups: Sequence[str] = ()
    working_dir: str | None = None
    env: Mapping[str, str] = field(default_factory=FrozenMap)
    env_file: str | Sequence[str] | None = None
    credentials: Mapping[str, str | SecretFile] = field(default_factory=FrozenMap)
    state: str | None = None
    logs: str | None = None
    runtime: str | None = None
    cache: str | None = None
    write_paths: Sequence[str] = ()
    restart: Literal["always", "on-failure", "on-abnormal", "no"] | None = None
    restart_sec: str | None = None
    timeout_start: str | None = None
    timeout_stop: str | None = None
    limits: Mapping[str, str | int] = field(default_factory=FrozenMap)
    hardening: Hardening | None = None
    after: Sequence[UnitTarget] = ()
    requires: Sequence[UnitTarget] = ()
    wants: Sequence[UnitTarget] = ()
    before: Sequence[UnitTarget] = ()
    part_of: Sequence[UnitTarget] = ()
    binds_to: Sequence[UnitTarget] = ()
    conflicts: Sequence[UnitTarget] = ()
    extra: Extra = field(default_factory=FrozenMap)

    def __post_init__(self) -> None:
        _freeze(
            self,
            "exec_start",
            "exec_start_pre",
            "exec_start_post",
            "groups",
            "env_file",
            "write_paths",
            *_RELATIONS,
        )
        if not isinstance(self.name, str) or not _ENTRY_NAME.fullmatch(self.name):
            raise _fail(self, f"invalid drop-in name {self.name!r}.", hint="Use '30-limits'.")
        if self.name in ("10-tundravm-needs", "tundravm-secrets"):
            raise _fail(
                self,
                f"drop-in name {self.name!r} is reserved for tundravm.",
                hint='Name the drop-in something else: DropIn("30-local", ...).',
            )
        if self.exec_start is not None and not self.exec_start:
            raise _fail(
                self,
                "exec_start must not be empty.",
                hint="Pass the command line, or leave exec_start= out.",
            )
        _require_names(self, self.exec_start_pre, "exec_start_pre")
        if self.timeout_stop is not None:
            _require_name(self, self.timeout_stop, "timeout_stop")
        if self.restart is not None:
            _require_choice(self, self.restart, _RESTARTS, "restart")
        if isinstance(self.user, Root):
            raise _fail(self, "a drop-in cannot remove User=.", hint="Use user='root'.")
        _require_unit_fields(self)
        sections = ("Unit", "Service", "Socket", "Timer", "Mount", "Install")
        require_extra(self, sections, SERVICE_OWNED)
        if not self.sections():
            raise _fail(
                self,
                f"drop-in {self.name!r} changes nothing.",
                hint="Set a directive in the drop-in, or drop unit=.",
            )

    def sections(self) -> tuple[str, ...]:
        """The sections this drop-in writes (``Unit``, ``Service`` and ``extra``'s)."""
        unit = self.description is not None or any(getattr(self, r) for r in _RELATIONS)
        unset = DropIn.__dataclass_fields__
        service = any(
            getattr(self, name) != (f.default if f.default is not MISSING else FrozenMap())
            for name, f in unset.items()
            if name not in ("name", "description", "extra", "_", *_RELATIONS)
        )
        found = ("Unit",) * unit + ("Service",) * service
        return tuple(dict.fromkeys((*found, *self.extra)))


@dataclass(frozen=True, slots=True)
class Template(Declared):
    """A file rendered from *template* with ``str.format_map(variables)`` at lowering time.

    ``allow_secret`` silences ``secret-in-file`` for the rendered file.
    """

    path: str
    template: str | Path
    variables: Mapping[str, str | int | float] = field(default_factory=FrozenMap)
    mode: int = 0o644
    stage: Literal["skeleton", "extra"] = "extra"
    allow_secret: bool = False

    def __post_init__(self) -> None:
        _require_absolute(self, self.path)
        _require_bool(self, self.allow_secret, "allow_secret")
        if not isinstance(self.template, (str, Path)):
            raise _fail(
                self,
                f"template of {self.path!r} must be str or Path.",
                hint="Pass the template's text, or a Path to it.",
            )
        for key, value in _freeze_map(self, "variables").items():
            if isinstance(value, bool) or not isinstance(value, (str, int, float)):
                raise _fail(
                    self,
                    f"variable {key!r} must be str, int or float, got {value!r}.",
                    hint="Pass strings or numbers as template values.",
                )
        _require_mode(self, self.mode)
        _require_choice(self, self.stage, ("skeleton", "extra"), "stage")


@dataclass(frozen=True, slots=True)
class Hook(Declared):
    name: str
    phase: Phase
    script: str
    env: Mapping[str, str] = field(default_factory=FrozenMap)
    cwd: str | None = None
    after: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "after")
        _require_name(self, self.name)
        _require_choice(self, self.phase, PHASES, "phase")
        _require_name(self, self.script, "script")
        _require_env(self)
        if self.cwd is not None:
            _require_name(self, self.cwd, "cwd")
        _require_names(self, self.after, "after")
        if self.name in self.after:
            raise _fail(
                self,
                f"hook {self.name!r} cannot run after itself.",
                hint="Order the step after another one.",
            )


@dataclass(frozen=True, slots=True)
class BootStep(Declared):
    """A runtime-init step: *script* runs at boot after its ``after`` steps, before ``before``.

    ``after``/``before`` take readiness handles (``disk.ready``, ``secrets.ready``,
    another step's ``.ready``); the steps run in a deterministic topological
    order. ``.ready`` is this step's handle, for ``needs=`` and other steps.
    """

    name: str
    script: str
    after: Sequence[Ready] = ()
    before: Sequence[Ready] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _ENTRY_NAME.fullmatch(self.name):
            raise _fail(self, f"invalid step name {self.name!r}.", hint="Use [A-Za-z0-9_.-].")
        if self.name in BUILTIN_STEPS:
            raise _fail(
                self,
                f"{self.name!r} is the runtime-init step of the built-in {self.name} declarations.",
                hint="Pick another name; order against the built-in with its handle (disk.ready).",
            )
        _require_name(self, self.script, "script")
        _require_steps(self, "after")
        _require_steps(self, "before")
        if self.ready in self.after or self.ready in self.before:
            raise _fail(
                self,
                f"step {self.name!r} cannot run after or before itself.",
                hint="Order the step after or before another one.",
            )

    @property
    def ready(self) -> Ready:
        """This step's readiness handle."""
        return Ready(self.name)


@dataclass(frozen=True, slots=True)
class Repository(Declared):
    name: str
    url: str
    suite: str
    components: tuple[str, ...] = ("main",)
    keyring: str | None = None
    priority: int = 100
    in_image: bool = True
    """Also list the repository in the image's ``/etc/apt``, not only for the build's apt."""
    sha256: str | None = None
    """The sha256 of its ``dists/<suite>/InRelease``, which ``lock`` records."""

    def __post_init__(self) -> None:
        _freeze(self, "components")
        if not isinstance(self.in_image, bool):
            raise _fail(
                self, f"in_image {self.in_image!r} must be a bool.", hint="Pass True or False."
            )
        _require_name(self, self.name)
        _require_name(self, self.url, "url")
        _require_name(self, self.suite, "suite")
        _require_names(self, self.components, "component")
        if self.keyring is not None:
            _require_name(self, self.keyring, "keyring")


@dataclass(frozen=True, slots=True)
class Partition(Declared):
    name: str
    size: str
    mount: str
    filesystem: str = "ext4"

    def __post_init__(self) -> None:
        _require_name(self, self.name)
        _require_name(self, self.size, "size")
        _require_absolute(self, self.mount, "mount")
        _require_name(self, self.filesystem, "filesystem")


@dataclass(frozen=True, slots=True)
class Debloat(Declared):
    """What the image strips at build: the paths of
    :data:`~tundravm.models.DEFAULT_DEBLOAT_PATHS_REMOVE` and every unit of the ``systemd``
    package but :data:`~tundravm.models.DEFAULT_DEBLOAT_SYSTEMD_UNITS_KEEP` (masked), which
    turns boot-time tmpfiles off: ``systemd-tmpfiles-setup.service`` is not kept."""

    enabled: bool = True
    remove: tuple[str, ...] | None = None
    extra_remove: tuple[str, ...] = ()
    keep_paths: tuple[str, ...] = ()
    minimize_systemd: bool = True
    keep_units: tuple[str, ...] | None = None
    keep_binaries: tuple[str, ...] | None = None
    keep_units_extra: tuple[str, ...] = ()
    """Units kept on top of ``keep_units`` (or its default list)."""
    keep_paths_by_variant: Mapping[str, Sequence[str]] = field(default_factory=FrozenMap)
    """``{variant: paths}``: paths kept only when building that variant."""
    keep_modules: bool | None = None
    """``True`` keeps ``/usr/lib/modules``; ``False`` removes it on purpose. ``None`` (default)
    removes it with the default list, which lint ``debloat-removes-modules`` rejects when the
    variant boots a modular distribution kernel."""

    def __post_init__(self) -> None:
        if self.keep_modules is not None and not isinstance(self.keep_modules, bool):
            raise _fail(
                self, "keep_modules must be True, False or None.", hint="Pass True, False or None."
            )
        _freeze(
            self,
            "remove",
            "extra_remove",
            "keep_paths",
            "keep_units",
            "keep_binaries",
            "keep_units_extra",
        )
        for what in ("remove", "extra_remove", "keep_paths"):
            for path in getattr(self, what) or ():
                _require_absolute(self, path, what)
        for what in ("keep_units", "keep_binaries", "keep_units_extra"):
            _require_names(self, getattr(self, what) or (), what)
        frozen: dict[str, tuple[str, ...]] = {}
        for variant, paths in _freeze_map(self, "keep_paths_by_variant").items():
            if isinstance(paths, str) or not isinstance(paths, Sequence):
                raise _fail(
                    self,
                    f"keep_paths_by_variant[{variant!r}] must be a list of paths.",
                    hint="Pass a list of paths for each profile.",
                )
            for path in paths:
                _require_absolute(self, path, "keep_paths_by_variant path")
            frozen[variant] = tuple(paths)
        object.__setattr__(self, "keep_paths_by_variant", FrozenMap(frozen))


@dataclass(frozen=True, slots=True)
class Setting(Declared):
    """An mkosi ``[section] key=value...`` escape hatch."""

    section: str
    key: str
    values: tuple[str, ...]

    def __post_init__(self) -> None:
        _freeze(self, "values")
        _require_name(self, self.section, "section")
        _require_name(self, self.key, "key")
        if not isinstance(self.values, tuple):
            raise _fail(
                self,
                f"{self.section}.{self.key} values must be a tuple of strings.",
                hint='Pass Mkosi(settings={"Key": "value"}).',
            )
        for value in self.values:
            if not isinstance(value, str):
                raise _fail(
                    self,
                    f"{self.section}.{self.key} value {value!r} is not a string.",
                    hint='Pass Mkosi(settings={"Key": "value"}): each value one string.',
                )


# ── Keys, disks and secrets ─────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Key(Declared):
    name: str
    output: str | None = None
    strategy: Literal["random", "pipe"] = "random"
    persist_in_tpm: bool = True
    size: int = 64
    pipe: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _ENTRY_NAME.fullmatch(self.name):
            raise _fail(
                self,
                f"invalid key name {self.name!r}.",
                hint='Use letters, digits, "-" and "_": Volume("data", ...).',
            )
        if self.output is not None:
            _require_absolute(self, self.output, "output")
        _require_choice(self, self.strategy, ("random", "pipe"), "strategy")
        if self.strategy == "pipe" and not self.pipe:
            raise _fail(
                self,
                f"key {self.name!r}: the pipe strategy requires pipe=.",
                hint="Pass pipe= with strategy='pipe', or use strategy='random'.",
            )
        if self.strategy != "pipe" and self.pipe is not None:
            raise _fail(
                self,
                f"key {self.name!r}: pipe= is only valid with strategy='pipe'.",
                hint="Drop pipe=, or pass strategy='pipe'.",
            )
        if self.pipe is not None:
            _require_absolute(self, self.pipe, "pipe")
        if isinstance(self.size, bool) or self.size <= 0:
            raise _fail(
                self,
                f"key {self.name!r}: size {self.size!r} must be positive.",
                hint="Leave the key size at its default.",
            )

    @property
    def ready(self) -> Ready:
        """The handle of the ``keys`` runtime-init step, which creates every key."""
        return Ready("keys")


@dataclass(frozen=True, slots=True)
class Disk(Declared):
    """A data disk ``disk-setup`` opens (with *key*: LUKS) and mounts at *mount* each boot.

    *format* defaults to ``"never"``: the disk must be prepared beforehand. A *format* that
    can format needs an explicit, stable *device* (``/dev/disk/by-id/virtio-SERIAL``, a
    ``/dev/disk/by-path/`` path): ``device=None`` lets ``disk-setup`` pick the largest whole
    ``/dev/sd*`` disk, the boot disk included (lint: ``disk-device-guessed``), and a
    kernel name such as ``/dev/sdb`` can change between boots (``disk-device-unstable``).
    """

    name: str
    mount: str
    device: str | None = None
    key: Key | Ref | Path | None = None
    """The disk's key: a ``Key`` (stored as its ref, bound to the variant's key), or a key file."""
    mapper: str | None = None
    format: Literal["always", "on_initialize", "on_fail", "never"] = "never"
    directories: tuple[str, ...] = ("ssh", "data", "logs")
    owner: bool = False
    """Whether its LUKS2 header pins the operator's SSH key (an operator-pushed encrypted
    volume): the attested endpoint then takes deliveries signed by that key only."""
    waits: bool = False
    """Whether the disk's key file arrives asynchronously (operator push or remote pull),
    holding the ``disks`` runtime-init step off the boot target until the key lands."""

    def __post_init__(self) -> None:
        _freeze(self, "directories")
        if self.owner and self.key is None:
            raise _fail(
                self,
                f"disk {self.name!r}: a plain disk has no header to pin an owner in.",
                hint="Use Volume.encrypted(name, key=Secret(...)) for an encrypted volume.",
            )
        if self.waits and self.key is None:
            raise _fail(
                self,
                f"disk {self.name!r}: a plain disk has no key to wait for.",
                hint="Drop waits=True or give the disk a key.",
            )
        if not isinstance(self.name, str) or not _ENTRY_NAME.fullmatch(self.name):
            raise _fail(
                self,
                f"invalid disk name {self.name!r}.",
                hint='Use letters, digits, "-" and "_": Volume("data", ...).',
            )
        _require_absolute(self, self.mount, "mount")
        if self.device is not None:
            _require_absolute(self, self.device, "device")
        if isinstance(self.key, Key):
            object.__setattr__(self, "key", self.key.ref)
        if self.key is not None and not (
            isinstance(self.key, Path) or (isinstance(self.key, Ref) and self.key.kind == "Key")
        ):
            raise _fail(
                self,
                f"disk {self.name!r}: key must be a Key, a Key ref or a key file Path, "
                f"got {self.key!r}.",
                hint="Pass the Key (key=my_key) or Key.ref(NAME), not its name.",
            )
        if self.mapper is not None:
            _require_name(self, self.mapper, "mapper")
            if self.key is None:
                raise _fail(
                    self,
                    f"disk {self.name!r}: a plain disk cannot set mapper=.",
                    hint="Use Volume.encrypted(name, key=Secret(...)) for an encrypted volume.",
                )
        _require_choice(
            self, self.format, ("always", "on_initialize", "on_fail", "never"), "format"
        )
        _require_names(self, self.directories, "directory")

    @property
    def ready(self) -> Ready:
        """The handle of the ``disks`` runtime-init step, which opens and mounts every disk."""
        return Ready("disks")


@dataclass(frozen=True, slots=True)
class Schema:
    kind: Literal["string", "json"] = "string"
    min_length: int | None = None
    max_length: int | None = None
    pattern: str | None = None
    enum: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "enum")
        _require_choice(self, self.kind, ("string", "json"), "kind")
        for what in ("min_length", "max_length"):
            value = getattr(self, what)
            if value is not None and value < 0:
                raise _fail(
                    self,
                    f"{what} {value} must not be negative.",
                    hint="Pass a length of 0 or more.",
                )
        if (
            self.min_length is not None
            and self.max_length is not None
            and self.min_length > self.max_length
        ):
            raise _fail(
                self,
                "min_length exceeds max_length.",
                hint="Pass a minimum no larger than the maximum.",
            )


@dataclass(frozen=True, slots=True)
class SecretFile:
    path: str
    mode: int = 0o400
    owner: str | None = None
    key_options: str | None = None

    def __post_init__(self) -> None:
        _require_absolute(self, self.path)
        _require_mode(self, self.mode)
        if self.owner is not None:
            _require_name(self, self.owner, "owner")


@dataclass(frozen=True, slots=True)
class SecretEnv:
    """Environment variable *name*: of *service* (``"app"`` or ``"app.service"``), else global."""

    name: str
    service: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _ENV_KEY.fullmatch(self.name):
            raise _fail(
                self,
                f"invalid environment variable name {self.name!r}.",
                hint='Use letters, digits and "_", not starting with a digit: '
                'environment={"API_TOKEN": secret}.',
            )
        if self.service is not None:
            if not isinstance(self.service, str) or not _UNIT_NAME.fullmatch(self.service):
                raise _fail(
                    self,
                    f"invalid service name {self.service!r}.",
                    hint='Name the Service that reads it: Service("app", ...).',
                )
            if "." in self.service and not self.service.endswith(".service"):
                raise _fail(
                    self,
                    f"service {self.service!r} must be a .service unit.",
                    hint=f"Use {self.service.rsplit('.', 1)[0]!r}.",
                )

    @property
    def unit(self) -> str | None:
        """The service's unit name (``app.service``); ``None`` for the global environment."""
        if self.service is None:
            return None
        return self.service if self.service.endswith(".service") else f"{self.service}.service"


@dataclass(frozen=True, slots=True)
class Secret:
    name: str
    targets: tuple[SecretFile | SecretEnv, ...]
    required: bool = True
    schema: Schema | None = None

    def __post_init__(self) -> None:
        _freeze(self, "targets")
        _require_name(self, self.name)
        if not self.targets:
            raise _fail(
                self,
                f"secret {self.name!r} requires at least one delivery target.",
                hint="Bind the Secret in a Service: argv=[..., secret], environment= or "
                "credentials=.",
            )
        for target in self.targets:
            if not isinstance(target, (SecretFile, SecretEnv)):
                raise _fail(
                    self,
                    f"secret {self.name!r} target {target!r} is not a target.",
                    hint="Bind the Secret in a Service: argv=[..., secret], environment= or "
                    "credentials=.",
                )


SecretTargetKind = Literal["file", "env"]


@dataclass(frozen=True, slots=True)
class ExternalDelivery:
    """Something other than the attested endpoint writes a ``Secrets`` block's targets.

    *name* says what (``"gcp-secret-manager"``, ``"app-secrets.service"``); *supports*
    the target kinds it writes: ``"file"`` (``SecretFile``), ``"env"`` (``SecretEnv``).
    The operator's SSH key still goes through the attested endpoint.

    Say how to tell it is done with *unit* (a unit the image ships or packages,
    which the ``delivery-<name>`` runtime-init step starts and waits for:
    until a ``Type=oneshot`` unit exits, a ``Type=notify`` one reports ready)
    or *ready_path* (a path the provider creates last, which the step polls
    for). Then ``needs=[delivery.ready]`` starts a consumer only after it;
    with neither, nothing waits and lint warns (``external-delivery-unwired``).
    """

    name: str
    supports: tuple[SecretTargetKind, ...] = ("file", "env")
    unit: str | None = None
    ready_path: str | None = None

    def __post_init__(self) -> None:
        from tundravm._modules.secret_delivery import BUILTIN_SECRET_PROVIDER

        _freeze(self, "supports")
        _require_name(self, self.name)
        if self.name == BUILTIN_SECRET_PROVIDER:
            raise _fail(
                self,
                f"{self.name!r} is the built-in provider's name.",
                hint="Name the program that delivers the secrets, such as 'vault-agent'.",
            )
        kinds = get_args(SecretTargetKind)
        if not self.supports or any(kind not in kinds for kind in self.supports):
            raise _fail(
                self,
                f"supports must name 'file' and/or 'env', got {self.supports!r}.",
                hint="Pass supports=('file',), ('env',) or both.",
            )
        if len(set(self.supports)) != len(self.supports):
            raise _fail(
                self, f"supports {self.supports!r} names a kind twice.", hint="Name each kind once."
            )
        if self.unit is not None and self.ready_path is not None:
            raise _fail(
                self, "takes unit= or ready_path=, not both.", hint="Pass unit= or ready_path=."
            )
        if self.unit is not None and (
            not isinstance(self.unit, str) or not _UNIT_NAME.fullmatch(self.unit)
        ):
            raise _fail(
                self,
                f"invalid unit name {self.unit!r}.",
                hint='Name the unit like "vault-agent.service".',
            )
        if self.ready_path is not None:
            _require_absolute(self, self.ready_path, "ready_path")

    @property
    def step(self) -> str:
        """The runtime-init step that waits for this delivery: ``delivery-<name>``."""
        return "delivery-" + re.sub(r"[^A-Za-z0-9_.-]", "-", self.name)

    @property
    def ready(self) -> Ready:
        """The handle of :attr:`step`, for ``needs=[delivery.ready]``.

        The step exists only with *unit* or *ready_path*; otherwise a ``needs``
        naming it is ``needs-undefined``.
        """
        return Ready(self.step)

    @property
    def waits(self) -> bool:
        """Whether the image can tell the delivery is done (*unit* or *ready_path*)."""
        return self.unit is not None or self.ready_path is not None


@dataclass(frozen=True, slots=True)
class Secrets(Declared):
    """The secrets a variant expects at boot; *delivery* is who writes their targets.

    ``delivery=None`` is the built-in provider, the attested endpoint on *host*:*port*,
    which takes the operator's SSH key and writes ``SecretFile`` targets, each only on the
    TLS session a fresh quote bound: a ``SecretEnv`` entry needs an
    :class:`ExternalDelivery` that writes it. *attested_tls* names the attested TLS ports
    whose certificate key, made at boot under ``/run/tundravm/attested-tls/<port>``, every
    quote binds after the instance key, in port order. The operator's SSH key goes to
    root's *ssh_directory*, or to *ssh_authorized_keys*
    (or ``/etc/tundravm/ssh/<login>/.ssh/authorized_keys``) of *ssh_login* instead; with
    neither the endpoint takes none. *ssh_command* stamps ``command="..."`` on the delivered
    key, and *ssh_terminal* omits ``restrict`` so the login keeps a terminal (as a
    development build's dev commands do). *containers* are the
    ``(name, port)`` of each container's sshd, whose host keys, made at boot under
    ``/run/tundravm/containers/<name>``, every quote binds before the attested TLS keys;
    the operator's SSH key goes to the keys directory of each of *container_owners* too.
    """

    name: str = "secrets"
    entries: tuple[Secret, ...] = ()
    store: Disk | Ref | None = None
    """The disk holding the secrets: a ``Disk`` (stored as its ref) or a Disk ref."""
    host: str = "0.0.0.0"
    port: int = 8080
    ssh_directory: str | None = "/root/.ssh"
    ssh_key_path: str | None = "/etc/root_key"
    ssh_login: str | None = None
    ssh_authorized_keys: str | None = None
    ssh_command: str | None = None
    ssh_terminal: bool = False
    delivery: ExternalDelivery | None = None
    attested_tls: tuple[int, ...] = ()
    containers: tuple[tuple[str, int], ...] = ()
    container_owners: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "entries")
        _freeze(self, "attested_tls")
        _freeze(self, "containers")
        _freeze(self, "container_owners")
        _require_name(self, self.name)
        for port in self.attested_tls:
            if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
                raise _fail(
                    self,
                    f"attested_tls= holds {port!r}, not a port number.",
                    hint="Pass the attested TLS ports whose certificate keys the quote binds, "
                    "as numbers: attested_tls=(8546,).",
                )
        if len(set(self.attested_tls)) != len(self.attested_tls):
            raise _fail(
                self,
                "attested_tls= names a port twice.",
                hint="Name each attested TLS port once in attested_tls=.",
            )
        object.__setattr__(self, "attested_tls", tuple(sorted(self.attested_tls)))
        if self.delivery is not None and not isinstance(self.delivery, ExternalDelivery):
            raise _fail(
                self,
                f"delivery= must name an external delivery or None, got {self.delivery!r}.",
                hint="Leave delivery= out: the attested endpoint delivers each Secret.",
            )
        names: set[str] = set()
        for entry in self.entries:
            if not isinstance(entry, Secret):
                raise _fail(
                    self,
                    f"entries= holds {entry!r}, not a Secret.",
                    hint="Bind Secret values in a Service.",
                )
            if entry.name in names:
                raise _fail(
                    self,
                    f"secret {entry.name!r} is declared twice.",
                    hint="Declare the Secret once and pass that value everywhere it is used.",
                )
            names.add(entry.name)
        if isinstance(self.store, Disk):
            object.__setattr__(self, "store", self.store.ref)
        if self.store is not None and not (
            isinstance(self.store, Ref) and self.store.kind == "Disk"
        ):
            raise _fail(
                self,
                f"store must be a Disk or a Disk ref, got {self.store!r}.",
                hint="Pass the Disk (store=my_disk) or Disk.ref(NAME), not its name.",
            )
        _require_name(self, self.host, "host")
        if isinstance(self.port, bool) or not 0 < self.port < 65536:
            raise _fail(
                self,
                f"port {self.port!r} is out of range.",
                hint="Leave the management port at its default.",
            )
        if self.ssh_login is not None and self.ssh_directory is not None:
            raise _fail(
                self,
                f"the operator's SSH key goes to root's {self.ssh_directory} and to login "
                f"{self.ssh_login}.",
                hint="Pass ssh_directory=None with ssh_login=.",
            )
        if self.ssh_terminal and self.ssh_login is None:
            raise _fail(
                self,
                "ssh_terminal=True gives a login's key a terminal, and ssh_login= names none.",
                hint="Pass ssh_login= with ssh_terminal=True, or drop it.",
            )
        if self.ssh_directory is not None:
            _require_absolute(self, self.ssh_directory, "ssh_directory")
        if self.ssh_key_path is not None:
            _require_absolute(self, self.ssh_key_path, "ssh_key_path")
        if self.ssh_authorized_keys is not None:
            _require_absolute(self, self.ssh_authorized_keys, "ssh_authorized_keys")
        if self.ssh_command is not None:
            _require_absolute(self, self.ssh_command, "ssh_command")

    @property
    def ready(self) -> Ready:
        """The handle of the ``secrets`` runtime-init step: every required ``SecretFile``
        the attested endpoint writes has arrived.

        It does not wait for an :class:`ExternalDelivery`, whose own ``delivery.ready``
        does, nor for the operator's SSH key.
        """
        return Ready("secrets")


@dataclass(frozen=True, slots=True)
class RuntimeTools(Declared):
    source: Git | Local
    key_config: str = "/etc/tdx/key-gen.yaml"
    disk_config: str = "/etc/tdx/disk-setup.yaml"
    secret_config: str = "/etc/tdx/secrets.yaml"
    secret_manifest: str = "/etc/tdx/secrets.json"

    def __post_init__(self) -> None:
        if not isinstance(self.source, (Git, Local)):
            raise _fail(
                self,
                "source must be a Git or a Local source.",
                hint='Pass Tdxs(source=Git(url, ref)) or Tdxs(source=Local("tools")).',
            )
        for what in ("key_config", "disk_config", "secret_config", "secret_manifest"):
            _require_absolute(self, getattr(self, what), what)


# ── Source builds ───────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Git(Keywords):
    """A git repository at *ref* (a tag, a branch, or a 40-hex commit ``tundravm lock`` pins).

    *subdir* builds one directory of the checkout: relative, no ``..``, and a directory of
    the repository at the pinned commit (``tundravm build`` refuses the checkout otherwise).
    The whole repository is checked out; the dependency prefetch and the build run in
    *subdir*, and a Go build's toolchain is the one ``<subdir>/go.mod`` names.
    *submodules* checks them out too.

    A private repository is read with the host's own access: git's credential helpers,
    or the SSH agent for an SSH url (``git@github.com:org/repo.git``). *auth* names an
    environment variable holding a token instead (``auth="GITHUB_TOKEN"``, https only):
    ``tundravm lock`` and ``tundravm build`` read it on the host and hand it to git as an
    ``Authorization`` header, which also reaches the submodules and the git that Go, Cargo
    and ``dotnet restore`` run on the same host. The variable alone sends github.com the
    token as basic auth for ``x-access-token``, a ``gitlab.*`` host for ``oauth2``, and
    any other host as a bearer token; ``auth=("VAR", "basic:USER")`` or ``("VAR",
    "bearer")`` states the scheme (``("CI_JOB_TOKEN", "basic:gitlab-ci-token")`` for a
    GitLab CI job token, ``basic:x-access-token`` for GitHub Enterprise). It is never
    written to disk, the build sandbox, the lock or any artifact; an unset variable is an
    error naming it. A credential in the url itself is refused.
    """

    url: str
    ref: str
    subdir: str | None = None
    submodules: bool = False
    auth: str | tuple[str, str] | None = None

    def __post_init__(self) -> None:
        _freeze(self, "auth")
        _require_name(self, self.url, "url")
        refuse_url_credential(self.url, "Git")
        refuse_auth(self.url, self.auth, "Git")
        _require_name(self, self.ref, "ref")
        if self.subdir is not None:
            _require_relative(self, self.subdir, "subdir")


@dataclass(frozen=True, slots=True)
class Http(Keywords):
    """A download at *url*, pinned by *sha256* or by ``tundravm lock``.

    *auth* names an environment variable whose token the host sends *url*'s host as a
    bearer header (https only, never across a redirect), never written anywhere. A
    credential in the url itself is refused.
    """

    url: str
    sha256: str | None = None
    auth: str | None = None

    def __post_init__(self) -> None:
        _require_name(self, self.url, "url")
        refuse_url_credential(self.url, "Http")
        refuse_auth(self.url, self.auth, "Http")
        if self.sha256 is not None and not _SHA256.fullmatch(self.sha256):
            raise _fail(
                self,
                "sha256 must be 64 lowercase hex characters.",
                hint="Pass sha256= of `curl -fsSL URL | sha256sum`, 64 lowercase hex characters.",
            )


@dataclass(frozen=True, slots=True)
class Local(Keywords):
    """A directory of the project: ``Local("app")``, the program beside the image file.

    *path* is relative to the directory of the file that declares it (the image file,
    or for a component's ``compose``, the file that constructs the component). It must
    exist, and stay inside the project directory: the nearest directory at or above
    that file holding a ``pyproject.toml`` (that file's own directory without one), so
    the lock describes what the project's repository holds. An absolute path is refused.

    ``tundravm lock`` pins its content digest: the sha256 over every file's relative
    path, its sha256 and whether it is executable, and each symlink's target, in path
    order, of the files a git checkout of the directory would hold. Inside a git work
    tree that is what ``git ls-files --cached --others --exclude-per-directory=.gitignore``
    lists there (the tracked files and the untracked ones no ``.gitignore`` ignores);
    outside one, every file. ``.git`` is never part of it. ``tundravm build`` copies those
    files into its workspace like a checkout, and a directory that changed since the lock
    is drift (``local-changed``) that ``tundravm lock`` records.
    """

    path: str
    directory: Path = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.path, Path):
            object.__setattr__(self, "path", self.path.as_posix())
        if not isinstance(self.path, str) or not self.path.strip():
            raise _fail(
                self,
                f"path must be a non-empty directory path, got {self.path!r}.",
                hint='Local("app"): a directory relative to the image file.',
            )
        if self.path.startswith("/"):
            raise _fail(
                self,
                f"{self.path!r} is absolute: the lock would name a directory of this host.",
                hint="Pass it relative to the image file: Local('app').",
            )
        object.__setattr__(self, "path", posixpath.normpath(self.path))
        location = caller_location().rpartition(":")[0]
        base = Path(location).parent if location else Path.cwd()
        directory = (base / self.path).resolve()
        project = project_directory(base)
        if not directory.is_relative_to(project):
            raise _fail(
                self,
                f"{self.path!r} is {directory}, outside the project directory {project}.",
                hint=f"Move the program under {project}, or push it and build it from "
                "Git(url, ref).",
            )
        if not directory.is_dir():
            raise _fail(
                self,
                f"{self.path!r} is not a directory: {directory}.",
                hint="Pass the directory that holds the program, relative to the image file.",
            )
        object.__setattr__(self, "directory", directory)


def recorded_local(path: str, directory: Path | None = None) -> Local:
    """The :class:`Local` a lockfile entry names: its path alone, not resolved on this host,
    or held in *directory* (tundravm's own ``tools/``, outside any project)."""
    found = object.__new__(Local)
    object.__setattr__(found, "path", path)
    object.__setattr__(found, "directory", Path(path) if directory is None else directory)
    return found


def project_directory(base: Path) -> Path:
    """The nearest directory at or above *base* holding a ``pyproject.toml``, else *base*."""
    here = base.resolve()
    return next((d for d in (here, *here.parents) if (d / "pyproject.toml").is_file()), here)


@dataclass(frozen=True, slots=True)
class Install(Keywords):
    """Install *source* (relative to the build directory) at *destination*.

    ``artifact=True`` installs the output of the toolchain the build is ``using``:
    *source* is its ``artifact`` path (``build/<output>`` for ``Go``), and the
    build caches it as the artifact, the way the image's own tools/ builds are cached.
    """

    source: str
    destination: str
    mode: int | None = 0o755
    directory: bool = False
    artifact: bool = False

    def __post_init__(self) -> None:
        _require_relative(self, self.source, "source")
        _require_absolute(self, self.destination, "destination")
        _require_mode(self, self.mode)
        _require_bool(self, self.artifact, "artifact")
        if self.artifact and (self.directory or self.mode is None):
            raise _fail(
                self,
                f"artifact {self.source!r} is a file installed with a mode.",
                hint="Drop directory=True and mode=None, or artifact=True.",
            )
        if self.directory and self.mode is not None:
            raise _fail(
                self,
                f"directory {self.source!r} takes no mode (pass mode=None).",
                hint="Directory copies keep the built files' modes.",
            )
        if not self.directory and self.source.endswith("/"):
            raise _fail(
                self,
                f"{self.source!r} names a directory; pass directory=True.",
                hint=f'Install("{self.source}", "{self.destination}", directory=True)',
            )


@dataclass(frozen=True, slots=True)
class Build(Declared):
    """Build the fetched source with *command*, *script* or the toolchain it is ``using``
    and install what it made: its inputs are the source and ``packages``, its outputs
    ``install``, and it runs in the build environment, never in the image.

    Set exactly one of ``command`` (an argv run in the source tree, each word quoted for
    you: ``["hugo", "--minify"]``), ``script`` (a shell script of several steps) and
    ``using`` (:class:`Go`, :class:`Cargo` or :class:`Dotnet`, which carry their own
    ``env`` and ``packages``); ``env`` is exported and ``packages`` installed for the
    first two. ``install`` paths are relative to the source tree; a toolchain's
    output is at its ``artifact`` path, e.g. ``build/<output>`` for ``Go``.
    ``cache_namespace`` names the build cache entry (default: ``name``); the key
    itself is fingerprinted: the build caches under ``<namespace>-<fingerprint>``, a
    digest of the source pin, the build and install specs, the architecture and the
    toolchain, so changing any of them rebuilds.
    """

    name: str
    source: Git | Http | Local
    script: str | None = None
    install: Sequence[Install] = ()
    packages: Sequence[str] = ()
    env: Mapping[str, str] = field(default_factory=FrozenMap)
    cache_namespace: str | None = None
    using: Go | Cargo | Dotnet | None = field(default=None, hash=False)
    command: Sequence[str] | None = None

    def __post_init__(self) -> None:
        _freeze(self, "install", "packages")
        if not isinstance(self.name, str) or not _BUILD_NAME.fullmatch(self.name):
            raise _fail(
                self,
                f"invalid build name {self.name!r}.",
                hint='Use letters, digits, ".", "_" and "-": Build("site", ...).',
            )
        if self.command is not None:
            if isinstance(self.command, str) or not isinstance(self.command, Sequence):
                raise _fail(
                    self,
                    f"build {self.name!r} command= is an argv, not {self.command!r}.",
                    hint='Pass command=["make", "dist"]; script= is for a shell script.',
                )
            object.__setattr__(self, "command", tuple(self.command))
            if not self.command or not all(isinstance(w, str) and w for w in self.command):
                raise _fail(
                    self,
                    f"build {self.name!r} command= must name a program.",
                    hint=f'Build("{self.name}", source, command=["hugo", "--minify"], '
                    "install=[...])",
                )
        if [self.script, self.command, self.using].count(None) != 2:
            raise _fail(
                self,
                f"build {self.name!r} needs exactly one of command=, script= and using=.",
                hint="command=['make'] runs a program; script= a shell script; using=Go(...), "
                "Cargo(...) or Dotnet(...) renders the toolchain's build command.",
            )
        if self.using is not None:
            if not isinstance(self.using, (Go, Cargo, Dotnet)):
                raise _fail(
                    self,
                    f"build {self.name!r} using= must be Go, Cargo or Dotnet.",
                    hint=f'Build("{self.name}", source, using=Go(...), install=[...])',
                )
            if self.packages or self.env:
                raise _fail(
                    self,
                    f"build {self.name!r} takes packages and env on its toolchain.",
                    hint=f"Pass them to {_toolchain_name(self.using)}(packages=..., env=...).",
                )
        if self.cache_namespace is not None and (
            not isinstance(self.cache_namespace, str)
            or not _CACHE_NAMESPACE.fullmatch(self.cache_namespace)
        ):
            raise _fail(
                self,
                f"invalid cache_namespace {self.cache_namespace!r} for build {self.name!r}.",
                hint="Use letters, digits and '._+@/-' ('/' is cached as '_').",
            )
        if not isinstance(self.source, (Git, Http, Local)):
            raise _fail(
                self,
                f"build {self.name!r} source must be Local, Git or Http.",
                hint=f'Build("{self.name}", Local("app"), ...), Git(url, ref) or Http(url, sha256)',
            )
        if self.script is not None:
            _require_name(self, self.script, "script")
        if not self.install:
            raise _fail(
                self,
                f"build {self.name!r} installs nothing.",
                hint=f'Build("{self.name}", source, ..., '
                'install=[Install("out/app", "/usr/bin/app")])',
            )
        names: list[str] = []
        for step in self.install:
            if not isinstance(step, Install):
                raise _fail(
                    self,
                    f"build {self.name!r} install step {step!r} is not Install.",
                    hint='install=[Install("out/app", "/usr/bin/app")]',
                )
            names.append(posixpath.basename(step.destination.rstrip("/")))
            if step.artifact and (
                self.using is None or posixpath.normpath(step.source) != self.using.artifact
            ):
                expected = "a using=" if self.using is None else repr(self.using.artifact)
                raise _fail(
                    self,
                    f"build {self.name!r} installs {step.source!r} as its artifact, "
                    f"not {expected}.",
                    hint="artifact=True names the toolchain's output path; "
                    "install other files without it.",
                )
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise _fail(
                self,
                f"build {self.name!r} install destinations share the file name "
                f"{', '.join(duplicates)}.",
                hint="Each artifact is cached under its destination's file name.",
            )
        _require_names(self, self.packages, "package")
        _require_env(self)


_DEBIAN_KERNEL_VERSION = re.compile(r"(\d+\.\d+)(\.\d+)*-[0-9A-Za-z.+~]+")
_KCONFIG_OPTION = re.compile(r"CONFIG_[A-Z0-9_]+")


@dataclass(frozen=True, slots=True)
class DebianConfig:
    """``Kernel.build(base=DebianConfig("6.12.113-1"))``: the config Debian ships for that kernel.

    *version* is the Debian ``linux`` package version (``apt-cache policy
    linux-config-6.12``), whose upstream part (``6.12.113``) is the stable release
    ``Kernel.build`` compiles unless it names another; the config is
    ``config.<arch>_none_<flavor>.xz`` of ``linux-config-<major.minor>`` in the pools of
    *snapshot* (default: the platform's): the main pool first, then the security pool,
    which alone carries a kernel Debian ships as a security update until the next point
    release. The main pool holds the release's and trixie-backports' packages, so a
    backports version (``DebianConfig("6.18.15-1~bpo13+1", snapshot="20261003T143013Z")``,
    a kernel whose ``tdx_guest`` extends RTMR3) is read the same way; a snapshot keeps only
    what a suite listed then. ``tundravm lock`` pins the package's sha256 and refuses a
    version neither pool holds, naming the snapshot; ``tundravm build`` downloads it on
    the host.
    """

    version: str
    _: KW_ONLY
    flavor: str = "cloud-amd64"
    arch: str = "amd64"
    snapshot: str | None = None
    sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not _DEBIAN_KERNEL_VERSION.fullmatch(self.version):
            raise _fail(
                self,
                f"version {self.version!r} is not a Debian linux package version.",
                hint="Pass the package version, e.g. '6.12.48-1' (6.12.48+deb13 is the "
                "kernel ABI the package of that version installs).",
            )
        for what in ("flavor", "arch"):
            _require_name(self, getattr(self, what), what)
        if self.snapshot is not None:
            _require_name(self, self.snapshot, "snapshot")
        if self.sha256 is not None and not _SHA256.fullmatch(self.sha256):
            raise _fail(
                self,
                "sha256 must be 64 lowercase hex characters.",
                hint="Pass sha256= of the config file, 64 lowercase hex characters.",
            )

    @property
    def series(self) -> str:
        """``6.12`` of ``6.12.48-1``: the ``linux-config-<series>`` package."""
        match = _DEBIAN_KERNEL_VERSION.fullmatch(self.version)
        assert match is not None
        return match.group(1)

    @property
    def member(self) -> str:
        """The compressed config inside the package."""
        return f"./usr/src/linux-config-{self.series}/config.{self.arch}_none_{self.flavor}.xz"

    def url(self, archive: str) -> str:
        """The package in the main pool of the snapshot *archive* (an archive URL)."""
        return f"{archive.rstrip('/')}/pool/main/l/linux/{self._deb}"

    def security_url(self, archive: str) -> str:
        """The package in the pool of the snapshot security *archive* (an archive URL)."""
        return f"{archive.rstrip('/')}/pool/updates/main/l/linux/{self._deb}"

    @property
    def _deb(self) -> str:
        return f"linux-config-{self.series}_{self.version}_{self.arch}.deb"


@dataclass(frozen=True, slots=True)
class KernelPatch:
    """``Kernel(patches=(KernelPatch(path),))``: a patch applied with ``patch -p1``, in order.

    *source* is a local :class:`~pathlib.Path` or an :class:`Http` download (locked by
    sha256 like any fetch). *name* (default: the file name) names it when it fails.
    """

    source: Path | Http
    _: KW_ONLY
    name: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.source, (Path, Http)):
            raise _fail(
                self,
                "source must be a pathlib.Path or Http(url, sha256).",
                hint='Pass Path("fix.patch") or Http(url, sha256).',
            )
        if self.name is None:
            raw = self.source.name if isinstance(self.source, Path) else self.source.url
            object.__setattr__(self, "name", posixpath.basename(raw.split("?", 1)[0]))
        if not isinstance(self.name, str) or not re.fullmatch(r"[A-Za-z0-9][\w.+-]*", self.name):
            raise _fail(
                self,
                f"patch name {self.name!r} must be a file name.",
                hint='Name it like "0001-fix.patch".',
            )


@dataclass(frozen=True, slots=True)
class KernelConfig(Declared):
    """Requested kernel options: ``KernelConfig({"CONFIG_XFS_FS": "y", "CONFIG_IO_URING": None})``.

    ``None`` (or ``"n"``) turns an option off. Every ``KernelConfig`` of a variant (and
    the built ``Kernel``'s ``fragments``) is merged in declaration order onto the base
    config; two that set one option differently are an error. The build checks
    every value survived ``olddefconfig``. *name* (default: from the content) is the
    identity a variant removes it by.
    """

    options: Mapping[str, str | None]
    _: KW_ONLY
    name: str = ""
    reason: str = ""

    def __post_init__(self) -> None:
        options = _freeze_map(self, "options")
        normal: dict[str, str] = {}
        for key, value in options.items():
            if not _KCONFIG_OPTION.fullmatch(key):
                raise _fail(
                    self,
                    f"option {key!r} is not a CONFIG_* name.",
                    hint='Name an option like "CONFIG_TDX_GUEST_DRIVER".',
                )
            if value is None:
                value = "n"
            if not isinstance(value, str) or not value or "\n" in value:
                raise _fail(
                    self,
                    f"{key}: value {value!r} must be y, m, n, None or a value.",
                    hint='Pass "y", "m", "n", None or the option\'s value.',
                )
            normal[key] = value
        if not normal:
            raise _fail(
                self,
                "the kernel config fragment sets no option.",
                hint="Set at least one option, or drop the fragment.",
            )
        object.__setattr__(self, "options", FrozenMap(normal))
        if not self.name:
            digest = hashlib.sha256(repr(sorted(normal.items())).encode()).hexdigest()
            object.__setattr__(self, "name", f"config-{digest[:12]}")
        _require_name(self, self.name)

    def lines(self) -> tuple[str, ...]:
        """The options as ``.config`` lines (``# CONFIG_X is not set`` for ``n``)."""
        return tuple(
            f"# {key} is not set" if value == "n" else f"{key}={value}"
            for key, value in self.options.items()
        )


KERNEL_BUILD_PACKAGES = (
    "build-essential",
    "bc",
    "bison",
    "flex",
    "libelf-dev",
    "libssl-dev",
    "xz-utils",
    "zstd",
    "patch",
)
"""What every composed :class:`Kernel` build runs: compiler, Kconfig, objtool, sign-file, and
the compressors (Debian's configs compress the kernel with zstd)."""


@dataclass(frozen=True, slots=True)
class Kernel(Declared):
    """A kernel the build compiles: ``Kernel(version, Git(...), base=DebianConfig(...))``.

    ``base`` is the config to start from (a Debian package's, or a local file);
    ``fragments`` (and the variant's :class:`KernelConfig` declarations) and
    ``patches`` compose it; ``modules=False`` builds everything in
    (``CONFIG_MODULES=n``), ``True`` builds and installs loadable modules.
    ``hardening=True`` merges :data:`~tundravm.declarative._kernel_hardening.HARDENING`
    first, ``False`` is what ``kernel-unhardened`` reports, and ``None`` (this model's
    default) is neither. ``config=`` is a whole, final config used as is (none of the
    others apply).
    """

    version: str
    source: Git | Http
    config: Path | None = None
    cmdline: str = ""
    tdx: bool = True
    _: KW_ONLY
    base: DebianConfig | Path | None = None
    fragments: tuple[KernelConfig, ...] = ()
    patches: tuple[KernelPatch, ...] = ()
    modules: bool = False
    hardening: bool | None = None

    def __post_init__(self) -> None:
        _require_name(self, self.version, "version")
        if not isinstance(self.source, (Git, Http)):
            raise _fail(
                self,
                "source must be Git or Http.",
                hint='Kernel.build("6.12.48", Git(url, "v6.12.48"), config=...)',
            )
        if self.config is not None and not isinstance(self.config, Path):
            raise _fail(self, "config must be a pathlib.Path.", hint='config=Path("kernel.config")')
        _freeze(self, "fragments", "patches")
        _require_bool(self, self.modules, "modules")
        if self.base is not None and not isinstance(self.base, (DebianConfig, Path)):
            raise _fail(
                self,
                "base must be DebianConfig(...) or a pathlib.Path.",
                hint='config=Path("kernel.config")',
            )
        if not all(isinstance(item, KernelConfig) for item in self.fragments):
            raise _fail(
                self,
                "fragments= holds a value that is not a kernel config fragment.",
                hint="Pass the kernel's config= as one file.",
            )
        if not all(isinstance(item, KernelPatch) for item in self.patches):
            raise _fail(
                self, "patches must be KernelPatch values.", hint='patches=[Path("0001-fix.patch")]'
            )
        names = [patch.name for patch in self.patches]
        if len(set(names)) != len(names):
            raise _fail(
                self,
                f"two patches share a name: {names!r}.",
                hint="Give each patch its own file name.",
            )
        if self.hardening is not None:
            _require_bool(self, self.hardening, "hardening")
        composing = (
            self.base is not None
            or self.fragments
            or self.patches
            or self.modules
            or self.hardening is not None
        )
        if self.config is not None and composing:
            raise _fail(
                self,
                "config= is a whole, final config: base, fragments, patches, modules and "
                "hardening do not apply to it.",
                hint="Pass base=Path(...) to compose from that file instead.",
            )
        if self.base is None and (self.fragments or self.patches or self.hardening is not None):
            raise _fail(
                self,
                "fragments, patches and hardening need a base config to apply to.",
                hint='Pass base=DebianConfig("6.12.48-1") or base=Path("kernel.config").',
            )

    @property
    def built(self) -> bool:
        """Whether the build compiles this kernel (it has a config or a base)."""
        return self.config is not None or self.base is not None

    @property
    def build_packages(self) -> tuple[str, ...]:
        """The Debian packages a composed kernel's build needs (``config=``: none, the
        recipe brings its own): :data:`KERNEL_BUILD_PACKAGES`, ``dpkg-dev`` to unpack a
        :class:`DebianConfig`, ``dwarves`` (pahole) when the config keeps BTF, ``kmod``
        for modules. Lowering adds them to the variant's build packages."""
        if self.base is None:
            return ()
        if isinstance(self.base, DebianConfig):
            btf = True  # Debian's configs build BTF
        else:
            btf = self.base.is_file() and "CONFIG_DEBUG_INFO_BTF=y" in self.base.read_text(
                encoding="utf-8", errors="replace"
            )
        if self.hardening:
            btf = False  # the hardening fragment drops BTF unless a fragment keeps it
        for fragment in self.fragments:
            btf = fragment.options.get("CONFIG_DEBUG_INFO_BTF", "y" if btf else "n") == "y"
        extra = (
            ("dpkg-dev",) * isinstance(self.base, DebianConfig)
            + ("dwarves",) * btf
            + ("kmod",) * self.modules
        )
        return (*KERNEL_BUILD_PACKAGES, *extra)


# ── Tasks, schedules, sockets and mounts (docs/design/systemd-units.md 2.4-2.6) ──

_CALENDAR_WORDS = frozenset(
    "minutely hourly daily weekly monthly quarterly semiannually yearly annually".split()
)
_CALENDAR = re.compile(r"[A-Za-z0-9*:,./~+ -]+")
_LISTEN_ADDRESS = re.compile(r"(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):[0-9]{1,5}")
_FS_TYPE = re.compile(r"[a-z0-9][a-z0-9._+-]*")
_EGRESS_HOST = re.compile(r"[0-9A-Fa-f.:]+(/\d{1,3})?")
_EGRESS_NAME = re.compile(
    r"(?=.{1,249}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
)


def _require_span(owner: object, value: object, what: str, key: str, section: str) -> None:
    """*value* must be a systemd time span as ``[section] key=`` reads it."""
    if (
        not isinstance(value, str)
        or not value
        or "%" in value
        or "$" in value
        or check_value(section, key, value) is not None
    ):
        raise _fail(
            owner,
            f"{what} {value!r} is not a systemd time span.",
            hint="Use a span such as 30s, 5min, 1h or 1d.",
        )


@dataclass(frozen=True, slots=True)
class Every(Keywords):
    """``Service(timer=Every("1h"))``: run *first* after boot (default: *interval*), then
    *interval* after each start (``OnBootSec=`` + ``OnUnitActiveSec=``); *jitter* spreads
    the start (``RandomizedDelaySec=``)."""

    interval: str
    _: KW_ONLY
    first: str | None = None
    jitter: str | None = None

    def __post_init__(self) -> None:
        _require_span(self, self.interval, "interval", "OnUnitActiveSec", "Timer")
        if self.first is not None:
            _require_span(self, self.first, "first", "OnBootSec", "Timer")
        if self.jitter is not None:
            _require_span(self, self.jitter, "jitter", "RandomizedDelaySec", "Timer")

    def entries(self) -> Pairs:
        """The ``[Timer]`` directives."""
        out = [("OnBootSec", self.first or self.interval), ("OnUnitActiveSec", self.interval)]
        if self.jitter:
            out.append(("RandomizedDelaySec", self.jitter))
        return tuple(out)


@dataclass(frozen=True, slots=True)
class Calendar(Keywords):
    """``Service(timer=Calendar("daily"))``: run at calendar times (``OnCalendar=``, a
    shorthand such as ``daily`` or ``*-*-* 03:00:00``). *persistent* catches up on a run
    missed while the machine was off (``Persistent=yes``); *jitter* spreads the start."""

    spec: str
    _: KW_ONLY
    persistent: bool = True
    jitter: str | None = None

    def __post_init__(self) -> None:
        spec = self.spec
        valid = isinstance(spec, str) and (
            spec in _CALENDAR_WORDS
            or (
                _CALENDAR.fullmatch(spec) is not None
                and spec == spec.strip()
                and any(ch.isdigit() or ch == "*" for ch in spec)
                and any(ch in ":-" for ch in spec)
            )
        )
        if not valid:
            raise _fail(
                self,
                f"{spec!r} is not a systemd calendar expression.",
                hint="Use a shorthand (hourly, daily, weekly, monthly) or "
                "'[weekday] [year-month-day] [hour:minute[:second]]', e.g. '*-*-* 03:00:00'.",
            )
        _require_bool(self, self.persistent, "persistent")
        if self.jitter is not None:
            _require_span(self, self.jitter, "jitter", "RandomizedDelaySec", "Timer")

    def entries(self) -> Pairs:
        """The ``[Timer]`` directives."""
        out = [("OnCalendar", self.spec)]
        if self.persistent:
            out.append(("Persistent", "yes"))
        if self.jitter:
            out.append(("RandomizedDelaySec", self.jitter))
        return tuple(out)


@dataclass(frozen=True, slots=True)
class Listen(Keywords):
    """``Service(socket=Listen(...))``: systemd listens and starts the service on demand.

    *address* is a TCP/UDP port (``8080``), ``"host:port"``, or an absolute socket path
    (``"/run/app.sock"``). A socket file is created ``0660`` (*mode*) and owned by
    *user*/*group* (systemd's root by default). ``accept=True`` starts one service instance
    per connection, so the service must be a template (``Service("echo@", ...)``).
    """

    address: int | str
    _: KW_ONLY
    kind: Literal["stream", "datagram"] = "stream"
    accept: bool = False
    user: str | None = None
    group: str | None = None
    mode: int | None = None

    def __post_init__(self) -> None:
        address = self.address
        if isinstance(address, bool) or not isinstance(address, (int, str)):
            raise _fail(
                self,
                f"address must be a port or a path, got {address!r}.",
                hint='Listen(8080) for a port, Listen("/run/app/app.sock") for a path.',
            )
        if isinstance(address, int):
            if not 0 < address < 65536:
                raise _fail(
                    self,
                    f"port {address} is out of range (1-65535).",
                    hint="Listen(8080): a port in 1..65535.",
                )
        elif not (address.startswith("/") and "\n" not in address) and not (
            _LISTEN_ADDRESS.fullmatch(address)
        ):
            raise _fail(
                self,
                f"invalid listen address {address!r}.",
                hint="Use a port (8080), 'host:port', or an absolute path ('/run/app.sock').",
            )
        _require_choice(self, self.kind, ("stream", "datagram"), "kind")
        _require_bool(self, self.accept, "accept")
        if self.accept and self.kind != "stream":
            raise _fail(
                self,
                "accept=True needs a stream socket.",
                hint='Listen(8080, accept=True) with kind="stream", or drop accept=.',
            )
        for what in ("user", "group"):
            if (value := getattr(self, what)) is not None:
                _require_name(self, value, what)
        _require_mode(self, self.mode)
        if not self.is_path and (self.user, self.group, self.mode) != (None, None, None):
            raise _fail(
                self,
                f"user, group and mode apply to a socket file, not to {address!r}.",
                hint="Listen on an absolute path to set the socket file's owner and mode.",
            )

    @property
    def is_path(self) -> bool:
        """Whether the socket is a file in the filesystem."""
        return isinstance(self.address, str) and self.address.startswith("/")

    def entries(self) -> Pairs:
        """The ``[Socket]`` directives."""
        key = "ListenStream" if self.kind == "stream" else "ListenDatagram"
        out = [(key, str(self.address))]
        if self.is_path:
            out.append(("SocketMode", f"{0o660 if self.mode is None else self.mode:04o}"))
            out += [
                (k, v) for k, v in (("SocketUser", self.user), ("SocketGroup", self.group)) if v
            ]
        out.append(("Accept", "yes" if self.accept else "no"))
        return tuple(out)


def _require_socket(service: Service) -> None:
    """``Service.socket``: a :class:`Listen`, with ``accept=True`` exactly for a template."""
    socket = service.socket
    if socket is None:
        return
    if not isinstance(socket, Listen):
        raise _fail(
            service, f"socket must be a Listen, got {socket!r}.", hint="socket=Listen(8080)"
        )
    template = unit_name(service.name).endswith("@.service")
    if socket.accept != template:
        name = service.name.removesuffix(".service").removesuffix("@")
        raise _fail(
            service,
            f"service {service.name!r} "
            + (
                "is a template, so its socket needs accept=True."
                if template
                else "takes one connection per instance (accept=True), so it must be a template."
            ),
            hint=f"Use Service({name + '@'!r}, ..., socket=Listen(..., accept=True)) for one "
            f"instance per connection, or Service({name!r}, ...) with accept=False.",
        )


@dataclass(frozen=True, slots=True)
class Port:
    """An inbound port: ``Port(8080)`` (TCP) or ``Port(53, "udp")``.

    ``Service(ports=...)`` names the ports a service binds itself and ``Firewall(allow=...)``
    opens ports; both also take a bare ``int``, a TCP port. *one_way* drops outbound traffic
    leaving from this source port before the conntrack established rule.
    """

    number: int
    protocol: Literal["tcp", "udp"] = "tcp"
    _: KW_ONLY
    one_way: bool = False

    def __post_init__(self) -> None:
        number = self.number
        if isinstance(number, bool) or not isinstance(number, int) or not 0 < number < 65536:
            raise _fail(
                self,
                f"port {number!r} is not a port number (1-65535).",
                hint="Pass a port in 1..65535: TCP(443).",
            )
        _require_choice(self, self.protocol, ("tcp", "udp"), "protocol")
        if not isinstance(self.one_way, bool):
            raise _fail(
                self,
                f"one_way= must be True or False, got {self.one_way!r}.",
                hint="Pass one_way=True or one_way=False.",
            )

    def __str__(self) -> str:
        return f"{self.number}/{self.protocol}"


def _require_ports(owner: object, name: str) -> None:
    """Normalize field *name* of *owner* to a tuple of :class:`Port` (an ``int`` is TCP)."""
    values = getattr(owner, name)
    if isinstance(values, (str, bytes, int, Port)) or not isinstance(values, (tuple, list)):
        raise _fail(owner, f"{name} must be a tuple of ports, got {values!r}.", hint="(8080,)")
    ports = tuple(value if isinstance(value, Port) else Port(value) for value in values)
    object.__setattr__(owner, name, ports)


@dataclass(frozen=True, slots=True)
class Firewall(Declared):
    """An nftables firewall: inbound traffic is dropped unless allowed; outbound is not filtered.

    Resolution expands it into ``/etc/nftables.conf``, the ``nftables`` package and an enabled
    ``nftables.service``. Inbound it accepts established and related traffic, loopback, the
    ICMPv6 messages IPv6 cannot work without (RFC 4890), DHCP replies, *allow*, port 22 with
    *ssh*, and with *collect* every port a service of the variant declares
    (``Service(ports=...)``, a ``socket=Listen(port)`` that is not loopback-only). The rest is
    dropped (*default* ``"drop"``) or answered with a TCP reset or ICMP unreachable
    (``"reject"``); nothing is forwarded.

    Outbound traffic is unfiltered until *egress* is ``"filter"``: then the output chain
    drops what no rule accepts, and *egress_rules* are the rules, beside the replies to
    accepted inbound traffic, loopback, the DHCP client and the ICMPv6 messages IPv6 needs.
    A ``Service``'s or ``Task``'s own *egress* accepts what it sends beyond them, matched
    by its user. Either way the cloud metadata servers (:data:`CLOUD_METADATA`) are
    reachable only by the units whose *egress* names them.

    *modes* (:class:`FirewallMode`, ``production`` first) make the ruleset switchable: a port
    a mode names opens in that mode only, whatever listens on it, a mode's *egress_rules*
    accept in that mode only, and ``mode-switch`` (``tools/``) changes the mode at run time,
    each switch extended into RTMR3. The image boots into ``production``.
    """

    allow: tuple[Port | int, ...] = ()
    _: KW_ONLY
    default: Literal["drop", "reject"] = "drop"
    ssh: bool = False
    collect: bool = True
    egress: Literal["unfiltered", "filter"] = "unfiltered"
    egress_rules: tuple[EgressRule, ...] = ()
    modes: tuple[FirewallMode, ...] = ()
    protected: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _require_ports(self, "allow")
        _require_choice(self, self.default, ("drop", "reject"), "default")
        _require_choice(self, self.egress, ("unfiltered", "filter"), "egress")
        _require_bool(self, self.ssh, "ssh")
        _require_bool(self, self.collect, "collect")
        _freeze(self, "egress_rules", "protected")
        for host in self.protected:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                raise _fail(
                    self,
                    f"protected host {host!r} is not an IP address.",
                    hint='Pass an IP address such as "10.88.0.100".',
                ) from None
        for rule in self.egress_rules:
            if not isinstance(rule, EgressRule):
                raise _fail(
                    self,
                    f"egress rule {rule!r} is not an EgressRule.",
                    hint="Egress(ports=[TCP(443)], hosts=[...])",
                )
        if self.egress == "unfiltered" and self.egress_rules:
            raise _fail(
                self,
                "egress_rules need egress='filter'; nothing is filtered outbound without it.",
                hint="Pass egress='filter' to drop the outbound traffic no rule accepts.",
            )
        for rule in self.egress_rules:
            if rule.host in CLOUD_METADATA:
                raise _fail(
                    self,
                    f"egress rule to {rule.host} opens the cloud metadata server to the whole "
                    "image.",
                    hint="Give it to the one service that reads it: "
                    "Service(..., egress=Egress(metadata=True)).",
                )
        _freeze(self, "modes")
        _check_modes(self)


MODE_RESERVED = ("tdx", "simulated")
"""The security mode's words (``run mode``, the evidence's ``mode``), which never name a
firewall mode."""
PRODUCTION_MODE = "production"
"""The firewall mode an image with modes boots into."""
_MODE_NAME = re.compile(r"[a-z][a-z0-9]{0,23}")


@dataclass(frozen=True, slots=True)
class FirewallMode:
    """One mode of a switchable :class:`Firewall`: the ports it opens (*ingress*), what it
    may send beyond the image's egress (*egress_rules*), how many seconds it lasts once
    switched to (*lasts*; ``0``, production's alone, until the next switch), and optional
    transition guards (*after*, the mode that must be in force first, and *wait*, seconds
    that *after* must have been active on ``CLOCK_BOOTTIME``)."""

    name: str
    ingress: tuple[Port | int, ...] = ()
    egress_rules: tuple[EgressRule, ...] = ()
    lasts: int = 0
    after: str | None = None
    wait: int = 0

    def __post_init__(self) -> None:
        _require_ports(self, "ingress")
        _freeze(self, "egress_rules")
        if not isinstance(self.name, str) or not _MODE_NAME.fullmatch(self.name):
            raise _fail(
                self,
                f"mode name {self.name!r} is not lower-case letters and digits.",
                hint='Name it like "maintenance".',
            )
        if self.name in MODE_RESERVED:
            raise _fail(
                self,
                f"mode {self.name!r} is a word of the security mode (`run mode`), not a "
                "firewall mode.",
                hint='Name it for what it opens: "maintenance", "debug".',
            )
        if isinstance(self.lasts, bool) or not isinstance(self.lasts, int) or self.lasts < 0:
            raise _fail(self, f"lasts {self.lasts!r} is not seconds.", hint="lasts=1800")
        if self.after is not None and (
            not isinstance(self.after, str)
            or not _MODE_NAME.fullmatch(self.after)
            or self.after in MODE_RESERVED
        ):
            raise _fail(
                self,
                f"after {self.after!r} is not a firewall mode name.",
                hint='Pass another mode name such as after="stopped".',
            )
        if isinstance(self.wait, bool) or not isinstance(self.wait, int) or self.wait < 0:
            raise _fail(self, f"wait {self.wait!r} is not seconds.", hint="wait=300")
        if self.wait and self.after is None:
            raise _fail(
                self,
                "wait= requires after= to name the mode to wait in first.",
                hint='FirewallMode("maintenance", ..., after="stopped", wait=300)',
            )


def _check_modes(firewall: Firewall) -> None:
    """``production`` first and lasting, the others closing, no SSH in production (a
    mode's egress where the output chain filters nothing is refused when it renders, once
    the image's egress is final)."""
    if not firewall.modes:
        return
    names = [mode.name for mode in firewall.modes]
    if names[0] != PRODUCTION_MODE or len(set(names)) != len(names):
        raise _fail(
            firewall,
            f"modes {names} must start with {PRODUCTION_MODE!r}, each name once.",
            hint='modes={"production": Mode(...), "maintenance": Mode(ingress=[TCP(22)])}',
        )
    by_name = {mode.name: mode for mode in firewall.modes}
    production = firewall.modes[0]
    if production.lasts:
        raise _fail(
            firewall,
            "the production mode closes after lasts=, but the image boots into it and returns "
            "to it.",
            hint="Drop lasts= from production.",
        )
    if production.after is not None or production.wait:
        raise _fail(
            firewall,
            "the production mode cannot guard entry with after= or wait=: the image boots into "
            "it and returns to it on expiry.",
            hint="Drop after= and wait= from production.",
        )
    if any(isinstance(port, Port) and port.number == 22 for port in production.ingress):
        raise _fail(
            firewall,
            "the production mode opens port 22: production is what a verifier's policy "
            "trusts, and SSH belongs in a window that closes.",
            hint='Open it in another mode: "maintenance": Mode(ingress=[TCP(22)]).',
        )
    for mode in firewall.modes[1:]:
        if not mode.lasts:
            raise _fail(
                firewall,
                f"mode {mode.name!r} never closes: every mode but production lasts a while.",
                hint=f'{mode.name}: Mode(..., lasts="30m").',
            )
        if mode.after is not None:
            if mode.after == mode.name:
                raise _fail(
                    firewall,
                    f"mode {mode.name!r} names itself in after=.",
                    hint='Name a different mode, such as after="stopped".',
                )
            prereq = by_name.get(mode.after)
            if prereq is None:
                raise _fail(
                    firewall,
                    f"mode {mode.name!r} requires after={mode.after!r}, which is not declared "
                    f"({', '.join(names)}).",
                    hint=f'Add "{mode.after}": Mode() to modes=.',
                )
            if prereq.lasts and mode.wait >= prereq.lasts:
                raise _fail(
                    firewall,
                    f"mode {mode.name!r} waits {mode.wait}s in {prereq.name!r}, which expires "
                    f"after {prereq.lasts}s.",
                    hint=f'Give "{prereq.name}" a longer lasts= than {mode.name!r}\'s wait=.',
                )


CLOUD_METADATA = ("169.254.169.254", "168.63.129.16", "fd20:ce::254")
"""The cloud metadata servers, where the instance's identity token lives: the metadata
server of Compute Engine and Azure's IMDS (169.254.169.254, Compute Engine's also at
fd20:ce::254) and Azure's wire server (168.63.129.16). The firewall drops what any process
sends them, except the DNS and time Compute Engine's serves and what a unit's ``egress``
accepts."""


@dataclass(frozen=True, slots=True)
class ContainerRoot(Declared):
    """A container's read-only root, built as the subimage ``mkosi.images/<name>/`` from the
    image's snapshot: *packages* from its repositories, *files* copied in, and empty
    *directories* the unit binds onto. The payload ships it at
    ``/usr/lib/tundravm/containers/<name>.raw`` (``Container`` composes it).

    *network* is its veth, which the variant's ``Firewall`` forwards (``None``: its namespace
    holds ``lo`` only); *endpoints* the host's loopback ``host:port`` its namespace relays;
    *account* the user it runs as, with the uid and gid the host pins for it, written into
    the root's ``passwd`` and ``group``; *ssh_port* the port its sshd listens on, if any;
    *mount_files* the empty files a file bind lands on; *hosts* the ``(address, names)``
    lines of the root's ``/etc/hosts``, which its egress pins (the root resolves nothing
    else)."""

    name: str
    packages: tuple[str, ...]
    _: KW_ONLY
    files: tuple[File, ...] = ()
    directories: tuple[str, ...] = ()
    network: ContainerNetwork | None = None
    endpoints: tuple[str, ...] = ()
    mount_files: tuple[str, ...] = ()
    account: User | None = None
    ssh_port: int | None = None
    hosts: tuple[HostsEntry, ...] = ()

    @property
    def ports(self) -> tuple[Port, ...]:
        """The host ports DNATed to it: what the cloud firewall and ``tundravm run`` open."""
        return () if self.network is None else self.network.expose

    def __post_init__(self) -> None:
        _freeze(self, "packages", "files", "directories", "endpoints", "mount_files", "hosts")
        _check_hosts_entries(self, self.hosts)
        if self.network is not None and not isinstance(self.network, ContainerNetwork):
            raise _fail(
                self,
                f"network= holds {self.network!r}, not a ContainerNetwork.",
                hint="Let Container compose it.",
            )
        if not isinstance(self.name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", self.name):
            raise _fail(
                self,
                f"container name {self.name!r} must be lower-case letters, digits and '-'.",
                hint='Name it like a unit: ContainerRoot("web", ("busybox",)).',
            )
        if self.name in ("payload", "azure", "gcp"):
            raise _fail(
                self,
                f"container name {self.name!r} is a subimage tundravm writes.",
                hint="Name it after what it runs.",
            )
        if not self.packages:
            raise _fail(
                self,
                "a container root needs at least one package: its program comes from one.",
                hint='ContainerRoot("web", ("busybox",))',
            )
        for package in self.packages:
            _require_name(self, package, "package")
        for item in self.files:
            if not isinstance(item, File) or item.stage != "extra":
                raise _fail(
                    self,
                    f"files= holds {item!r}, not a File.",
                    hint='files=(File("/srv/www/index.html", "..."),)',
                )
        for path in (*self.directories, *self.mount_files):
            _require_absolute(self, path, "directory")
        account = self.account
        if account is not None and (
            not isinstance(account, User)
            or account.uid is None
            or not isinstance(account.primary_group, int)
        ):
            raise _fail(
                self,
                f"account= holds {account!r}, not a User with a pinned uid and gid.",
                hint='account=User("web", uid=60600, primary_group=60600)',
            )


@dataclass(frozen=True, slots=True)
class Hosts(Declared):
    """Names pinned to addresses in the variant's ``/etc/hosts``: *entries* are
    ``(address, names)`` pairs, one line each. Resolution writes the file once from every
    ``Hosts`` of the variant (*name* says who pins: ``egress`` for the image's filter, a
    component's name for its own) and the cloud glue's entry, after the loopback lines
    Debian's installer writes. ``systemd-resolved`` reads it before any resolver."""

    name: str
    entries: tuple[HostsEntry, ...]

    def __post_init__(self) -> None:
        _require_name(self, self.name, "name")
        _freeze(self, "entries")
        if not self.entries:
            raise _fail(self, "entries is empty.", hint="Declare a Hosts only with entries.")
        _check_hosts_entries(self, self.entries)


def _check_hosts_entries(owner: object, entries: tuple[HostsEntry, ...]) -> None:
    hint = "Pass (address, names) pairs: (('203.0.113.7', ('api.example',)),)."
    for entry in entries:
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise _fail(owner, f"hosts entry {entry!r} is not (address, names).", hint=hint)
        address, names = entry
        try:
            ipaddress.ip_address(address)
        except (TypeError, ValueError):
            raise _fail(
                owner, f"hosts address {address!r} is not an IP address.", hint=hint
            ) from None
        if (
            not isinstance(names, tuple)
            or not names
            or not all(isinstance(n, str) and _EGRESS_NAME.fullmatch(n) for n in names)
        ):
            raise _fail(owner, f"hosts names {names!r} are not host names.", hint=hint)


@dataclass(frozen=True, slots=True)
class ContainerNetwork:
    """A container's veth: *interface* on the host at *host*, the container at *address*,
    both on one /30 of 169.254.0.0/16; *egress_rules* are what it may send (the forward
    chain refuses the rest), *modes* ``(mode, rule)`` what it may send in that firewall mode
    only, *expose* the host ports DNATed to *address* and *serves* the ports host processes
    reach at *address*."""

    interface: str
    host: str
    address: str
    egress_rules: tuple[EgressRule, ...] = ()
    expose: tuple[Port, ...] = ()
    modes: tuple[tuple[str, EgressRule], ...] = ()
    serves: tuple[Port, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "egress_rules", "expose", "modes", "serves")
        if not isinstance(self.interface, str) or not re.fullmatch(
            r"ve-[a-z0-9-]{1,12}", self.interface
        ):
            raise _fail(
                self,
                f"interface {self.interface!r} is not ve- and at most 12 characters.",
                hint="Let Container name it.",
            )
        for address in (self.host, self.address):
            if not isinstance(address, str) or not ipaddress.ip_address(address).is_link_local:
                raise _fail(self, f"{address!r} is not a link-local address.", hint="169.254.1.1")
        for port in self.expose:
            if not isinstance(port, Port):
                raise _fail(self, f"expose holds {port!r}, not a Port.", hint="Port(8081)")
        for rule in self.egress_rules:
            if not isinstance(rule, EgressRule):
                raise _fail(self, f"egress rule {rule!r} is not an EgressRule.", hint="Egress()")


@dataclass(frozen=True, slots=True)
class EgressRule:
    """One accept of a filtered output chain: *port* (``None``: every port) of *host* (an
    address or CIDR block; ``None``: any address), or of *name*.

    *name* is a host name: nftables matches addresses, so the rule accepts the addresses
    of the sets :func:`host_sets` names after it, which ``egress-resolve`` fills at boot
    from ``systemd-resolved`` and refreshes; until it does, the rule accepts nothing. A
    named rule takes a port and no *host*.

    *origins* say who asked for it: the component (``image`` for the image's own
    ``Egress``, the unit for a service's own). They become the rule's comment, with
    *pinned*, the name *host* is pinned to in ``/etc/hosts``, when there is one.

    *user* accepts it for one system user's sockets alone (``meta skuid``): a packaged
    daemon's, such as chrony's NTP, where a ``Service`` names its own in ``egress``.
    *drop* makes it a drop instead, which its chain holds ahead of every accept: what an
    ``Egress(deny=)`` names.
    """

    port: Port | None = None
    host: str | None = None
    origins: tuple[str, ...] = ()
    name: str | None = None
    user: str | None = None
    pinned: str | None = None
    drop: bool = False

    def __post_init__(self) -> None:
        if self.port is not None and not isinstance(self.port, Port):
            raise _fail(self, f"port {self.port!r} is not a Port.", hint="Egress(ports=[TCP(443)])")
        if self.host is not None and (
            not isinstance(self.host, str) or not _EGRESS_HOST.fullmatch(self.host)
        ):
            raise _fail(
                self,
                f"egress host {self.host!r} is not an address or a CIDR block.",
                hint="Pass '10.0.0.5' or '10.0.0.0/8'.",
            )
        if self.name is not None and (
            not isinstance(self.name, str)
            or not _EGRESS_NAME.fullmatch(self.name)
            or self.host is not None
            or self.port is None
        ):
            raise _fail(
                self,
                f"egress name {self.name!r} is not a host name with a port and no address.",
                hint="EgressRule(Port(443), name='api.example.com')",
            )
        if self.port is None and self.host is None:
            raise _fail(
                self,
                "a rule needs a port, a host or both.",
                hint="Egress(ports=[TCP(443)]) or Egress(hosts=['10.0.0.5:443'])",
            )
        if self.user is not None and (
            not isinstance(self.user, str) or not _GROUP_NAME.fullmatch(self.user)
        ):
            raise _fail(self, f"user {self.user!r} is not a user name.", hint="user='_chrony'")
        if self.pinned is not None and (
            not isinstance(self.pinned, str)
            or not _EGRESS_NAME.fullmatch(self.pinned)
            or self.host is None
            or "/" in self.host
        ):
            raise _fail(
                self,
                f"pinned name {self.pinned!r} needs a host name and one address.",
                hint="EgressRule(Port(443), '203.0.113.7', pinned='api.example')",
            )
        if not isinstance(self.drop, bool):
            raise _fail(self, f"drop {self.drop!r} is not True or False.", hint="drop=True")
        if self.drop and self.name is not None:
            raise _fail(
                self,
                f"a drop of {self.name} would hold nothing until DNS answers at boot.",
                hint="Drop the addresses: EgressRule(Port(443), '203.0.113.7', drop=True)",
            )
        object.__setattr__(self, "origins", tuple(self.origins))
        for who in self.origins:
            if not isinstance(who, str) or not who:
                raise _fail(self, f"origin {who!r} is not who asked.", hint="origins=('image',)")

    @property
    def verdict(self) -> str:
        """The rule's nftables verdict: ``drop`` or ``accept``."""
        return "drop" if self.drop else "accept"

    @property
    def comment(self) -> str:
        """*origins*, comma separated, then *pinned* in parentheses."""
        text = ", ".join(dict.fromkeys(self.origins))
        return text if self.pinned is None else f"{text} ({self.pinned})"

    def __str__(self) -> str:
        user = "" if self.user is None else f" as {self.user}"
        return ("deny " if self.drop else "") + self._destination() + user

    def _destination(self) -> str:
        if self.name is not None:
            return f"{self.name}:{self.port}"
        if self.host is None:
            return str(self.port)
        if self.port is None:
            return self.host
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


def host_sets(name: str) -> tuple[str, str]:
    """The nftables sets holding *name*'s IPv4 and IPv6 addresses, in ``inet filter``."""
    return f"host4_{name}", f"host6_{name}"


@dataclass(frozen=True, slots=True)
class UnitReady(Ready):
    """``task.ready``: "the boot :class:`Task` whose unit is *step* has finished".

    ``Service``/``Task``/``Unit``/``Mount(needs=[task.ready])`` renders ``After=`` and
    ``Requires=`` on that unit. A ``BootStep`` cannot wait for one.
    """

    @property
    def unit(self) -> str:
        """The unit that must have finished."""
        return self.step


@dataclass(frozen=True, slots=True)
class UnitOutput(UnitReady):
    """``task.output(path)``: "start after that boot task, and only if it wrote *path*".

    The fail-safe idiom: a setup task that fails writes nothing, so its consumer renders
    ``After=`` and ``Wants=`` on the task (never ``Requires=``) and
    ``ConditionPathExists=`` on *path*: systemd skips it, not fails it, and nothing
    crash-loops on a missing config. A ``Service`` or a ``Task`` takes it.
    """

    path: str = ""

    def __post_init__(self) -> None:
        Ready.__post_init__(self)
        _require_absolute(self, self.path, "path")


def _require_service_name(owner: object, name: object) -> None:
    if not isinstance(name, str) or not _UNIT_NAME.fullmatch(name):
        raise _fail(
            owner,
            f"invalid unit name {name!r}.",
            hint='Use letters, digits, "-", "_" and "@": Service("app", [...]).',
        )
    if "." in name and not name.endswith(".service"):
        raise _fail(
            owner,
            f"{name!r} must be a .service unit.",
            hint=f'Service("{str(name).partition(".")[0]}", [...]): the .service is implied.',
        )


def _require_command(owner: object, command: object, what: str) -> None:
    if isinstance(command, str):
        _require_name(owner, command, what)
        words = command.split()
    elif isinstance(command, tuple) and command:
        _require_names(owner, command, f"{what} argument")
        words = list(command)
    else:
        raise _fail(
            owner,
            f"{what} must be a command line or a non-empty argv.",
            hint='Pass argv: Service("app", ["/usr/bin/app"]).',
        )
    if not words[0].lstrip("+-!@:").startswith("/"):
        raise _fail(
            owner,
            f"{what} {words[0]!r} is not an absolute path.",
            hint="Spell the program's full path (systemd does not search $PATH): "
            f"'/usr/bin/{words[0].lstrip('+-!@:')}'.",
        )


@dataclass(frozen=True, slots=True)
class Task(Declared):
    """A oneshot job: ``Task("migrate", "/usr/bin/app migrate")`` runs once per boot.

    Without *schedule* the unit is ``Type=oneshot`` + ``RemainAfterExit=yes``, enabled into
    the boot target, and ``.ready`` lets other units wait for it. With
    ``schedule=Every("1h")`` or ``Calendar("daily")`` it also renders ``<name>.timer``
    (enabled into ``timers.target``) and the service is left for the timer to start.
    *user* ``None`` runs it as a system user named after the task (declared unless the
    variant declares it), ``Dynamic()`` as a transient user, ``Root()`` as root with no
    ``User=`` line (root plumbing); *state* is its
    ``StateDirectory=`` (and working directory); *timeout* bounds each run
    (``TimeoutStartSec=``, ``None``: systemd's unbounded oneshot default); *hardening*
    defaults to ``Hardening.strict()``. *needs* waits for runtime-init steps and
    *conditions* gate it (``Condition.virtualization("google")``), as on :class:`Service`.
    *env*, *credentials*, *groups*, *working_dir*, *logs*, *runtime*, *timeout_stop*,
    *kill_mode*, *write_paths* and *directives* render as :class:`Service`'s do (a public
    ``Service(timer=...)`` keeps every keyword through them). A scheduled task requires the
    execution gate as a ``Service`` does; a boot task does not (probes and boot plumbing
    stay readable on a refused boot).
    """

    name: str
    command: str | tuple[str, ...]
    _: KW_ONLY
    schedule: Every | Calendar | None = None
    description: str | None = None
    user: str | Dynamic | Root | None = None
    group: str | None = None
    state: str | None = None
    timeout: str | None = "5min"
    after: tuple[UnitTarget, ...] = ()
    requires: tuple[UnitTarget, ...] = ()
    wants: tuple[UnitTarget, ...] = ()
    needs: Sequence[Ready] = (RUNTIME_INIT,)
    hardening: Hardening = Hardening.strict()
    wanted_by: str | None = None
    conditions: tuple[Condition, ...] = ()
    env: Mapping[str, str] = field(default_factory=FrozenMap)
    credentials: Mapping[str, str] = field(default_factory=FrozenMap)
    groups: tuple[str, ...] = ()
    working_dir: str | None = None
    logs: str | None = None
    runtime: str | None = None
    timeout_stop: str | None = None
    kill_mode: Literal["control-group", "mixed", "process", "none"] | None = None
    directives: Extra = field(default_factory=FrozenMap)
    egress: tuple[EgressRule, ...] = ()
    write_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _freeze(self, "command", "conditions", "groups", "write_paths")
        _require_egress(self)
        _require_env(self)
        for path in self.write_paths:
            optional = isinstance(path, str) and path.startswith("-")
            _require_absolute(self, path[1:] if optional else path, "write_paths entry")
        for name, target in _freeze_map(self, "credentials").items():
            if not _ENTRY_NAME.fullmatch(name):
                raise _fail(self, f"invalid credential name {name!r}.", hint="Use 'api-token'.")
            _require_absolute(self, target, f"credential {name!r}")  # type: ignore[arg-type]
        for group in self.groups:
            if not isinstance(group, str) or not _GROUP_NAME.fullmatch(group):
                raise _fail(
                    self,
                    f"invalid group name {group!r} in groups=.",
                    hint='groups=["tdx"]: each a group name.',
                )
        if self.working_dir is not None:
            _require_absolute(self, self.working_dir, "working_dir")
        for what in ("logs", "runtime"):
            if (directory := getattr(self, what)) is not None:
                _require_name(self, directory, what)
                _require_relative(self, directory, what)
        if self.timeout_stop is not None:
            _require_span(self, self.timeout_stop, "timeout_stop", "TimeoutStopSec", "Service")
        if self.kill_mode is not None:
            _require_choice(
                self, self.kill_mode, ("control-group", "mixed", "process", "none"), "kill_mode"
            )
        require_extra(self, ("Service",), SERVICE_OWNED, name="directives")
        condition_entries(self, self.conditions)
        _require_service_name(self, self.name)
        if "@" in self.name:
            raise _fail(
                self,
                f"task {self.name!r} cannot be a template unit.",
                hint="Name the service without @.",
            )
        _require_command(self, self.command, "command")
        if self.schedule is not None and not isinstance(self.schedule, (Every, Calendar)):
            raise _fail(
                self,
                f"schedule must be Every(...) or Calendar(...), got {self.schedule!r}.",
                hint='timer=Every("1h") or timer=Calendar("daily")',
            )
        if self.user is not None and not isinstance(self.user, (Dynamic, Root)):
            if not isinstance(self.user, str) or not _GROUP_NAME.fullmatch(self.user):
                raise _fail(
                    self,
                    f"invalid user name {self.user!r}.",
                    hint='Use lower case letters, digits, "-" and "_": user="app".',
                )
        stem = unit_name(self.name).removesuffix(".service")
        if self.user is None and not (_GROUP_NAME.fullmatch(stem) and len(stem) <= 32):
            raise _fail(
                self,
                f"task {self.name!r} would run as user {stem!r}, which is not a valid user name.",
                hint="Pass user=, a user the image declares, or rename the service.",
            )
        for what in ("group", "description", "wanted_by"):
            if (value := getattr(self, what)) is not None:
                _require_name(self, value, what)
        if self.state is not None:
            _require_relative(self, self.state, "state")
        if self.timeout is not None:
            _require_span(self, self.timeout, "timeout", "TimeoutStartSec", "Service")
        require_targets(self, "after", "requires", "wants")
        _require_steps(self, "needs", sentinel=True)
        if not isinstance(self.hardening, Hardening):
            raise _fail(
                self,
                f"hardening must be a Hardening, got {self.hardening!r}.",
                hint='hardening="static", a preset name, or Hardening.preset(...)',
            )
        if self.schedule is not None and self.wanted_by is not None:
            raise _fail(
                self,
                "a scheduled task is started by its timer; drop wanted_by.",
                hint="Drop timer= to run it at boot, or keep timer= alone.",
            )

    @property
    def unit(self) -> str:
        """The ``.service`` unit name."""
        return unit_name(self.name)

    @property
    def ready(self) -> UnitReady:
        """A ``needs=`` handle: "this boot task has finished" (not for scheduled tasks)."""
        if self.schedule is not None:
            raise ValidationError(
                f'Service("{self.name}") runs on a timer, so it never finishes at boot.',
                hint="Wait for a service without timer=, or drop it from requires=.",
            )
        return UnitReady(self.unit)

    def output(self, path: str) -> UnitOutput:
        """A ``needs=`` (or public ``requires=``) handle: start after this boot task, and
        only if it wrote *path* (:class:`UnitOutput`)."""
        return UnitOutput(self.ready.unit, path)


@dataclass(frozen=True, slots=True)
class Mount(Declared):
    """A filesystem mounted by systemd: ``Mount("/var/lib/app/cache", "tmpfs", type="tmpfs")``.

    The unit is named from *where* (``systemd-escape --path``:
    ``/var/lib/app/cache`` -> ``var-lib-app-cache.mount``). *options* render
    ``Options=`` joined with commas. Enabled mounts are wanted by ``local-fs.target``;
    a mount that *needs* a runtime-init step (a bind mount from an encrypted disk) is
    wanted by the boot target instead and gains ``nofail``, so it is not ordered before
    ``local-fs.target``. For encrypted and data disks use :class:`Disk`.
    """

    where: str
    what: str
    _: KW_ONLY
    type: str | None = None
    options: tuple[str, ...] = ()
    description: str | None = None
    after: tuple[UnitTarget, ...] = ()
    requires: tuple[UnitTarget, ...] = ()
    needs: Sequence[Ready] = ()
    enabled: bool = True
    wanted_by: str | None = None

    def __post_init__(self) -> None:
        _freeze(self, "options")
        _require_absolute(self, self.where, "where")
        if self.where == "/" or posixpath.normpath(self.where) != self.where:
            raise _fail(
                self,
                f"mount point {self.where!r} must be a normalized path other than /.",
                hint=f"Use {posixpath.normpath(self.where)!r}.",
            )
        _require_name(self, self.what, "what")
        if any(ch.isspace() for ch in self.what):
            raise _fail(
                self,
                f"what {self.what!r} contains whitespace.",
                hint="Name what to mount without spaces.",
            )
        if self.type is not None and (
            not isinstance(self.type, str) or not _FS_TYPE.fullmatch(self.type)
        ):
            raise _fail(
                self,
                f"invalid filesystem type {self.type!r}.",
                hint='Name a filesystem type like "ext4".',
            )
        for option in self.options:
            if (
                not isinstance(option, str)
                or not option
                or any(ch.isspace() or ch == "," for ch in option)
            ):
                raise _fail(
                    self,
                    f"invalid mount option {option!r}.",
                    hint="Pass one option per item: options=('size=256M', 'mode=0750').",
                )
        for what in ("description", "wanted_by"):
            if (value := getattr(self, what)) is not None:
                _require_name(self, value, what)
        _require_bool(self, self.enabled, "enabled")
        require_targets(self, "after", "requires")
        _require_steps(self, "needs", sentinel=True)

    @property
    def unit(self) -> str:
        """The ``.mount`` unit name (``systemd-escape --path`` of *where*)."""
        return mount_unit(self.where)


type Declaration = (
    Package
    | File
    | FileTree
    | Group
    | User
    | Unit
    | Service
    | Template
    | Hook
    | BootStep
    | Repository
    | Partition
    | Debloat
    | Setting
    | Key
    | Disk
    | Secrets
    | RuntimeTools
    | Build
    | Kernel
    | KernelConfig
    | Task
    | Mount
    | Firewall
    | ContainerRoot
    | Hosts
)
"""One item of a resolved profile: what the image's values and components lowered to, in
the compiler's words; ``Resolved.bind(value.ref)`` finds the one a value made."""

DECLARATION_TYPES: tuple[type, ...] = (
    Package,
    File,
    FileTree,
    Group,
    User,
    Unit,
    Service,
    Template,
    Hook,
    BootStep,
    Repository,
    Partition,
    Debloat,
    Setting,
    Key,
    Disk,
    Secrets,
    RuntimeTools,
    Build,
    Kernel,
    KernelConfig,
    Task,
    Mount,
    Firewall,
    ContainerRoot,
    Hosts,
)


# ── Results ─────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Resolved:
    """One profile of the image after expansion, profile changes and reference checks.

    *profile* is the profile's name, *items* every declaration it holds, *components* the
    names of the components they came from. A component's ``check(resolved)`` reads it.
    """

    profile: str
    targets: tuple[Target, ...]
    """Every target the profile builds, own or inherited (never empty)."""
    items: tuple[Declaration, ...]
    components: tuple[str, ...]
    production: bool = True
    """Whether its builds are production builds: ``False`` for ``Profile(production=False)``
    and the ``dev`` profile."""

    def __post_init__(self) -> None:
        _freeze(self, "targets")
        if not self.targets:
            raise _fail(
                self,
                f"profile {self.profile!r} resolved to no targets.",
                hint="Image(targets=['qemu'])",
            )

    def bind(self, ref: Ref) -> Declaration:
        """The profile's final declaration *ref* names; ``ValidationError`` when absent."""
        for item in self.items:
            if item.ref == ref:
                return item
        raise ValidationError(
            f"profile {self.profile!r} does not declare {ref}.",
            hint=f"Declare {ref} in the image or the profile, or reference one it declares.",
        )


__all__ = [
    "BASE_VARIANT",
    "ALL_STEPS",
    "BUILTIN_STEPS",
    "RUNTIME_INIT",
    "DECLARATION_TYPES",
    "PHASES",
    "TARGETS",
    "BootStep",
    "Build",
    "Cargo",
    "ContainerNetwork",
    "ContainerRoot",
    "account_clash",
    "VariantChange",
    "Check",
    "Debloat",
    "Declaration",
    "Declared",
    "Diagnostic",
    "Disk",
    "Dotnet",
    "EMPTY_FRAGMENT",
    "Edit",
    "CLOUD_METADATA",
    "EgressRule",
    "host_sets",
    "ExternalDelivery",
    "File",
    "FileTree",
    "Firewall",
    "FirewallMode",
    "Fragment",
    "Git",
    "Go",
    "Group",
    "Hook",
    "Http",
    "Install",
    "Calendar",
    "Every",
    "DebianConfig",
    "Kernel",
    "KernelConfig",
    "KernelPatch",
    "Key",
    "Listen",
    "Local",
    "Mount",
    "Mkosi",
    "Package",
    "Pairs",
    "Partition",
    "Phase",
    "Port",
    "Recipe",
    "Ready",
    "Ref",
    "Remove",
    "Repository",
    "Resolved",
    "RuntimeTools",
    "Schema",
    "Secret",
    "SecretEnv",
    "SecretFile",
    "Secrets",
    "Service",
    "Setting",
    "Target",
    "Template",
    "Task",
    "Unit",
    "UnitOutput",
    "UnitReady",
    "User",
    "Variant",
    "key_fields",
    "packages",
]
