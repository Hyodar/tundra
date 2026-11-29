"""``Logrotate``: scheduled log rotation as a self-contained component."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator, Sequence
from dataclasses import field
from typing import Literal

from tundravm._image._component import Component
from tundravm._image._service import Requirement, Service
from tundravm._image._values import File, Package
from tundravm.declarative.model import Calendar, DropIn, Every
from tundravm.errors import ValidationError

__all__ = ["Logrotate"]

CONFIG_DIR = "/etc/tundravm"
LOGROTATE_BIN = "/usr/sbin/logrotate"

_NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
_FREQUENCIES = ("hourly", "daily", "weekly", "monthly")
_SIZE = re.compile(r"^[1-9]\d*[kMG]?$")
_CREATE = re.compile(r"^[0-7]{3,4}(?: [a-z_][a-z0-9_-]{0,31}(?: [a-z_][a-z0-9_-]{0,31})?)?$")
_BAD_TARGET_CHARS = frozenset(" \t\r\n{}\"'#")
_GLOB_CHARS = frozenset("*?[")


def _fail(message: str, *, hint: str) -> ValidationError:
    return ValidationError(f"Logrotate: {message}", hint=hint)


def _target_parent(path: str) -> str:
    """The deepest non-glob directory containing *path*."""
    directory = posixpath.dirname(posixpath.normpath(path))
    while any(ch in _GLOB_CHARS for ch in directory):
        directory = posixpath.dirname(directory)
    return directory


def _check_targets(target: str | Sequence[str]) -> tuple[str, ...]:
    items = (
        (target,)
        if isinstance(target, str)
        else tuple(target)
        if isinstance(target, Sequence)
        else ()
    )
    if not items:
        raise _fail(
            "target must be an absolute log path or non-empty list of paths.",
            hint='Pass target="/var/log/app/*.log" or target=["/var/log/a.log", "/var/log/b.log"].',
        )
    for item in items:
        if (
            not isinstance(item, str)
            or not item.startswith("/")
            or any(ch in _BAD_TARGET_CHARS for ch in item)
        ):
            raise _fail(
                f"invalid target path {item!r}.",
                hint='Use an absolute path without whitespace or braces, e.g. "/var/log/app.log".',
            )
        if _target_parent(item) == "/":
            raise _fail(
                f"target {item!r} must live inside a subdirectory, not directly under '/'.",
                hint='Put log files in a subdirectory such as "/var/log/app/*.log".',
            )
    return items


def _check_size(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _SIZE.fullmatch(value) is None:
        raise _fail(
            f"{name}={value!r} is not a logrotate size.",
            hint=f'Use a positive number with optional k, M, or G: {name}="100M" or {name}="2G".',
        )
    return value


def _check_create(create: str | None, *, copytruncate: bool) -> str | None:
    if create is None:
        return None
    if copytruncate:
        raise _fail(
            "create= cannot be combined with copytruncate=True.",
            hint="Use copytruncate=True (keeps the open file) or create=, not both.",
        )
    if not isinstance(create, str) or _CREATE.fullmatch(create) is None:
        raise _fail(
            f"create={create!r} is not a valid logrotate create spec.",
            hint='Pass mode with optional user and group, e.g. create="0640 app app".',
        )
    return create


def _check_flags(flags: tuple[tuple[str, bool], ...]) -> list[str]:
    for name, val in flags:
        if not isinstance(val, bool):
            raise _fail(
                f"{name}= must be True or False, got {val!r}.",
                hint=f"Pass {name}=True or {name}=False.",
            )
    flag_map = dict(flags)
    if flag_map["delaycompress"] and not flag_map["compress"]:
        raise _fail(
            "delaycompress=True requires compress=True.",
            hint="Drop delaycompress=True, or keep compress=True.",
        )
    return [name for name, enabled in flags if enabled]


def _check_write_paths(value: Sequence[str]) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise _fail(
            f"write_paths= must be a list of paths, got {value!r}.",
            hint='Pass write_paths=["-/var/log/app"].',
        )
    paths = tuple(value)
    for item in paths:
        if not isinstance(item, str) or not (item.startswith("/") or item.startswith("-/")):
            raise _fail(
                f"write_paths= entry {item!r} must be an absolute path (with optional '-' prefix).",
                hint='Pass write_paths=["-/var/log/app"].',
            )
    return paths


def _default_timer(frequency: str | None, *, size_triggered: bool) -> Every | Calendar:
    if frequency in (None, "hourly") or size_triggered:
        return Every("1h")
    if frequency == "daily":
        return Every("1d")
    if frequency == "weekly":
        return Every("1w")
    return Calendar("monthly")


class Logrotate(Component):
    """Rotate log files with ``logrotate`` on a systemd timer.

    Composes ``Package("logrotate")``, a configuration file at
    ``/etc/tundravm/<name>.conf``, and a scheduled :class:`~tundravm.Service` running
    ``/usr/sbin/logrotate -s /var/lib/<name>/status /etc/tundravm/<name>.conf``.
    *target* is one absolute log path or glob (or a list of them). ``ReadWritePaths=``
    is derived from *target*'s parent directories unless *write_paths* overrides it, and
    *timer* defaults from *frequency* (hourly whenever *maxsize*, *size*, or
    ``frequency=None`` is set).
    """

    name: str = field(kw_only=False)
    target: str | Sequence[str] = field(kw_only=False)
    frequency: Literal["hourly", "daily", "weekly", "monthly"] | None = "daily"
    rotate: int = 7
    maxsize: str | None = None
    size: str | None = None
    compress: bool = True
    delaycompress: bool = False
    missingok: bool = True
    notifempty: bool = True
    copytruncate: bool = False
    create: str | None = None
    timer: Every | Calendar | None = None
    user: str | None = None
    groups: Sequence[str | object] = ()
    requires: Sequence[Requirement] = ()
    write_paths: Sequence[str] = ()
    description: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _NAME.fullmatch(self.name):
            raise _fail(
                f"{self.name!r} is not a logrotate unit name.",
                hint='Use lower-case letters, digits, and "-": Logrotate("app-logs", ...).',
            )
        object.__setattr__(self, "target", _check_targets(self.target))
        if self.frequency is not None and self.frequency not in _FREQUENCIES:
            raise _fail(
                f"frequency={self.frequency!r} is not supported.",
                hint=f"Use one of: {', '.join(_FREQUENCIES)}, or None.",
            )
        if isinstance(self.rotate, bool) or not isinstance(self.rotate, int) or self.rotate < 0:
            raise _fail(
                f"rotate={self.rotate!r} must be a non-negative integer.",
                hint="Pass rotate=7 (or 0 to remove old logs without keeping copies).",
            )
        _check_size(self.maxsize, "maxsize")
        _check_size(self.size, "size")
        flags = _check_flags(self._flags())
        _check_create(self.create, copytruncate="copytruncate" in flags)
        if self.timer is not None and not isinstance(self.timer, (Every, Calendar)):
            raise _fail(
                f"timer={self.timer!r} must be Every(...) or Calendar(...).",
                hint='Pass timer=Every("1h") or timer=Calendar("daily").',
            )
        for keyword in ("groups", "requires"):
            value = getattr(self, keyword)
            if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
                raise _fail(f"{keyword}= must be a list, got {value!r}.", hint=f"{keyword}=[...]")
            object.__setattr__(self, keyword, tuple(value))
        object.__setattr__(self, "write_paths", _check_write_paths(self.write_paths))

    def _flags(self) -> tuple[tuple[str, bool], ...]:
        return (
            ("compress", self.compress),
            ("delaycompress", self.delaycompress),
            ("missingok", self.missingok),
            ("notifempty", self.notifempty),
            ("copytruncate", self.copytruncate),
        )

    @property
    def config_path(self) -> str:
        """Where the generated ``logrotate`` configuration file is shipped."""
        return f"{CONFIG_DIR}/{self.name}.conf"

    @property
    def config_text(self) -> str:
        """The rendered ``logrotate`` configuration stanza."""
        lines: list[str] = []
        if self.frequency is not None:
            lines.append(self.frequency)
        if self.maxsize is not None:
            lines.append(f"maxsize {self.maxsize}")
        if self.size is not None:
            lines.append(f"size {self.size}")
        lines.append(f"rotate {self.rotate}")
        lines.extend(name for name, enabled in self._flags() if enabled)
        if self.create is not None:
            lines.append(f"create {self.create}")
        targets = (self.target,) if isinstance(self.target, str) else tuple(self.target)
        header = " ".join(targets)
        return f"{header} {{\n" + "".join(f"    {line}\n" for line in lines) + "}\n"

    @property
    def resolved_timer(self) -> Every | Calendar:
        """The systemd timer schedule used by this component's service."""
        if self.timer is not None:
            return self.timer
        return _default_timer(
            self.frequency, size_triggered=self.maxsize is not None or self.size is not None
        )

    @property
    def resolved_write_paths(self) -> tuple[str, ...]:
        """``ReadWritePaths=`` entries granting write access to rotated log directories."""
        if self.write_paths:
            return tuple(self.write_paths)
        targets = (self.target,) if isinstance(self.target, str) else tuple(self.target)
        dirs = dict.fromkeys(_target_parent(item) for item in targets)
        return tuple(f"-{directory}" for directory in dirs)

    def compose(self) -> Iterator[Package | File | Service]:
        yield Package("logrotate")
        yield File.text(self.config_path, self.config_text)
        yield Service(
            self.name,
            [LOGROTATE_BIN, "-s", f"/var/lib/{self.name}/status", self.config_path],
            user=self.user,
            groups=self.groups,
            state=self.name,
            requires=self.requires,
            timer=self.resolved_timer,
            unit=DropIn(write_paths=self.resolved_write_paths),
            description=self.description,
        )
