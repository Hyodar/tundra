"""PromQL selectors for what an image declares, so a :class:`RecordingRule` names a unit or
a mount the way the image file does: ``f"max({searcher.metrics.active})"``,
``data.metrics.available.over("128Gi")``.

A selector is the PromQL text itself with its labels filled in, so an f-string holds it
without doubled braces. The series come from ``image-metrics`` (``tools/cmd/image-metrics``)
and the node exporter's filesystem collector.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from tundravm.errors import ValidationError

from .._keywords import Keywords

__all__ = ["HostMetrics", "Selector", "UnitMetrics", "VolumeMetrics"]

_SIZE = re.compile(r"(0|[1-9][0-9]*)(Ki|Mi|Gi|Ti)B?")
_FACTORS = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4}
_WINDOW = re.compile(r"[1-9][0-9]*(?:ms|s|m|h|d|w|y)")


def _label(value: str) -> str:
    """*value* as a PromQL string: backslash and double quote escaped."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _check_window(where: str, value: object, *, label: str = "window") -> str:
    if not isinstance(value, str) or not _WINDOW.fullmatch(value):
        raise ValidationError(
            f"{where}: {label}={value!r} is not a PromQL duration.",
            hint='Pass a duration such as "5m" or "15m".',
        )
    return value


class Selector(str):
    """A PromQL selector, as the text a rule's expression holds:
    ``tundravm_unit_active{unit="searcher.service"}``.

    A selector of bytes compares with a size in binary units: ``.over("128Gi")`` is
    ``... > bool 137438953472``, ``.under("10Gi")`` is ``... < bool 10737418240`` (1 while
    true, else 0). Any other selector compares with a number: ``.under(0.9)`` is
    ``... < bool 0.9``, ``.over(0)`` is ``... > bool 0``. Composable helpers such as
    ``.max()``, ``.sum()``, ``.rate("5m")``, ``.avg_over("15m")`` and
    ``.max_over("10m", offset="5m")`` return a :class:`Selector` so comparisons chain.
    """

    in_bytes: bool

    def __new__(cls, text: str, *, in_bytes: bool = False) -> Selector:
        self = super().__new__(cls, text)
        self.in_bytes = in_bytes
        return self

    def _compare(self, method: str, op: str, threshold: str | int | float) -> Selector:
        if self.in_bytes:
            found = _SIZE.fullmatch(threshold) if isinstance(threshold, str) else None
            if found is None:
                raise ValidationError(
                    f"Selector.{method}: {threshold!r} is not a size in binary units.",
                    hint='Write "128Gi" or "2048MiB": Ki, Mi, Gi or Ti, with or without B.',
                )
            return Selector(f"{self} {op} bool {int(found[1]) * _FACTORS[found[2]]}")
        if isinstance(threshold, str):
            raise ValidationError(
                f"{self} is not in bytes, so .{method}({threshold!r}) compares nothing "
                "it measures.",
                hint=f'Write the comparison: f"{{selector}} {op} bool 0" for {self}.',
            )
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise ValidationError(
                f"Selector.{method}: {threshold!r} is not a number.",
                hint=f"Pass an int or float such as .{method}(0.9).",
            )
        return Selector(f"{self} {op} bool {threshold}")

    def over(self, threshold: str | int | float) -> Selector:
        """``SELECTOR > bool VALUE``: a binary size (``"128Gi"``) for bytes, else a number."""
        return self._compare("over", ">", threshold)

    def under(self, threshold: str | int | float) -> Selector:
        """``SELECTOR < bool VALUE``: a binary size (``"10Gi"``) for bytes, else a number."""
        return self._compare("under", "<", threshold)

    def max(self) -> Selector:
        """``max(SELECTOR)``."""
        return Selector(f"max({self})", in_bytes=self.in_bytes)

    def sum(self) -> Selector:
        """``sum(SELECTOR)``."""
        return Selector(f"sum({self})", in_bytes=self.in_bytes)

    def rate(self, window: str) -> Selector:
        """``rate(SELECTOR[window])``."""
        checked = _check_window("Selector.rate", window)
        return Selector(f"rate({self}[{checked}])")

    def avg_over(self, window: str, *, offset: str | None = None) -> Selector:
        """``avg_over_time(SELECTOR[window])`` (with optional ``offset``)."""
        checked = _check_window("Selector.avg_over", window)
        tail = (
            ""
            if offset is None
            else f" offset {_check_window('Selector.avg_over', offset, label='offset')}"
        )
        return Selector(f"avg_over_time({self}[{checked}]{tail})", in_bytes=self.in_bytes)

    def max_over(self, window: str, *, offset: str | None = None) -> Selector:
        """``max_over_time(SELECTOR[window])`` (with optional ``offset``)."""
        checked = _check_window("Selector.max_over", window)
        tail = (
            ""
            if offset is None
            else f" offset {_check_window('Selector.max_over', offset, label='offset')}"
        )
        return Selector(f"max_over_time({self}[{checked}]{tail})", in_bytes=self.in_bytes)

    def and_(self, other: str) -> Selector:
        """Combine two boolean 0/1 selectors: ``(SELECTOR) * (OTHER)``."""
        if not isinstance(other, str) or not other.strip():
            raise ValidationError(
                f"Selector.and_: {other!r} is not a PromQL expression.",
                hint="Pass another Selector or PromQL boolean expression.",
            )
        return Selector(f"({self}) * ({other})")


@dataclass(frozen=True, slots=True)
class VolumeMetrics(Keywords):
    """What the node exporter reports for one mount, as selectors: a ``Volume``'s
    ``.metrics``."""

    mount: str

    def _select(self, series: str) -> Selector:
        return Selector(f"{series}{{mountpoint={_label(self.mount)}}}", in_bytes=True)

    @property
    def available(self) -> Selector:
        """``node_filesystem_avail_bytes``: what the volume's filesystem has free."""
        return self._select("node_filesystem_avail_bytes")

    @property
    def size(self) -> Selector:
        """``node_filesystem_size_bytes``: the volume's filesystem's size."""
        return self._select("node_filesystem_size_bytes")

    @property
    def used_ratio(self) -> Selector:
        """The share of the filesystem in use, from 0 to 1, in parentheses."""
        return Selector(f"(1 - {self.available} / {self.size})")


class HostMetrics:
    """Host-level PromQL selectors and helpers from the node exporter, so recording rules do
    not repeat raw Prometheus label filters."""

    cpus: Selector = Selector('count(node_cpu_seconds_total{mode="idle"})')
    """Number of VM CPUs: one idle series per CPU."""

    root: VolumeMetrics = VolumeMetrics("/")
    """The root filesystem (``mountpoint="/"``) as a :class:`VolumeMetrics`."""

    @staticmethod
    def network_up(window: str = "5m") -> str:
        """1 when external network interfaces (excluding loopback and container veths) saw
        RX or TX traffic over *window*, else 0."""
        if not isinstance(window, str) or not _WINDOW.fullmatch(window):
            raise ValidationError(
                f"HostMetrics.network_up: {window!r} is not a PromQL duration.",
                hint='Pass a duration such as "5m" or "15m".',
            )
        return (
            f'(sum(rate(node_network_receive_bytes_total{{device!~"lo|ve-.*"}}[{window}]))'
            f' + sum(rate(node_network_transmit_bytes_total{{device!~"lo|ve-.*"}}[{window}])))'
            " > bool 0"
        )


@dataclass(frozen=True, slots=True)
class UnitMetrics(Keywords):
    """What ``image-metrics`` writes for one unit, as selectors: a ``Service``'s or a
    ``Container``'s ``.metrics``. A container's processes are all in its unit's cgroup."""

    unit: str

    def _select(self, series: str, *, in_bytes: bool = False) -> Selector:
        return Selector(f"{series}{{unit={_label(self.unit)}}}", in_bytes=in_bytes)

    @property
    def active(self) -> Selector:
        """``tundravm_unit_active``: 1 while the unit is active, else 0."""
        return self._select("tundravm_unit_active")

    @property
    def cpu_seconds(self) -> Selector:
        """``tundravm_unit_cpu_seconds_total``: the CPU time systemd accounts to the unit's
        cgroup, a counter (``rate(...[5m])`` is its CPUs in use)."""
        return self._select("tundravm_unit_cpu_seconds_total")

    @property
    def memory_bytes(self) -> Selector:
        """``tundravm_unit_memory_bytes``: the memory the unit's cgroup holds now."""
        return self._select("tundravm_unit_memory_bytes", in_bytes=True)

    @property
    def oom_kills(self) -> Selector:
        """``tundravm_unit_oom_kills_total``: the processes the OOM killer took in the
        unit's cgroup and below it (``memory.events``), a counter."""
        return self._select("tundravm_unit_oom_kills_total")
