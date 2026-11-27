"""``tundravm clean``: inspect and reclaim disk space from stopped instances, older builds,
mkosi workspaces and user caches.

Never removes a running local QEMU instance, and by default keeps the latest production
and development builds for each image so workflows keep working immediately.
"""

from __future__ import annotations

import os
import shutil
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from . import builds, instances
from ._reporting import format_size

DEFAULT_CACHE = Path.home() / ".cache" / "tundravm"
"""Default user-level cache directory (downloaded Go toolchains, etc.)."""


@dataclass(frozen=True, slots=True)
class CleanEntry:
    """One directory selected for removal."""

    category: str
    path: Path
    bytes: int
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "category": self.category,
            "path": str(self.path),
            "bytes": self.bytes,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class CleanPlan:
    """What ``tundravm clean`` would remove (or removed) and what it spared."""

    entries: tuple[CleanEntry, ...]
    skipped_running: tuple[str, ...] = ()

    @property
    def total_bytes(self) -> int:
        return sum(entry.bytes for entry in self.entries)

    def to_dict(self, *, dry_run: bool) -> dict[str, object]:
        return {
            "dry_run": dry_run,
            "entries": [entry.to_dict() for entry in self.entries],
            "total_bytes": self.total_bytes,
            "skipped_running": list(self.skipped_running),
        }


def _dir_size(path: Path) -> int:
    """Total apparent size of *path* in bytes, ignoring unreadable entries."""
    if not path.exists():
        return 0
    if path.is_symlink() or path.is_file():
        try:
            return path.lstat().st_size
        except OSError:
            return 0
    total = 0
    for root, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += (Path(root) / name).lstat().st_size
            except OSError:
                pass
    return total


def _stopped_instances(root: Path) -> tuple[list[CleanEntry], list[str]]:
    """Collect stopped/exited local instances under *root* and note any running ones."""
    entries: list[CleanEntry] = []
    running: list[str] = []
    if not root.is_dir():
        return entries, running
    for item in instances.list_instances(root):
        if item.platform == "qemu" and instances.alive(item):
            running.append(item.id)
            continue
        if item.platform != "qemu":
            # Cloud deployment receipts hold addresses/state; keep them unless deleted manually.
            continue
        state = str(item.data.get("state") or "stopped")
        entries.append(CleanEntry("instances", item.path, _dir_size(item.path), note=state))
    return entries, running


def _build_entries(build_root: Path, *, keep: int, include_work: bool) -> list[CleanEntry]:
    """Collect older build directories (keeping the newest *keep* per kind) and workspaces."""
    entries: list[CleanEntry] = []
    if not build_root.is_dir():
        return entries
    for image_dir in sorted(p for p in build_root.iterdir() if p.is_dir()):
        if include_work:
            work = image_dir / builds.WORK
            if work.is_dir():
                entries.append(
                    CleanEntry(
                        "workspaces", work, _dir_size(work), note=f"{image_dir.name} {builds.WORK}"
                    )
                )
        for kind in ("production", "development"):
            kind_dir = image_dir / kind
            if not kind_dir.is_dir():
                continue
            latest_link = image_dir / f"latest-{kind}"
            pinned: Path | None = None
            if latest_link.is_symlink():
                try:
                    pinned = latest_link.resolve()
                except OSError:
                    pinned = None
            dirs = sorted(
                (p for p in kind_dir.iterdir() if p.is_dir()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            kept: set[Path] = set()
            if keep > 0:
                if pinned is not None and pinned in {d.resolve() for d in dirs}:
                    kept.add(pinned)
                for candidate in dirs:
                    if len(kept) >= keep:
                        break
                    kept.add(candidate.resolve())
            for candidate in dirs:
                if candidate.resolve() in kept:
                    continue
                entries.append(
                    CleanEntry(
                        "builds",
                        candidate,
                        _dir_size(candidate),
                        note=f"{image_dir.name}/{kind}",
                    )
                )
    return entries


def plan_clean(
    *,
    build_root: Path,
    instances_root: Path,
    cache_dir: Path | None = None,
    keep: int = 1,
    include_instances: bool = True,
    include_builds: bool = True,
    include_workspaces: bool = False,
    include_cache: bool = False,
) -> CleanPlan:
    """Compute which directories to remove and their sizes without deleting anything."""
    entries: list[CleanEntry] = []
    skipped_running: list[str] = []
    if include_instances:
        found, running = _stopped_instances(instances_root)
        entries.extend(found)
        skipped_running.extend(running)
    if include_builds or include_workspaces:
        entries.extend(
            _build_entries(
                build_root,
                keep=keep if include_builds else 10**9,
                include_work=include_workspaces,
            )
        )
    if include_cache:
        cache = DEFAULT_CACHE if cache_dir is None else cache_dir
        if cache.is_dir():
            entries.append(CleanEntry("cache", cache, _dir_size(cache), note="user cache"))
    return CleanPlan(tuple(entries), tuple(skipped_running))


def apply_clean(plan: CleanPlan) -> CleanPlan:
    """Delete every directory named in *plan*."""
    removed: list[CleanEntry] = []
    for entry in plan.entries:
        if entry.path.exists():
            shutil.rmtree(entry.path)
            removed.append(entry)
    return CleanPlan(tuple(removed), plan.skipped_running)


def render_clean(plan: CleanPlan, *, dry_run: bool) -> str:
    """Human-readable summary of *plan*."""
    verb = "would remove" if dry_run else "removed"
    lines: list[str] = []
    if not plan.entries:
        lines.append("nothing to clean")
    else:
        by_cat: dict[str, list[CleanEntry]] = {}
        for entry in plan.entries:
            by_cat.setdefault(entry.category, []).append(entry)
        for category, items in by_cat.items():
            subtotal = sum(item.bytes for item in items)
            lines.append(f"{category} ({len(items)}, {format_size(subtotal)}):")
            for item in items:
                suffix = f"  ({item.note})" if item.note else ""
                lines.append(f"  {format_size(item.bytes):>9}  {item.path}{suffix}")
        lines.append(f"{verb} {len(plan.entries)} item(s), {format_size(plan.total_bytes)}")
    if plan.skipped_running:
        lines.append(
            f"kept running instance(s): {', '.join(plan.skipped_running)} "
            "(stop with `tundravm run stop`)"
        )
    return "\n".join(lines)


def summarize_categories(entries: Sequence[CleanEntry]) -> dict[str, int]:
    """Total bytes per category."""
    totals: dict[str, int] = {}
    for entry in entries:
        totals[entry.category] = totals.get(entry.category, 0) + entry.bytes
    return totals


__all__ = [
    "DEFAULT_CACHE",
    "CleanEntry",
    "CleanPlan",
    "apply_clean",
    "plan_clean",
    "render_clean",
]
