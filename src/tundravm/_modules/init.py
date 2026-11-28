"""Init — minimal runtime-init script builder.

Lowering registers bash fragments per profile
(``ProfileState.init_scripts``); compiling hands each profile's merged
fragments to an Init, which orders them (:func:`runtime_init_order`) and
generates ``/usr/bin/runtime-init`` plus ``runtime-init.service``. The lockfile
records the same order.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass

from tundravm._units import v1
from tundravm._units.render import service_unit
from tundravm.errors import ValidationError
from tundravm.models import ALL_STEPS, FileEntry, InitScriptEntry, ProfileState, ServiceSpec

OWNERS_STEP = "owners"
"""The step that gives each ``File(owner=...)`` and ``Tree(owner=...)`` path its owner
(``owners-<profile>`` for a profile's own paths), before the services that wait for it. It
orders after ``local-fs.target`` alone: no owned path is on a volume (the image refuses a
file under a volume's mount, which hides it), and a ``chown`` needs no network. Not at
build: mkosi builds unprivileged in a user namespace with one user, where a chown to another
fails and every file is root's in the image; not by systemd-tmpfiles, whose boot service the
debloat masks."""

_STEP_WORDS = {
    "keys": "generates the keys the volumes are opened with",
    "disks": "opens and mounts the volumes",
    "secrets": "waits for the delivered secrets",
    OWNERS_STEP: "gives each File(owner=) and Tree(owner=) its owner",
}


def step_words(name: str) -> str:
    """What the runtime-init step *name* does, before any service starts, in the words
    ``show`` and the findings use: ``opens and mounts the volumes``."""
    if name in _STEP_WORDS:
        return _STEP_WORDS[name]
    if name.startswith(f"{OWNERS_STEP}-"):
        return f"{_STEP_WORDS[OWNERS_STEP]} in {name.removeprefix(f'{OWNERS_STEP}-')}"
    if name.startswith("volume-"):
        return f"prepares the directories on volume {name.removeprefix('volume-')}"
    if name.startswith("delivery-"):
        return f"waits for {name.removeprefix('delivery-')} to be delivered"
    return f"runs {name}"


_LOCAL = "After=local-fs.target"


def order_steps(nodes: Sequence[tuple[str, Iterable[str], Iterable[str]]]) -> list[str]:
    """The step names of *nodes* (``(name, after, before)``) in a deterministic run order.

    A topological sort: each step runs after its ``after`` steps and before its
    ``before`` steps; among the steps ready to run, the earliest in *nodes* goes
    first (the built-ins register first, in their ``keys``, ``disks``,
    ``secrets`` rank). References to steps not in *nodes* are ignored here (lint
    reports them); a cycle raises ``ValidationError`` naming its steps.
    """
    names = list(dict.fromkeys(name for name, _, _ in nodes))
    deps: dict[str, set[str]] = {name: set() for name in names}
    for name, after, before in nodes:
        deps[name].update(dep for dep in after if dep in deps and dep != name)
        for later in before:
            if later in deps and later != name:
                deps[later].add(name)
    placed: list[str] = []
    done: set[str] = set()
    while len(placed) < len(names):
        ready = next((n for n in names if n not in done and deps[n] <= done), None)
        if ready is None:
            cycle = _cycle([n for n in names if n not in done], deps)
            raise ValidationError(
                f"Runtime-init steps form an ordering cycle: {' -> '.join(map(repr, cycle))}.",
                hint="Drop one of the after=/before= edges between these steps.",
            )
        placed.append(ready)
        done.add(ready)
    return placed


def _cycle(remaining: list[str], deps: dict[str, set[str]]) -> list[str]:
    """One cycle among *remaining* steps (each waits on another remaining one)."""
    pending = set(remaining)
    path = [remaining[0]]
    while True:
        step = min(deps[path[-1]] & pending, key=remaining.index)
        if step in path:
            return [*path[path.index(step) :], step]
        path.append(step)


def runtime_init_order(entries: Iterable[InitScriptEntry]) -> list[InitScriptEntry]:
    """*entries* in the order ``/usr/bin/runtime-init`` runs them.

    Duplicate ``(name, script)`` fragments run once; steps follow :func:`order_steps`
    and the fragments of one step keep their registration order.
    """
    by_step: dict[str, list[InitScriptEntry]] = {}
    for entry in {(entry.name, entry.script): entry for entry in entries}.values():
        by_step.setdefault(entry.name, []).append(entry)
    nodes = [(e.name, e.after, e.before) for group in by_step.values() for e in group]
    return [entry for step in order_steps(nodes) for entry in by_step[step]]


SCRIPT_HEADER = "#!/bin/bash\nset -euo pipefail\n"
STEP_DIRECTORY = "/usr/lib/runtime-init"
"""Where the per-step scripts live (one executable per step)."""
INIT_SERVICE = "runtime-init.service"
HELD_TARGET = "tundravm-held.target"
"""What waits for a volume key someone hands over (``OperatorKey()``, ``AttestedPull``): the
held steps (:func:`held_steps`) and the units that need them. ``minimal.target`` wants it,
and with ``DefaultDependencies=no`` neither orders after it, so the boot target is reached
while they wait and they start once the key arrives."""
UNIT_DIRECTORY = "/usr/lib/systemd/system"


def step_unit(step: str) -> str:
    """The oneshot unit that runs runtime-init step *step*."""
    return f"runtime-init-{step}.service"


def wait_units(needs: Iterable[str], *, steps: Collection[str]) -> tuple[str, ...]:
    """The units something needing *needs* (step names, ``"*"`` for all) waits for.

    Nothing without runtime-init steps; ``runtime-init.service`` for the whole
    chain; else each needed step's own unit.
    """
    needs = [step for step in needs if step == ALL_STEPS or step in steps]
    if not steps or not needs:
        return ()
    if ALL_STEPS in needs:
        return (INIT_SERVICE,)
    return tuple(step_unit(step) for step in needs)


def held_steps(entries: Iterable[InitScriptEntry]) -> frozenset[str]:
    """The steps that wait for a handed-over key: each one that ``waits``, and every step
    running after one of those."""
    entries = list(entries)
    nodes = [(e.name, e.after, e.before) for e in entries]
    names = list(dict.fromkeys(e.name for e in entries))
    held = {e.name for e in entries if e.waits}
    grown = True
    while grown:
        grown = False
        for name in names:
            if name not in held and held & set(_direct_deps(name, nodes, names)):
                held.add(name)
                grown = True
    return frozenset(held)


def _held_target(units: Sequence[str]) -> str:
    """:data:`HELD_TARGET`, wanting the held step *units* so their key waits start at boot."""
    return (
        "[Unit]\n"
        "Description=What waits for a volume key someone hands over\n"
        "DefaultDependencies=no\n"
        f"Wants={' '.join(units)}\n"
        "\n"
        "[Install]\n"
        "WantedBy=minimal.target\n"
    )


def is_init_path(path: str) -> bool:
    """Whether *path* is a file runtime-init generation writes."""
    return (
        path in ("/usr/bin/runtime-init", f"{UNIT_DIRECTORY}/{INIT_SERVICE}")
        or path == f"{UNIT_DIRECTORY}/{HELD_TARGET}"
        or path.startswith(f"{STEP_DIRECTORY}/")
        or (path.startswith(f"{UNIT_DIRECTORY}/runtime-init-") and path.endswith(".service"))
    )


@dataclass(slots=True)
class Init:
    """Default runtime-init generator.

    Holds no fragments itself; ``apply()`` renders the ones it is given: each step is
    its own oneshot unit (``runtime-init-<step>.service`` running
    ``/usr/lib/runtime-init/<step>``, ``After=``/``Requires=`` the steps it runs after)
    and ``runtime-init.service`` requires them all but the held ones
    (:func:`held_steps`), which :data:`HELD_TARGET` wants instead.
    """

    @property
    def service_name(self) -> str:
        return INIT_SERVICE

    def apply(
        self,
        profile: ProfileState,
        *,
        scripts: Sequence[InitScriptEntry] | None = None,
        network_setup: bool = True,
    ) -> None:
        """Generate the runtime-init scripts and units into *profile*.files.

        *scripts* replaces ``profile.init_scripts`` as the fragments to render, e.g.
        with the merged fragments of a profile that extends another. With
        *network_setup* the units require ``network-setup.service``; without it,
        they wait for ``network-online.target``.
        """
        ordered = runtime_init_order(profile.init_scripts if scripts is None else scripts)
        if not ordered:
            return
        profile.files = [f for f in profile.files if not is_init_path(f.path)]
        network = _network(network_setup)
        steps: dict[str, list[InitScriptEntry]] = {}
        for entry in ordered:
            steps.setdefault(entry.name, []).append(entry)
        nodes = [(e.name, e.after, e.before) for e in ordered]
        for step, entries in steps.items():
            script = "\n".join([SCRIPT_HEADER, *(entry.script for entry in entries)])
            self._add(profile, f"{STEP_DIRECTORY}/{step}", script, "0755")
            deps = [step_unit(dep) for dep in _direct_deps(step, nodes, steps)]
            local = step.partition("-")[0] == OWNERS_STEP
            unit = _step_unit_text(step, _LOCAL if local else network, deps)
            self._add(profile, f"{UNIT_DIRECTORY}/{step_unit(step)}", unit, "0644")
        held = held_steps(ordered)
        units = " ".join(step_unit(step) for step in steps if step not in held)
        aggregate = f"After={units}\nRequires={units}" if units else ""
        if held:
            waiting = [step_unit(step) for step in steps if step in held]
            self._add(profile, f"{UNIT_DIRECTORY}/{HELD_TARGET}", _held_target(waiting), "0644")
        self._add(
            profile, f"{UNIT_DIRECTORY}/{INIT_SERVICE}", _aggregate(aggregate, "/bin/true"), "0644"
        )

    @staticmethod
    def _add(profile: ProfileState, path: str, content: str, mode: str) -> None:
        profile.files.append(FileEntry(path=path, content=content, mode=mode))


def _network(network_setup: bool) -> str:
    return v1.network_ordering(network_setup)


def _direct_deps(
    step: str, nodes: Sequence[tuple[str, Iterable[str], Iterable[str]]], steps: Collection[str]
) -> list[str]:
    """The steps *step* runs after (its ``after`` and the steps naming it in ``before``)."""
    deps: list[str] = []
    for name, after, before in nodes:
        if name == step:
            deps.extend(after)
        elif step in before:
            deps.append(name)
    order = list(steps)
    return sorted({d for d in deps if d in steps and d != step}, key=order.index)


def _step_unit_text(step: str, network: str, deps: Sequence[str]) -> str:
    """``runtime-init-<step>.service``: *network* plus *deps* in ``After=``/``Requires=``.

    Rendered through the typed table as root plumbing: ``Type=oneshot`` +
    ``RemainAfterExit=yes``, no ``User=`` (root), explicitly ``Hardening.none()`` (a step
    formats disks, mounts them and writes secrets), no timeout (a step may wait for a key
    at boot) and no ``[Install]`` (``runtime-init.service`` requires it)."""
    from tundravm.declarative.systemd import Hardening

    lines = dict(line.partition("=")[::2] for line in network.split("\n"))
    words = {key: tuple(value.split()) for key, value in lines.items()}
    spec = ServiceSpec(
        name=step_unit(step),
        command=(f"{STEP_DIRECTORY}/{step}",),
        description=f"Runtime Init: {step}",
        after=(*words.get("After", ()), *deps),
        requires=(*words.get("Requires", ()), *deps),
        wants=words.get("Wants", ()),
        type="oneshot",
        remain_after_exit=True,
        enabled=False,
        hardening=Hardening.none().entries(),
    )
    return service_unit(spec)


def _aggregate(ordering: str, exec_start: str) -> str:
    """``runtime-init.service``: *ordering* is its ``After=``/``Requires=``/``Wants=`` lines."""
    return v1.oneshot("Runtime Init", ordering, exec_start)
