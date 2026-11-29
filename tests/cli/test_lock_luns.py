"""The lockfile pins each volume's Azure LUN: reordering the image moves no disk."""

from __future__ import annotations

import json
from pathlib import Path

from tests.cli.conftest import Cli
from tundravm.cli import EXIT_FAILURE, EXIT_OK

RULES = "payload/mkosi.extra/usr/lib/udev/rules.d/81-tundravm-azure-volumes.rules"
MANIFEST = "payload/mkosi.extra/etc/tundravm/runtime.json"


def _image(*volumes: str, targets: str = '("qemu", "azure")') -> str:
    declared = "\n".join(
        f'{name} = Volume.encrypted("{name}", key=Secret("{name}-key"))' for name in volumes
    )
    services = ",\n".join(
        f'        Service("svc-{name}", ["/usr/bin/{name}"], state={name}.directory("{name}"))'
        for name in volumes
    )
    return f"""\
from tundravm import Image, Secret, Service, Volume
from tundravm.components.access import DevAccess

{declared}

image = Image(
    "demo",
    packages=["busybox"],
    services=[
{services},
    ],
    targets={targets},
    dev=DevAccess(password="tdx"),
)
"""


def _lock_volumes(project: Path) -> dict[str, int]:
    lock = json.loads((project / "build" / "tundravm.lock").read_text(encoding="utf-8"))
    found = lock["image"].get("volumes", {})
    assert isinstance(found, dict)
    return found


def _tree_luns(project: Path, cli: Cli, where: str) -> tuple[dict[str, int], list[str]]:
    assert cli("build", "--tree-only", where).code == EXIT_OK, where
    manifest = json.loads((project / where / MANIFEST).read_text(encoding="utf-8"))
    rules = (project / where / RULES).read_text(encoding="utf-8")
    links = [line.split('"')[1] for line in rules.splitlines() if line.startswith("SYMLINK==")]
    return {v["name"]: v["lun"] for v in manifest["volumes"]}, links


def test_the_lock_pins_each_volumes_lun_across_reorders_and_removals(
    project: Path, cli: Cli
) -> None:
    (project / "demo.py").write_text(_image("data", "logs"), encoding="utf-8")
    assert cli("lock").code == EXIT_OK
    assert _lock_volumes(project) == {"data": 0, "logs": 1}
    assert cli("lock", "--check").code == EXIT_OK

    # a volume listed first takes the lowest free LUN, the pinned ones stay
    (project / "demo.py").write_text(_image("cache", "data", "logs"), encoding="utf-8")
    stale = cli("lock", "--check")
    assert stale.code == EXIT_FAILURE and "volumes" in stale.out + stale.err
    assert cli("lock").code == EXIT_OK
    assert _lock_volumes(project) == {"cache": 2, "data": 0, "logs": 1}
    luns, links = _tree_luns(project, cli, "tree-added")
    assert luns == {"cache": 2, "data": 0, "logs": 1}
    assert links == [
        "disk/azure/data/by-lun/0",
        "disk/azure/data/by-lun/1",
        "disk/azure/data/by-lun/2",
    ]
    rules = (project / "tree-added" / RULES).read_text(encoding="utf-8")
    assert rules.index("azure-tundravm-data") < rules.index("azure-tundravm-cache")

    # a removed volume frees its slot; the next new volume takes it
    (project / "demo.py").write_text(_image("cache", "logs"), encoding="utf-8")
    assert cli("lock").code == EXIT_OK
    assert _lock_volumes(project) == {"cache": 2, "logs": 1}
    (project / "demo.py").write_text(_image("cache", "logs", "new"), encoding="utf-8")
    assert cli("lock").code == EXIT_OK
    assert _lock_volumes(project) == {"cache": 2, "logs": 1, "new": 0}
    luns, _ = _tree_luns(project, cli, "tree-reused")
    assert luns == {"cache": 2, "logs": 1, "new": 0}


def test_without_a_lock_or_off_azure_the_luns_are_positions(project: Path, cli: Cli) -> None:
    (project / "demo.py").write_text(_image("logs", "data"), encoding="utf-8")
    luns, _ = _tree_luns(project, cli, "tree-unlocked")
    assert luns == {"logs": 0, "data": 1}

    (project / "demo.py").write_text(_image("data", "logs", targets='("qemu",)'), encoding="utf-8")
    assert cli("lock").code == EXIT_OK
    assert (
        "volumes"
        not in json.loads((project / "build" / "tundravm.lock").read_text(encoding="utf-8"))[
            "image"
        ]
    )
