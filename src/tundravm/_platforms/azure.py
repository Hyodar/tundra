"""The Azure integration's files: what lowering adds to an ``azure`` target variant.

``tundravm.declarative.state`` installs :data:`AZURE_PACKAGES`, ships the provisioning
script and its unit and enables the unit in every payload of a recipe that targets
``azure`` (the unit is inert elsewhere); the ``azure`` wrapper image converts the disk.
An image with volumes also ships :func:`volume_rules`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tundravm.declarative.model import Task

WIRESERVER = "168.63.129.16"
"""Azure's wire server, which the provisioning script reports health to. Only that unit
reaches it (``egress=``)."""

AZURE_PACKAGES = ("azure-vm-utils", "curl", "dmidecode")
"""What the provisioning script runs: ``dmidecode`` to tell Azure from elsewhere, ``curl``
for the wireserver. Without ``curl`` the VM never reports ready and Azure fails it.
``azure-vm-utils`` names Azure's disks (:data:`BY_LUN`); it ships no unit."""

# ---------------------------------------------------------------------------
# Data disks: a volume is the disk attached at its LUN
# ---------------------------------------------------------------------------

BY_LUN = "/dev/disk/azure/data/by-lun/"
"""Where ``azure-vm-utils``' ``80-azure-disk.rules`` names each data disk by its LUN, for
SCSI and NVMe disks alike. They match Microsoft's disk models only."""

VOLUME_RULES_PATH = "/usr/lib/udev/rules.d/81-tundravm-azure-volumes.rules"


def assign_luns(previous: Mapping[str, int], names: Sequence[str]) -> dict[str, int]:
    """Each volume's LUN: the one *previous* (the lockfile's ``volumes``) pins while the
    volume exists, else the lowest LUN no other volume holds, in order of *names*. A volume
    keeps its disk's slot however the image reorders its volumes; a removed volume frees
    its slot. Without *previous*, the LUNs are the positions."""
    kept = {name: previous[name] for name in names if name in previous}
    taken = set(kept.values())
    luns: dict[str, int] = {}
    for name in names:
        if name in kept:
            luns[name] = kept[name]
            continue
        lun = next(i for i in range(len(names) + len(taken) + 1) if i not in taken)
        taken.add(lun)
        luns[name] = lun
    return luns


def volume_rules(luns: Mapping[str, int]) -> str:
    """The udev rules that give the data disk at each LUN the name the volume with that
    attachment name waits for, ``/dev/disk/by-id/azure-<serial>``: *luns* maps serials to
    LUNs. They run after ``80-azure-disk.rules``, whose ``by-lun`` link they match."""
    lines = [
        "# tundravm: each volume is the Azure data disk at its LUN (deploy azure attaches it",
        "# there); azure-vm-utils' 80-azure-disk.rules names that disk by-lun.",
        'ACTION!="add|change", GOTO="tundravm_azure_volumes_end"',
        'SUBSYSTEM!="block", GOTO="tundravm_azure_volumes_end"',
        'ENV{DEVTYPE}!="disk", GOTO="tundravm_azure_volumes_end"',
    ]
    lines += [
        f'SYMLINK=="{BY_LUN.removeprefix("/dev/")}{lun}", SYMLINK+="disk/by-id/azure-{serial}"'
        for serial, lun in sorted(luns.items(), key=lambda item: item[1])
    ]
    lines.append('LABEL="tundravm_azure_volumes_end"')
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Azure provisioning completion script
# ---------------------------------------------------------------------------

AZURE_PROVISIONING_SCRIPT = """\
#!/bin/bash
set -euo pipefail

# Azure provisioning completion script
# Reports VM health to the Azure fabric controller (wireserver)

WIRESERVER="168.63.129.16"
MAX_RETRIES=5

# Only run on Azure (check DMI for Microsoft Corporation)
MANUFACTURER=$(dmidecode -s system-manufacturer 2>/dev/null || true)
if [[ "$MANUFACTURER" != *"Microsoft Corporation"* ]]; then
    echo "Not running on Azure, skipping provisioning completion"
    exit 0
fi

get_goal_state() {
    curl -s -H "x-ms-version: 2012-11-30" \
        "http://${WIRESERVER}/machine/?comp=goalstate" 2>/dev/null
}

send_health() {
    local container_id="$1"
    local instance_id="$2"

    local health_xml="<?xml version=\\"1.0\\" encoding=\\"utf-8\\"?>
<Health>
  <GoalStateIncarnation>1</GoalStateIncarnation>
  <Container>
    <ContainerId>${container_id}</ContainerId>
    <RoleInstanceList>
      <Role>
        <InstanceId>${instance_id}</InstanceId>
        <Health>
          <State>Ready</State>
        </Health>
      </Role>
    </RoleInstanceList>
  </Container>
</Health>"

    curl -s -X POST \
        -H "x-ms-version: 2012-11-30" \
        -H "Content-Type: text/xml; charset=utf-8" \
        -d "$health_xml" \
        "http://${WIRESERVER}/machine/?comp=health" 2>/dev/null
}

for i in $(seq 1 "$MAX_RETRIES"); do
    echo "Attempt $i/$MAX_RETRIES: Retrieving goal state..."

    GOAL_STATE=$(get_goal_state) || true

    if [ -z "$GOAL_STATE" ]; then
        echo "Failed to retrieve goal state"
        if [ "$i" -lt "$MAX_RETRIES" ]; then
            sleep 5
            continue
        fi
        echo "Exhausted retries, exiting"
        exit 1
    fi

    CONTAINER_ID=$(echo "$GOAL_STATE" | \\
        sed -n 's/.*<ContainerId>\\(.*\\)<\\/ContainerId>.*/\\1/p' | head -1)
    INSTANCE_ID=$(echo "$GOAL_STATE" | \\
        sed -n 's/.*<InstanceId>\\(.*\\)<\\/InstanceId>.*/\\1/p' | head -1)

    if [ -z "$CONTAINER_ID" ] || [ -z "$INSTANCE_ID" ]; then
        echo "Failed to parse goal state"
        if [ "$i" -lt "$MAX_RETRIES" ]; then
            sleep 5
            continue
        fi
        echo "Exhausted retries, exiting"
        exit 1
    fi

    echo "Sending health report (container=$CONTAINER_ID, instance=$INSTANCE_ID)..."
    if send_health "$CONTAINER_ID" "$INSTANCE_ID"; then
        echo "Successfully reported Health/Ready to Azure fabric controller"
        exit 0
    fi

    echo "Failed to send health report"
    if [ "$i" -lt "$MAX_RETRIES" ]; then
        sleep 5
    fi
done

echo "Exhausted retries, exiting"
exit 1
"""

# ---------------------------------------------------------------------------
# Systemd service unit for azure-complete-provisioning
# ---------------------------------------------------------------------------


def provisioning_task(network_setup: bool) -> Task:
    """The provisioning unit as a typed ``Task``: a root boot oneshot
    (no ``User=``: it reads DMI and posts to the wireserver) under
    ``Hardening.relaxed()``, after ``network-setup.service`` when the profile ships it,
    else ``network-online.target``; it does not wait for runtime-init. It is gated by
    ``ConditionVirtualization=microsoft``, so the same UKI boots cleanly on QEMU and GCP.
    Its own group is the one the firewall lets reach the wire server."""
    from tundravm.declarative.model import EgressRule, Task
    from tundravm.declarative.systemd import Condition, Hardening, Root

    return Task(
        "azure-complete-provisioning",
        "/usr/bin/azure-complete-provisioning",
        description="Azure Provisioning Completion",
        user=Root(),
        group="azure-complete-provisioning",
        egress=(EgressRule(host=WIRESERVER, origins=("azure",)),),
        after=("network.target",) if network_setup else (),
        requires=("network-setup.service",) if network_setup else (),
        wants=() if network_setup else ("network-online.target",),
        needs=(),
        hardening=Hardening.relaxed(),
        conditions=(Condition.virtualization("microsoft"),),
    )
