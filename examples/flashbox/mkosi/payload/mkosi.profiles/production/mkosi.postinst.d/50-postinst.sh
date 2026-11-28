#!/usr/bin/env bash
set -euo pipefail

mkosi-chroot systemctl enable credential-metrics-aws.service
mkosi-chroot systemctl enable tundravm-secret-fetch.service
mkdir -p "$BUILDROOT/etc/systemd/system/minimal.target.wants"
ln -sf "/usr/lib/systemd/system/credential-metrics-aws.service" "$BUILDROOT/etc/systemd/system/minimal.target.wants/credential-metrics-aws.service"
ln -sf "/usr/lib/systemd/system/tundravm-secret-fetch.service" "$BUILDROOT/etc/systemd/system/minimal.target.wants/tundravm-secret-fetch.service"
rm -f "$BUILDROOT/etc/nvme/hostnqn" "$BUILDROOT/etc/nvme/hostid"

