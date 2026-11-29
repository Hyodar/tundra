"""Renders the tdxs config and unit files for the ``declarative.utils.Tdxs`` fragment, and
the issuer a development profile picks at boot.

A production profile ships the real issuer only: its ``tdxs.service`` reads
:data:`TDXS_DEFAULT_CONFIG_PATH`. A development profile ships the ``simulator`` issuer beside
it (:data:`SIMULATOR_CONFIG_PATH`), and its ``tdxs.service`` starts through
:data:`ISSUER_SCRIPT` (:func:`picking`), which reads the execution gate's mode
(``tundravm._modules.execution``): ``tdx`` keeps the real issuer, ``simulated`` takes the
simulator. tdxs is gated, so the mode is recorded before it starts; a production profile
never starts it without ``tdx``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from tundravm._modules.execution import MODE_FILE
from tundravm.errors import ValidationError

if TYPE_CHECKING:
    from tundravm.declarative.model import Ready, Service

TDXS_DEFAULT_CONFIG_PATH = "/etc/tdxs/config.yaml"
IMDS = "169.254.169.254"
"""Where the ``azure`` and ``gcp`` issuers fetch the attested document or identity token."""
TDXS_ROLE_TYPE_ALIASES = {
    "dcap": "tdx",
    "azure-tdx": "azure",
    "gcp-tdx": "gcp",
}
TDXS_VALID_TYPES = {"azure", "gcp", "simulator", "tdx"}
TSM_REPORT_DIRECTORY = "/sys/kernel/config/tsm/report"
"""configfs-tsm's report directory, where go-tdx-guest asks the kernel for a quote."""
TDX_GUEST_DEVICE = "/dev/tdx_guest"
"""The TDX guest device go-tdx-guest falls back to without configfs-tsm."""
VTPM_DEVICE = "/dev/tpmrm0"
"""The guest vTPM resource-manager device Azure's OpenHCL paravisor exposes."""
TDX_GUEST_UDEV_RULE = "/usr/lib/udev/rules.d/65-tundravm-tdx-guest.rules"
"""Gives the ``tdx`` group the guest device (the kernel creates it ``root:root 0600``)."""
QUOTE_ISSUERS = frozenset({"tdx", "azure", "gcp"})
"""Issuers that ask go-tdx-guest for a quote (``simulator`` fakes one)."""
SIMULATOR = "simulator"
SIMULATOR_CONFIG_PATH = "/etc/tdxs/simulator.yaml"
"""A development profile's second config: the real one with the ``simulator`` issuer."""
ISSUER_SCRIPT = "/usr/lib/tundravm/tdxs-issuer"
ISSUER_LINE = "tdxs-issuer: no TDX quote path; issuing simulated quotes"
"""The console line of a development boot whose tdxs took the simulator."""


def issuer_of(config: str) -> str | None:
    """The issuer type a config :meth:`Tdxs.render_config` wrote names; ``None`` without one."""
    lines = config.splitlines()
    for at, line in enumerate(lines[:-1]):
        if line == "issuer:" and lines[at + 1].startswith("  type: "):
            return lines[at + 1].removeprefix("  type: ")
    return None


def simulator_config(config: str, issuer: str) -> str:
    """*config* (one :meth:`Tdxs.render_config` wrote, naming *issuer*) with the ``simulator``
    issuer in its place."""
    return config.replace(f"issuer:\n  type: {issuer}\n", f"issuer:\n  type: {SIMULATOR}\n", 1)


def issuer_script(issuer: str, config_path: str = TDXS_DEFAULT_CONFIG_PATH) -> str:
    """:data:`ISSUER_SCRIPT`: tdxs on *config_path* (the real *issuer*) where the gate
    recorded ``tdx``, on :data:`SIMULATOR_CONFIG_PATH` otherwise; ``/bin/sh`` builtins only."""
    return (
        "#!/bin/sh\n"
        "# tundravm: a development profile's tdxs takes the simulator issuer unless the\n"
        "# execution gate found a TDX quote path.\n"
        "set -eu\n"
        f"read -r mode < {MODE_FILE}\n"
        'if [ "$mode" = tdx ]; then\n'
        f'    echo "tdxs-issuer: TDX quote path; issuing with the {issuer} issuer"\n'
        f'    exec /usr/bin/tdxs --config {config_path} "$@"\n'
        "fi\n"
        f'echo "{ISSUER_LINE}"\n'
        f'exec /usr/bin/tdxs --config {SIMULATOR_CONFIG_PATH} "$@"\n'
    )


def picking(command: Sequence[str]) -> tuple[str, ...]:
    """The tdxs ``ExecStart=`` *command* through :data:`ISSUER_SCRIPT`, which supplies
    ``--config``."""
    args = list(command[1:])
    if "--config" in args:
        at = args.index("--config")
        del args[at : at + 2]
    return (ISSUER_SCRIPT, *args)


def real(command: Sequence[str], config_path: str = TDXS_DEFAULT_CONFIG_PATH) -> tuple[str, ...]:
    """A :func:`picking` *command* back on the real issuer's config."""
    return ("/usr/bin/tdxs", "--config", config_path, *command[1:])


@dataclass(slots=True)
class Tdxs:
    """The ``tools/`` TDX attestation service's config and unit files."""

    issuer_type: (
        Literal["tdx", "azure", "gcp", "simulator", "dcap", "azure-tdx", "gcp-tdx"] | None
    ) = "tdx"
    validator_type: (
        Literal["tdx", "azure", "gcp", "simulator", "dcap", "azure-tdx", "gcp-tdx"] | None
    ) = None
    socket_path: str = "/var/tdxs.sock"
    socket_mode: str = "0660"
    socket_user: str = "root"
    user: str = "tdxs"
    group: str = "tdx"
    service_name: str = "tdxs.service"
    socket_name: str = "tdxs.socket"
    config_path: str = TDXS_DEFAULT_CONFIG_PATH
    log_level: Literal["debug", "info", "warn", "error"] = "info"
    check_revocations: bool = False
    get_collateral: bool = False
    expected_measurements: dict[str, str] | None = None
    expected_pcrs: dict[str, str] | None = None

    def _canonical_role_type(self, value: str | None) -> str | None:
        if value is None:
            return None
        canonical = TDXS_ROLE_TYPE_ALIASES.get(value, value)
        if canonical not in TDXS_VALID_TYPES:
            choices = ", ".join(sorted(TDXS_VALID_TYPES | set(TDXS_ROLE_TYPE_ALIASES)))
            raise ValidationError(
                f"Unsupported tdxs type {value!r}.",
                hint=f"Expected one of: {choices}",
            )
        return canonical

    def render_config(self) -> str:
        lines = [
            "transport:",
            "  type: socket",
            "  config:",
            "    systemd: true",
        ]
        issuer_type = self._canonical_role_type(self.issuer_type)
        validator_type = self._canonical_role_type(self.validator_type)
        if issuer_type is None and validator_type is None:
            raise ValidationError(
                "Tdxs requires at least one of issuer_type or validator_type.",
                hint="Set issuer_type and/or validator_type when constructing Tdxs.",
            )
        if issuer_type is not None:
            lines.extend(("issuer:", f"  type: {issuer_type}"))
        if validator_type is not None:
            lines.extend(("validator:", f"  type: {validator_type}"))
            config_lines = self._validator_config_lines(validator_type)
            if config_lines:
                lines.append("  config:")
                lines.extend(f"    {line}" for line in config_lines)
        return "\n".join(lines) + "\n"

    def _validator_config_lines(self, validator_type: str) -> list[str]:
        lines: list[str] = []
        if self.expected_measurements:
            lines.append("expected_measurements:")
            for key, value in sorted(self.expected_measurements.items()):
                lines.append(f'  {key}: "{value}"')
        if self.expected_pcrs and validator_type == "azure":
            lines.append("expected_pcrs:")
            for key, value in sorted(self.expected_pcrs.items()):
                lines.append(f'  {key}: "{value}"')
        if self.check_revocations:
            lines.append("check_revocations: true")
        if self.get_collateral:
            lines.append("get_collateral: true")
        return lines

    def render_udev_rule(self) -> str:
        """The rule handing ``/dev/tdx_guest`` (and ``/dev/tpmrm0`` on Azure) to :attr:`group`."""
        lines = [
            "# tundravm: TDX guest quotes for the tdxs group",
            f'KERNEL=="tdx_guest", GROUP="{self.group}", MODE="0660"',
        ]
        if self._canonical_role_type(self.issuer_type) == "azure":
            lines.append(f'KERNEL=="tpmrm0", GROUP="{self.group}", MODE="0660"')
        return "\n".join(lines) + "\n"

    def service(self, needs: Sequence[Ready]) -> Service:
        """The typed socket-activated ``tdxs`` service, waiting for *needs*.

        Least privilege from the source in tools/ (unverified on TDX hardware):

        - The ``tdx``, ``azure`` and ``gcp`` issuers quote through go-tdx-guest v0.3.1. It
          uses configfs-tsm whenever ``/sys/kernel/config/tsm/report`` exists, with no
          fallback on error, and ``/dev/tdx_guest`` only when it does not.
        - go-configfs-tsm v0.2.2 creates (``mkdir``) a fresh entry per quote, writes its
          ``inblob``, reads ``outblob`` and removes it. The report directory and every
          entry the kernel creates are ``root:root`` (``inblob`` 0200), so a root
          ``ExecStartPre=+`` re-owning a pre-created entry cannot work: the ``tdxs`` user
          needs ``CAP_DAC_OVERRIDE``, its only capability (ambient and the whole bounding
          set). The sandbox bounds it: ``ProtectSystem=strict``/``ProtectHome=`` mount
          everything read-only or hidden (DAC override does not lift a read-only mount,
          and remounting needs ``CAP_SYS_ADMIN``), the report directory is the one
          ``ReadWritePaths=`` entry (``-``: optional on a guest without configfs-tsm), and
          ``DevicePolicy=closed`` admits only the guest device. It still widens reads to
          every file the namespace shows.
        - ``/dev/tdx_guest`` is ``root:tdx 0660`` through :data:`TDX_GUEST_UDEV_RULE`;
          ``Group=tdx`` is the service's primary group, so no ``SupplementaryGroups=``.
        - The ``azure`` issuer quotes through the paravisor's vTPM instead: it reads the
          OpenHCL report from :data:`VTPM_DEVICE` (``root:tdx 0660`` through the same
          rule), turns its TDREPORT into a TDX quote at IMDS ``/acc/tdquote`` and signs
          the nonce and PCR4/9/11 with the vTPM's attestation key, so it needs neither
          configfs-tsm nor ``CAP_DAC_OVERRIDE``.
        - An issuer-less (validator-only) or ``simulator`` service gets none of this.
        - The socket comes from systemd and readiness goes to ``$NOTIFY_SOCKET``, both
          ``AF_UNIX``: ``RestrictAddressFamilies=AF_UNIX`` unless the issuer is ``azure`` or
          ``gcp`` (IMDS/metadata over HTTP) or a validator option fetches collateral or
          revocations over HTTPS.
        - The ``azure`` and ``gcp`` issuers read the metadata server (Azure's TD quote,
          Compute Engine's identity token): the service's ``egress`` names it,
          the only way past the firewall's metadata drop.
        - No ``WorkingDirectory=/home/<user>``: ``ProtectHome=yes`` hides it, and tdxs
          reads its config by absolute path.
        """
        from tundravm.declarative.model import EgressRule, Listen, Service
        from tundravm.declarative.systemd import Hardening

        issuer = self._canonical_role_type(self.issuer_type)
        fetches = self.check_revocations or self.get_collateral
        cloud = issuer in ("azure", "gcp")
        online = fetches or cloud
        quotes = issuer in QUOTE_ISSUERS
        devices = (VTPM_DEVICE,) if issuer == "azure" else (TDX_GUEST_DEVICE,) if quotes else ()
        return Service(
            self.service_name,
            ("/usr/bin/tdxs", "--config", self.config_path, "--log-level", self.log_level),
            description="TDXS",
            user=self.user,
            group=self.group,
            type="notify",
            socket=Listen(self.socket_path, mode=int(self.socket_mode, 8), group=self.group),
            write_paths=(f"-{TSM_REPORT_DIRECTORY}",) if quotes and issuer != "azure" else (),
            hardening=Hardening.strict(
                devices=devices,
                capabilities=("CAP_DAC_OVERRIDE",) if quotes and issuer != "azure" else (),
                network="inet" if online else "unix",
            ),
            needs=needs,
            egress=(EgressRule(host=IMDS, origins=("tdxs",)),) if cloud else (),
        )
