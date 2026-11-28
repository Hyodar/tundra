"""The network baseline: ``Network`` (addresses, DNS, what leaves the image) and
``Firewall`` (the input and output chains, switchable by ``Mode``). An image implies both;
passing one in ``components=`` (or ``network=``) replaces that default.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass

from tundravm._image._component import Component, Readied, ServiceReady
from tundravm._image._values import (
    TCP,
    UDP,
    Egress,
    Host,
    KernelFragment,
    Mode,
    Notify,
    Open,
    PortValue,
    StaticAddress,
    egress_host,
    host_entries,
)
from tundravm._source import FrozenMap
from tundravm.declarative import model as dm
from tundravm.declarative import utils as du
from tundravm.declarative._network import MODE_SWITCH
from tundravm.diagnostics import Rule
from tundravm.errors import ValidationError
from tundravm.models import HostsEntry

from ._base import _diagnostic

__all__ = [
    "Network",
    "check_pinned",
    "egress_rules",
    "pinned_hosts",
]


RESOLVED_USER = "systemd-resolve"
"""The user Debian's ``systemd-resolved`` runs as, whose sockets send DNS over TLS."""

RTMR3_KERNEL = (6, 16)
"""The first Linux whose ``tdx_guest`` lets user space extend RTMR3."""
RTMR3_PATH = "/sys/class/misc/tdx_guest/measurements/rtmr3:sha384"
"""What the mode switcher writes each switch's digest to (``tools/pkg/modes``)."""
DEBIAN_KERNEL = (6, 12)
"""The Linux of ``Kernel.default()``: Debian trixie's ``linux-image-amd64``."""
BACKPORTS_KERNEL = 'DebianConfig("6.18.15-1~bpo13+1", snapshot="20261003T143013Z")'
"""A trixie-backports kernel with RTMR3, as ``firewall-modes-kernel`` names it."""


class Network(Component):
    """How the image reaches the network and what its firewall accepts: ``Network()`` is
    DHCP on ``en*``/``eth*`` with default-deny inbound and outbound filtering.

    *static* replaces DHCP with a fixed address
    (``Network(static=StaticAddress("10.0.0.5/24", gateway="10.0.0.1"))``);
    *dns* names the DNS-over-TLS resolvers, ``ADDRESS#TLS-NAME`` (Cloudflare's pair by
    default; the firewall accepts TCP 853 to each, and no plain DNS);
    *allow* opens extra inbound ports for non-``Service`` listeners (e.g. packaged daemons);
    *egress* adds to what the image may send beyond what the baseline and the components
    declare (the image's firewall drops the rest, with or without one), and ``Open()``
    leaves outbound unfiltered; *modes* make the firewall switchable at run time
    (``modes={"production": Mode(), "maintenance": Mode(ingress=[TCP(22)], lasts="30m")}``),
    extended into RTMR3 on each switch.
    ``image.network`` takes it, and so does ``components=``. Exports :attr:`online` and
    :attr:`commands`. Component name: ``network``.
    """

    dhcp: bool | None = None
    static: StaticAddress | None = None
    allow: Sequence[PortValue] = ()
    egress: Egress | Open | None = None
    modes: Mapping[str, Mode] = FrozenMap()
    interfaces: Sequence[str] = ("en*", "eth*")
    dns: Sequence[str] = du.TEE_RESOLVERS

    def __post_init__(self) -> None:
        if self.dhcp is not None and not isinstance(self.dhcp, bool):
            raise ValidationError(
                "Network: dhcp= must be True or False.",
                hint="Pass dhcp=True, or static=StaticAddress(...).",
            )
        if self.static is not None and not isinstance(self.static, StaticAddress):
            raise ValidationError(
                "Network: static= must be a StaticAddress or None.",
                hint="Pass static=StaticAddress('10.0.0.5/24', gateway='10.0.0.1').",
            )
        dhcp = (self.static is None) if self.dhcp is None else self.dhcp
        object.__setattr__(self, "dhcp", dhcp)
        if isinstance(self.allow, (TCP, UDP)):
            raise ValidationError(
                "Network: allow= takes a list of ports: allow=[TCP(9100)].",
                hint="Wrap the port in a list: allow=[TCP(9100)].",
            )
        object.__setattr__(self, "allow", tuple(self.allow))
        for port in self.allow:
            if not isinstance(port, (TCP, UDP)):
                raise ValidationError(
                    f"Network: allow= holds {port!r}, not TCP(...) or UDP(...).",
                    hint="Pass allow=[TCP(9100), UDP(53)].",
                )
        if self.egress is not None and not isinstance(self.egress, (Egress, Open)):
            raise ValidationError(
                "Network: egress= must be an Egress, Open() or None.",
                hint="Pass egress=Egress(ports=[TCP(443)], hosts=[...]).",
            )
        _whole_image("Network", self.egress)
        object.__setattr__(self, "modes", _validate_modes("Network", self.modes))
        if isinstance(self.interfaces, str):
            raise ValidationError(
                "Network: interfaces= takes a list of names or globs.",
                hint="Pass interfaces=['en*', 'eth*'].",
            )
        object.__setattr__(self, "interfaces", tuple(self.interfaces))
        if isinstance(self.dns, str):
            raise ValidationError(
                "Network: dns= takes a list of resolvers.",
                hint=f"Pass dns=[{self.dns!r}].",
            )
        object.__setattr__(self, "dns", tuple(self.dns))
        if not self.dns:
            raise ValidationError(
                "Network: dns= names no resolver, so nothing resolves.",
                hint="Pass dns=['9.9.9.9#dns.quad9.net'], or leave it out for Cloudflare's pair.",
            )
        for entry in self.dns:
            du.dot_resolver("Network", entry)
        if self.dhcp == (self.static is not None):
            raise ValidationError(
                "Network: a network takes DHCP or a static address: "
                + ("both are set." if self.dhcp else "neither is set."),
                hint="Network() for DHCP, Network(static=StaticAddress(...)).",
            )
        if self.modes:
            self.lowered_modes()

    def lowered_modes(self) -> tuple[dm.FirewallMode, ...]:
        """*modes* as the ruleset takes them, production first."""
        ordered = sorted(self.modes.items(), key=lambda entry: entry[0] != "production")
        return tuple(
            dm.FirewallMode(
                name,
                ingress=tuple(dm.Port(p.port, p.protocol) for p in mode.ingress if p is not None),
                egress_rules=()
                if mode.egress is None
                else egress_rules(((f"{name} mode", mode.egress),)),
                lasts=0 if name == "production" else mode.seconds,
                after=mode.after,
                wait=mode.wait_seconds,
            )
            for name, mode in ordered
        )

    @property
    def online(self) -> ServiceReady:
        """ "An interface is configured": ``systemd-networkd-wait-online``, bounded."""
        return ServiceReady("systemd-networkd-wait-online.service", Notify())

    @property
    def commands(self) -> FirewallCommands:
        """Its :class:`~tundravm.components.access.Login` commands for ``modes=``:
        ``network.commands.status`` and ``network.commands.switch``."""
        return FirewallCommands(tuple(self.modes))

    def compose(self) -> Iterator[object]:
        network = du.Network(
            dhcp=bool(self.dhcp),
            interfaces=tuple(self.interfaces),
            static=self.static,
            dns=tuple(self.dns),
        )
        yield from network.items

    def outbound(self) -> Egress:
        """DNS over TLS (TCP 853) to each of *dns*."""
        hosts = []
        for entry in self.dns:
            address, _name = du.dot_resolver("Network", entry)
            shown = f"[{address}]" if ":" in address else address
            hosts.append(f"{shown}:{du.DOT_PORT}")
        return Egress(hosts=hosts)

    def senders(self) -> tuple[str, ...]:
        """``systemd-resolved``'s user, which asks the resolvers."""
        return (RESOLVED_USER,)

    def kernel(self) -> tuple[KernelFragment, ...]:
        """With ``modes=``, what a built kernel needs to track each mode's flows:
        conntrack marks (``ct mark``)."""
        if not self.modes:
            return ()
        return (
            KernelFragment(
                {"CONFIG_NF_CONNTRACK_MARK": "y"},
                reason="Network(modes=...): firewall mode tracking via conntrack marks",
            ),
        )

    def readiness(self) -> tuple[Readied, ...]:
        return (self.online,)

    rules = (
        Rule(
            "network-no-route",
            "warning",
            "A static address without a gateway reaches its own subnet only, so NTS time and "
            "every remote endpoint fail.",
            'Give it a gateway: Network(static=StaticAddress("10.0.0.5/24", gateway="10.0.0.1")).',
        ),
        Rule(
            "firewall-ssh-open",
            "warning",
            "The firewall opens port 22 by hand, outside the SSH access that accepts only a key.",
            "Drop 22 from Network(allow=) and use ssh=Login(...) / SshAccess(...) or "
            "dev=DevAccess(...), which open it only with a key to accept.",
        ),
        Rule(
            "egress-unfiltered",
            "warning",
            "A production profile accepts every outbound packet (the image declares "
            "egress=Open(), or an Egress allowing 0.0.0.0/0 or ::/0), so a compromised service "
            "sends what it holds anywhere.",
            "Drop Open() and declare what its services talk to: "
            "network=Network(egress=Egress(ports=[TCP(443)], hosts=[...])), or give one service "
            "its own with Service(..., egress=Egress(...)); what the baseline sends (NTS time, "
            "resolvers) is accepted for you. A Profile(production=False) is exempt.",
        ),
        Rule(
            "firewall-modes-kernel",
            "warning",
            "The image declares firewall modes on a kernel older than Linux 6.16, which has "
            "no RTMR3 to extend from user space, so on TDX every switch is refused. "
            "Kernel.default() counts as Debian trixie's 6.12, whatever the image's release.",
            f"kernel=Kernel.build(base={BACKPORTS_KERNEL}): Debian's trixie-backports "
            "kernel, which has it.",
        ),
    )

    def check(self, resolved: dm.Resolved) -> tuple[dm.Diagnostic, ...]:
        """``network-no-route``, ``firewall-ssh-open``, ``egress-unfiltered`` and
        ``firewall-modes-kernel``."""
        found: list[dm.Diagnostic] = []
        if self.static is not None and self.static.gateway is None:
            found.append(
                _diagnostic(
                    "network-no-route",
                    "warning",
                    f"Network(static={self.static.address}) names no gateway: the image reaches "
                    "its own subnet only, so NTS time and every remote endpoint fail",
                )
            )
        if self.modes:
            kernel = _kernel_version(resolved)
            if kernel is not None and kernel < RTMR3_KERNEL:
                found.append(
                    dm.Diagnostic(
                        "firewall-modes-kernel",
                        "warning",
                        f"Network(modes=) extends RTMR3 at each switch through {RTMR3_PATH}, "
                        f"which the image's Linux {'.'.join(map(str, kernel))} lacks (6.16 has "
                        "it): on TDX every switch is refused",
                        hint=f"kernel=Kernel.build(base={BACKPORTS_KERNEL})",
                    )
                )
        if any(port.port == 22 for port in self.allow):
            found.append(
                _diagnostic(
                    "firewall-ssh-open",
                    "warning",
                    "Network(allow=[TCP(22)]) opens SSH by hand: use ssh=Login(...) / SshAccess "
                    "or dev=DevAccess(...), which open it only with a key to accept",
                )
            )
        if resolved.production:
            unfiltered = self._unfiltered()
            if unfiltered is not None:
                found.append(_diagnostic("egress-unfiltered", "warning", unfiltered))
        return tuple(found)

    def _unfiltered(self) -> str | None:
        """Why this network's firewall accepts every outbound packet, or ``None``."""
        if self.egress is None:
            return None
        if isinstance(self.egress, Open):
            return (
                "the image opens egress by declaration (egress=Open()): the production "
                "profile accepts every outbound packet, so a compromised service sends what it "
                "holds anywhere"
            )
        everywhere = [
            host for host in self.egress.hosts if isinstance(host, str) and host.endswith("/0")
        ]
        if everywhere:
            return (
                f"Egress(hosts=[{', '.join(map(repr, everywhere))}]) accepts every "
                "destination, so it filters nothing"
            )
        return None


def _kernel_version(resolved: dm.Resolved) -> tuple[int, int] | None:
    """The major and minor of the Linux the profile boots: its built kernel's (``None``
    when its version names none), else Debian's."""
    for item in resolved.items:
        if isinstance(item, dm.Kernel):
            found = re.match(r"(\d+)\.(\d+)", item.version)
            return None if found is None else (int(found.group(1)), int(found.group(2)))
    return DEBIAN_KERNEL


@dataclass(frozen=True, slots=True)
class FirewallCommands:
    """A switchable :class:`Firewall`'s :class:`~tundravm.components.access.Login` commands,
    ``firewall.commands``, both run as root: :attr:`status` and :attr:`switch`."""

    modes: tuple[str, ...]
    """The firewall's mode names, in the order ``modes=`` gives them."""

    @property
    def status(self) -> du.Command:
        """Prints the mode in force, the switches since boot and whether RTMR3 replays them:
        ``Command(runs=["/usr/bin/mode-switch", "status"], sudo=True, help="the firewall
        mode in force")``."""
        self._switchable("status")
        return du.Command(
            runs=[MODE_SWITCH, "status"], sudo=True, help="the firewall mode in force"
        )

    @property
    def switch(self) -> du.Command:
        """Switches to the mode the client names, one of *modes*, extended into RTMR3:
        ``Command(params=[CommandParam("mode", choices=[*modes])], runs=["/usr/bin/mode-switch",
        "to", "{{mode}}"], sudo=True, help="switch the firewall mode")``."""
        self._switchable("switch")
        return du.Command(
            params=[du.CommandParam("mode", choices=list(self.modes))],
            runs=[MODE_SWITCH, "to", "{{mode}}"],
            sudo=True,
            help="switch the firewall mode",
        )

    def _switchable(self, entry: str) -> None:
        if not self.modes:
            raise ValidationError(
                f"Network: network.commands.{entry} is a login command for a switchable "
                "firewall, and this one has no modes.",
                hint='Add modes={"production": Mode(), "maintenance": Mode(...)}.',
            )


class _Firewall(Component, name="firewall"):
    """Internal lowering fragment for the image's nftables ruleset, from :class:`Network`."""

    allow: Sequence[PortValue] = ()
    egress: Egress | Open | None = None
    modes: tuple[dm.FirewallMode, ...] = ()
    protected: tuple[str, ...] = ()

    def compose(self) -> Iterator[object]:
        allow = tuple(dm.Port(p.port, p.protocol) for p in self.allow)
        if isinstance(self.egress, Open):
            yield dm.Firewall(allow=allow, modes=self.modes, protected=self.protected)
            return
        yield dm.Firewall(
            allow=allow,
            egress="filter",
            egress_rules=egress_rules((("image", self.egress or Egress()),)),
            modes=self.modes,
            protected=self.protected,
        )


def egress_rules(
    contributions: Iterable[tuple[str, Egress]],
    senders: Mapping[str, Sequence[str]] | None = None,
) -> tuple[dm.EgressRule, ...]:
    """The output-chain rules *contributions* (``(who, egress)`` pairs) ask for: one per
    destination, with everyone who asked for it, in the order asked; a host name is its
    own destination, matched by the addresses it resolves to at boot; a :class:`Host` is
    one address rule per address, commented with its name; *metadata* is one rule per
    cloud metadata server. What *deny* names comes first, as drop rules.

    *senders* maps a contributor to the users whose sockets send what it asks for: its
    rules match each of them (``meta skuid``), one rule per user. A contributor it does not
    map (the image's own ``Egress``, a mode's) sends from any process, and a destination it
    asks for is accepted for every process, whoever else asked for it too."""
    owners = {} if senders is None else senders
    found: dict[tuple[bool, dm.Port | None, str | None, str | None, str | None], list[str]] = {}
    for who, egress in contributions:
        for host, port, label in denied(egress):
            found.setdefault((True, port, host, None, label), []).append(who)
    for who, egress in contributions:
        if egress.metadata:
            for host in dm.CLOUD_METADATA:
                found.setdefault((False, None, host, None, None), []).append(who)
        for value in egress.ports:
            port = dm.Port(value.port, value.protocol)
            found.setdefault((False, port, None, None, None), []).append(who)
        for entry in egress.hosts:
            for text, pinned in host_entries(egress, entry):
                host, number, named = egress_host(egress, text)
                port = None if number is None else dm.Port(number)
                label = None if pinned is None else pinned.name
                key = (False, port, None, host, None) if named else (False, port, host, None, label)
                found.setdefault(key, []).append(who)
    rules: list[dm.EgressRule] = []
    for (drop, to, address, name, label), asked in found.items():
        origins = tuple(dict.fromkeys(asked))
        if any(not owners.get(who) for who in origins):
            rules.append(dm.EgressRule(to, address, origins, name=name, pinned=label, drop=drop))
            continue
        users = dict.fromkeys(user for who in origins for user in owners[who])
        for user in users:
            mine = tuple(who for who in origins if user in owners[who])
            rules.append(
                dm.EgressRule(to, address, mine, name=name, user=user, pinned=label, drop=drop)
            )
    return tuple(rules)


def denied(egress: Egress) -> tuple[tuple[str, dm.Port | None, str | None], ...]:
    """``(address, port, pinned name)`` of each drop *egress*'s *deny* asks for: a
    :class:`Host` at every port of each of its addresses, a string as it reads."""
    found: list[tuple[str, dm.Port | None, str | None]] = []
    for entry in egress.deny:
        if isinstance(entry, Host):
            found += [(address, None, entry.name) for address in entry.addresses]
            continue
        for text, _pinned in host_entries(egress, entry, keyword="deny"):
            host, number, _named = egress_host(egress, text, keyword="deny")
            found.append((host, None if number is None else dm.Port(number), None))
    return tuple(found)


def pinned_hosts(contributions: Iterable[tuple[str, Egress]]) -> tuple[HostsEntry, ...]:
    """The ``/etc/hosts`` entries the :class:`Host` pins of *contributions* ask for: one
    ``(address, names)`` per address, in the order asked, each once."""
    found: dict[HostsEntry, None] = {}
    for _who, egress in contributions:
        for host in egress.pinned:
            for address in host.addresses:
                found.setdefault((address, host.names), None)
    return tuple(found)


def check_pinned(contributions: Iterable[tuple[str, Egress]]) -> None:
    """Refuse *contributions* (``(where, egress)`` pairs, the whole image's) that pin one
    name to two sets of addresses, or pin a name in one place and leave it to DNS
    (``"NAME:PORT"``) in another."""
    pins: dict[str, tuple[tuple[str, ...], str]] = {}
    resolved: list[tuple[str, str, str]] = []
    for where, egress in contributions:
        for entry in (*egress.hosts, *egress.deny):
            if isinstance(entry, Host):
                for alias in entry.names:
                    pins.setdefault(alias, (tuple(entry.addresses), where))
                addresses, first = pins[entry.name]
                if set(addresses) != set(entry.addresses):
                    raise ValidationError(
                        f"Image: {where} pins {entry.name} to {', '.join(entry.addresses)}, "
                        f"and {first} pins it to {', '.join(addresses)}.",
                        hint="Pin a name to one set of addresses: declare the Host once and "
                        "pass that value everywhere the peer is reached.",
                    )
                continue
            name, _port, named = egress_host(egress, entry)
            if named:
                resolved.append((name, entry, where))
    for name, text, where in resolved:
        if name in pins:
            addresses, first = pins[name]
            raise ValidationError(
                f"Image: {first} pins {name} to {', '.join(addresses)}, and {where} names it "
                f"as {text!r}, which DNS would resolve at boot.",
                hint=f"Use the Host everywhere: hosts=[Host({name!r}, [...], port=...)].",
            )


def _validate_modes(owner: str, modes: object) -> FrozenMap[Mode]:
    """Validate and freeze ``modes=`` for :class:`Network` and :class:`Firewall`."""
    if not isinstance(modes, Mapping):
        raise ValidationError(
            f"{owner}: modes= maps each mode's name to a Mode.",
            hint='modes={"production": Mode(), "maintenance": Mode(ingress=[TCP(22)])}',
        )
    frozen = FrozenMap(dict(modes))
    for name, mode in frozen.items():
        if not isinstance(mode, Mode):
            raise ValidationError(
                f"{owner}: modes[{name!r}] is not a Mode.",
                hint=f'"{name}": Mode(ingress=[TCP(22)])',
            )
    if frozen and "production" not in frozen:
        raise ValidationError(
            f"{owner}: modes= has no production mode, the one the image boots into and "
            "a verifier trusts.",
            hint='Add "production": Mode() (what every mode opens stays open in it).',
        )
    if frozen and frozen["production"].lasts is not None:
        raise ValidationError(
            f"{owner}: the production mode closes after lasts=, but the image boots into "
            "it and returns to it.",
            hint='Drop lasts= from "production".',
        )
    if frozen and (frozen["production"].after is not None or frozen["production"].wait is not None):
        raise ValidationError(
            f"{owner}: the production mode cannot guard entry with after= or wait=: the image "
            "boots into it and returns to it.",
            hint='Drop after= and wait= from "production".',
        )
    ordered = sorted(frozen.items(), key=lambda entry: entry[0] != "production")
    lowered = tuple(
        dm.FirewallMode(
            name,
            ingress=tuple(dm.Port(p.port, p.protocol) for p in mode.ingress if p is not None),
            egress_rules=()
            if mode.egress is None
            else egress_rules(((f"{name} mode", mode.egress),)),
            lasts=0 if name == "production" else mode.seconds,
            after=mode.after,
            wait=mode.wait_seconds,
        )
        for name, mode in ordered
    )
    if lowered:
        dm.Firewall(modes=lowered)
    return frozen


def _whole_image(owner: str, egress: Egress | Open | None) -> None:
    """Refuse *egress* given to the whole image with *metadata*, a service's alone."""
    if isinstance(egress, Egress) and egress.metadata:
        raise ValidationError(
            f"{owner}: egress=Egress(metadata=True) would let every process of the image reach "
            "the cloud metadata server and its identity token.",
            hint="Give it to the one service that reads it: "
            "Service(..., egress=Egress(metadata=True)).",
        )
