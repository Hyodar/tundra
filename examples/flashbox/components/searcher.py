"""The searcher, BoB's bot in a container of its own, and the two channels flashbox gives it.

``delay-pipe`` copies the bot's log into ``output.log`` *delay* seconds late, which is what
the operator's menu shows, so nothing the searcher logs reaches anyone while the trade it
describes is still live. ``input-proxy`` carries bytes from TCP 27018 into the container's
``input.sock``, one way, over TLS 1.3 whose two ends pin each other: it answers with the
container's host key, which attest pins in ``known_hosts``, and lets in only the owner's
key, the one the container's sshd takes. Both are built from ``channels/`` beside the image
file.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from functools import cached_property

from tundravm import (
    TCP,
    UDP,
    Bind,
    Component,
    Container,
    ContainerSsh,
    DropIn,
    Endpoint,
    Every,
    File,
    GoBinary,
    Local,
    Package,
    Service,
    UnitMetrics,
    Volume,
    VolumeDirectory,
)

from .orderflow import EGRESS, MODES

INPUT_UDP = UDP(27017, one_way=True)
INPUT_TCP = TCP(27018)


def _logrotate_conf(path: str) -> str:
    """Hourly size-capped copytruncate rotation for one log file (matches flashbox-l1)."""
    return (
        f"{path} {{\n"
        "    hourly\n"
        "    maxsize 2G\n"
        "    rotate 5\n"
        "    compress\n"
        "    missingok\n"
        "    notifempty\n"
        "    copytruncate\n"
        "}\n"
    )


class Searcher(Component):
    """The searcher's sandbox: its container, the delayed log and the input channel.

    *rpc* is the execution client's JSON-RPC, which the container reaches at the same
    address. Pass *volume* (and *log_group* for who reads the delayed log) to allocate
    its ``searcher``, ``input``, and ``delayed`` directories automatically, or pass
    explicit *state*, *input*, and *delayed* directories. Each of *logs_from* is a host
    service's log directory, which the container reads at the same path: ``lighthouse.logs``.
    """

    rpc: Endpoint
    delay: int
    volume: Volume | None = None
    log_group: str | None = None
    state: VolumeDirectory | None = None
    input: VolumeDirectory | None = None
    delayed: VolumeDirectory | None = None
    logs_from: Sequence[VolumeDirectory | None] = ()
    ssh_port: int = 10022

    @property
    def _state(self) -> VolumeDirectory:
        if self.state is not None:
            return self.state
        assert self.volume is not None
        return self.volume.directory("searcher")

    @property
    def _input(self) -> VolumeDirectory:
        if self.input is not None:
            return self.input
        assert self.volume is not None
        return self.volume.directory("input")

    @property
    def _delayed(self) -> VolumeDirectory:
        if self.delayed is not None:
            return self.delayed
        assert self.volume is not None
        return self.volume.directory("delayed", group=self.log_group)

    @cached_property
    def container(self) -> Container:
        """The container, built from the fields, as ``compose()`` yields it."""
        return Container(
            "bob",
            # socat stands in for BoB's listener on input.sock in the workflow's input check.
            packages=["ca-certificates", "curl", "socat"],
            state=self._state,
            ssh=self.ssh,
            expose=[INPUT_UDP],
            egress=EGRESS,
            modes=MODES,
            requires=[self.rpc],
            hardening="jit",
            binds=[
                Bind(self._input, writable=True),
                *(directory for directory in self.logs_from if directory is not None),
            ],
        )

    @property
    def ssh(self) -> ContainerSsh:
        """The container's sshd on *ssh_port*, letting in the instance owner's key: what a
        firewall mode's ``ingress=`` opens."""
        return ContainerSsh(port=self.ssh_port, owner=True)

    @property
    def unit(self) -> str:
        """The container's unit."""
        return self.container.unit

    @property
    def metrics(self) -> UnitMetrics:
        """The container's series as PromQL selectors, which the health rules read."""
        return self.container.metrics

    @property
    def logs(self) -> str:
        """The delayed log, the only one the operator reads."""
        return self._delayed.file("output.log")

    def compose(self) -> Iterator[object]:
        container = self.container
        channels = Local("channels")
        yield container
        yield Service(
            "delay-pipe",
            [
                GoBinary(channels, package="./cmd/delay-pipe"),
                self._state.file("bob.log"),
                self.logs,
                self.delay,
            ],
            groups=[container],
            state=self._delayed,
            description="Copy the searcher's log to output.log, "
            f"each line {self.delay} seconds late",
        )
        yield Service(
            "input-proxy",
            [
                GoBinary(channels, package="./cmd/input-proxy"),
                "-listen",
                INPUT_TCP.address,
                "-socket",
                self._input.file("input.sock"),
                "-key",
                container.host_key,
                "-pin",
                container.authorized_keys,
            ],
            groups=[container],
            state=self._input,
            expose=[INPUT_TCP],
            description=f"Carry the owner's TLS input on {INPUT_TCP} into the searcher's "
            "socket, one way",
        )
        bob_log = self._state.file("bob.log")
        bob_conf = "/etc/tundravm/bob-logrotate.conf"
        output_conf = "/etc/tundravm/output-logrotate.conf"
        yield Package("logrotate")
        yield File.text(bob_conf, _logrotate_conf(bob_log))
        yield File.text(output_conf, _logrotate_conf(self.logs))
        yield Service(
            "bob-logrotate",
            ["/usr/sbin/logrotate", "-s", "/var/lib/bob-logrotate/status", bob_conf],
            user=container.run_user,
            state="bob-logrotate",
            requires=[self._state.ready],
            timer=Every("1h"),
            unit=DropIn(write_paths=[f"-{self._state.path}"]),
            description="Rotate the searcher's raw log",
        )
        yield Service(
            "output-logrotate",
            ["/usr/sbin/logrotate", "-s", "/var/lib/output-logrotate/status", output_conf],
            user="delay-pipe",
            state="output-logrotate",
            requires=[self._delayed.ready],
            timer=Every("1h"),
            unit=DropIn(write_paths=[f"-{self._delayed.path}"]),
            description="Rotate the searcher's delayed output log",
        )
