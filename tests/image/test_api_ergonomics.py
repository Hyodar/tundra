"""Ergonomic SDK surface: re-exports, import hints, Network(modes=), inline CommandParam,
CredentialArg, typed Volume.directory(group=), Selector.under/HostMetrics, and cached_property."""

from __future__ import annotations

from collections.abc import Iterator
from functools import cached_property
from pathlib import Path

import pytest

import tundravm
from tundravm import Image, Service, compile
from tundravm.components import (
    Command,
    CommandParam,
    Component,
    Container,
    DevAccess,
    Firewall,
    HostMetrics,
    Login,
    Mode,
    Network,
    Observability,
    PrometheusRemoteWrite,
    RecordingRule,
    SshAccess,
)
from tundravm.errors import ValidationError
from tundravm.ports import TCP
from tundravm.recipe import load_file
from tundravm.secrets import Generated, InstanceKey, Secret
from tundravm.storage import OperatorKey, Volume


def test_components_reexports_match_canonical_submodules() -> None:
    from tundravm.components.access import Login as CanonicalLogin
    from tundravm.components.network import Network as CanonicalNetwork
    from tundravm.components.observability import HostMetrics as CanonicalHostMetrics

    assert Login is CanonicalLogin
    assert Network is CanonicalNetwork
    assert HostMetrics is CanonicalHostMetrics


def test_root_getattr_gives_namespace_hint_without_breaking_hasattr() -> None:
    assert not hasattr(tundravm, "Volume")
    with pytest.raises(AttributeError, match="from tundravm.storage import Volume"):
        _ = tundravm.Volume


def test_load_file_suggests_canonical_namespace_on_import_error(tmp_path: Path) -> None:
    bad = tmp_path / "wrong_import.py"
    bad.write_text("from tundravm import Volume\n", encoding="utf-8")
    with pytest.raises(ValidationError) as exc:
        load_file(bad)
    assert "from tundravm.storage import Volume" in (exc.value.hint or "")

    typo = tmp_path / "typo_import.py"
    typo.write_text("from tundravm.storage import Volum\n", encoding="utf-8")
    with pytest.raises(ValidationError) as exc2:
        load_file(typo)
    assert "from tundravm.storage import Volume" in (exc2.value.hint or "")


def test_network_modes_and_commands_lower_like_firewall() -> None:
    via_firewall = Firewall(modes={"production": Mode(), "maintenance": Mode(ingress=[TCP(22)])})
    via_network = Network(modes={"production": Mode(), "maintenance": Mode(ingress=[TCP(22)])})
    assert via_network.commands.status == via_firewall.commands.status
    assert via_network.commands.switch == via_firewall.commands.switch

    img_fw = Image("demo", components=[via_firewall])
    img_net = Image("demo", network=via_network)
    tree_fw = {e.path: e.content for e in compile(img_fw).entries}
    tree_net = {e.path: e.content for e in compile(img_net).entries}
    assert tree_net == tree_fw

    with pytest.raises(ValidationError, match="both set modes="):
        compile(Image("both", components=[via_firewall], network=via_network))


def test_command_positional_list_and_inline_params_match_explicit_form() -> None:
    explicit = Command(
        params=[
            CommandParam("--lines", type=int, min=1, max=10000, default=200, help="tail lines"),
            CommandParam("--follow", type=bool, help="follow file"),
        ],
        runs=["/usr/bin/tail", "--lines", "{{lines}}", "{{#follow}}-f{{/follow}}", "/var/log/a"],
        help="read log",
    )
    inline = Command(
        [
            "/usr/bin/tail",
            "--lines",
            CommandParam.int("--lines", min=1, max=10000, default=200, help="tail lines"),
            CommandParam.flag("--follow", "-f", help="follow file"),
            "/var/log/a",
        ],
        help="read log",
    )
    assert inline == explicit
    assert inline.runs == explicit.runs
    assert inline.params == explicit.params
    assert Command(["/usr/bin/systemctl", "reboot"], sudo=True) == Command(
        runs=["/usr/bin/systemctl", "reboot"], sudo=True
    )

    choice = CommandParam.choice("mode", ["production", "maintenance"])
    assert choice == CommandParam("mode", choices=["production", "maintenance"])


def test_credential_arg_auto_binds_secret_generated_and_instance_key() -> None:
    jwt = Generated("jwt")
    token = Secret("api-token")
    key = InstanceKey()

    svc = Service(
        "app",
        [
            "/usr/bin/app",
            jwt.arg("--jwt="),
            token.arg("--token="),
            key.arg("--key="),
        ],
    )
    assert svc.command() == (
        "/usr/bin/app",
        "--jwt=${CREDENTIALS_DIRECTORY}/jwt",
        "--token=${CREDENTIALS_DIRECTORY}/api-token",
        "--key=${CREDENTIALS_DIRECTORY}/instance-key",
    )
    assert [b.name for b in svc.bindings] == ["jwt", "api-token", "instance-key"]


def test_volume_directory_accepts_login_or_container_as_group() -> None:
    data = Volume("data", unlock=OperatorKey())
    login = Login("searcher", owner=True, commands={"ok": Command(["/usr/bin/true"])})
    box = Container("bob", ["/usr/bin/sleep", "1"], packages=["busybox"])

    assert data.directory("delayed", group=login) == data.directory("delayed", group="searcher")
    assert data.directory("shared", group=box) == data.directory("shared", group="bob")
    assert not hasattr(data, "__truediv__")


def test_selector_under_and_host_metrics() -> None:
    data = Volume("data", unlock=OperatorKey())
    assert data.metrics.available.under("10Gi") == (
        'node_filesystem_avail_bytes{mountpoint="/persistent/data"} < bool 10737418240'
    )
    assert data.metrics.used_ratio.under(0.9) == (
        '(1 - node_filesystem_avail_bytes{mountpoint="/persistent/data"} / '
        'node_filesystem_size_bytes{mountpoint="/persistent/data"}) < bool 0.9'
    )
    assert HostMetrics.cpus == 'count(node_cpu_seconds_total{mode="idle"})'
    assert HostMetrics.network_up("5m") == (
        '(sum(rate(node_network_receive_bytes_total{device!~"lo|ve-.*"}[5m]))'
        ' + sum(rate(node_network_transmit_bytes_total{device!~"lo|ve-.*"}[5m]))) > bool 0'
    )

    obs = Observability(
        metrics=PrometheusRemoteWrite(
            rules=[
                RecordingRule("app:disk_ok", data.metrics.used_ratio.under(0.9)),
                RecordingRule("app:net_up", HostMetrics.network_up()),
            ]
        )
    )
    assert compile(Image("m", observability=obs, dev=DevAccess(password="tdx"))).entries


def test_component_supports_cached_property_on_frozen_slotted_subclasses() -> None:
    calls = 0

    class Counter(Component):
        port: int = 8080

        @cached_property
        def heavy(self) -> tuple[int, int]:
            nonlocal calls
            calls += 1
            return (self.port, calls)

        def compose(self) -> Iterator[object]:
            yield Service("counter", ["/usr/bin/true"])

    comp = Counter(port=9000)
    assert comp.heavy == (9000, 1)
    assert comp.heavy == (9000, 1)
    assert calls == 1
    assert SshAccess(login=Login("op", owner=True, commands={"ok": Command(["/usr/bin/true"])}))
