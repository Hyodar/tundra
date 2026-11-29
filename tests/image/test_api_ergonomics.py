"""Ergonomic SDK surface: re-exports, import hints, Network(modes=), inline CommandParam,
CredentialArg, typed Volume.directory(group=), Selector.under/HostMetrics, and cached_property."""

from __future__ import annotations

from collections.abc import Iterator
from functools import cached_property
from pathlib import Path

import pytest

import tundravm
from tundravm import (
    TCP,
    TLS,
    UDP,
    AttestedPull,
    AttestedTLS,
    AwsSecretsManager,
    AzureKeyVault,
    Bind,
    Calendar,
    Command,
    CommandParam,
    Component,
    Container,
    ContainerSsh,
    Credential,
    DebianConfig,
    DevAccess,
    Egress,
    Every,
    File,
    GcpSecretManager,
    GeneratedKey,
    Git,
    Host,
    HostMetrics,
    HttpProbe,
    Image,
    InstanceKey,
    JournalExport,
    Kernel,
    Login,
    Logrotate,
    Mode,
    Network,
    Observability,
    OperatorPush,
    Package,
    Profile,
    PrometheusRemoteWrite,
    Proxy,
    RecordingRule,
    Secret,
    SecretBinding,
    Service,
    SshAccess,
    StaticAddress,
    TcpProbe,
    TpmSeal,
    Vault,
    Volume,
    compile,
)
from tundravm.errors import ValidationError
from tundravm.recipe import load_file
from tundravm.testing import plan


def test_components_reexports_match_canonical_submodules() -> None:
    from tundravm.components.access import Login as CanonicalLogin
    from tundravm.components.network import Network as CanonicalNetwork
    from tundravm.components.observability import HostMetrics as CanonicalHostMetrics

    assert Login is CanonicalLogin
    assert Network is CanonicalNetwork
    assert HostMetrics is CanonicalHostMetrics


def test_root_getattr_gives_namespace_hint_without_breaking_hasattr() -> None:
    assert not hasattr(tundravm, "ValidationError")
    with pytest.raises(AttributeError, match="from tundravm.errors import ValidationError"):
        _ = tundravm.ValidationError
    assert not hasattr(tundravm, "plan")
    with pytest.raises(AttributeError, match="from tundravm.testing import plan"):
        _ = tundravm.plan


def test_load_file_suggests_canonical_namespace_on_import_error(tmp_path: Path) -> None:
    bad = tmp_path / "wrong_import.py"
    bad.write_text("from tundravm import ValidationError\n", encoding="utf-8")
    with pytest.raises(ValidationError) as exc:
        load_file(bad)
    assert "from tundravm.errors import ValidationError" in (exc.value.hint or "")

    typo = tmp_path / "typo_import.py"
    typo.write_text("from tundravm.storage import Volum\n", encoding="utf-8")
    with pytest.raises(ValidationError) as exc2:
        load_file(typo)
    assert "from tundravm.storage import Volume" in (exc2.value.hint or "")


def test_network_unifies_allow_egress_and_modes() -> None:
    net = Network(
        allow=[TCP(9100)],
        egress=Egress(ports=[TCP(443)]),
        modes={"production": Mode(), "maintenance": Mode(ingress=[TCP(22)])},
    )
    assert net.commands.status.sudo is True
    assert net.commands.switch.sudo is True
    rules = plan(Image("demo", network=net)).file("/etc/nftables.conf").text
    assert "tcp dport 9100 accept" in rules
    assert "jump mode_input" in rules
    assert not hasattr(tundravm.components, "Firewall")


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
    jwt = GeneratedKey.hex("jwt", bytes=32)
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
    data = Volume.encrypted("data", key=Secret("data-key"))
    login = Login("searcher", owner=True, commands={"ok": Command(["/usr/bin/true"])})
    box = Container("bob", ["/usr/bin/sleep", "1"], packages=["busybox"])

    assert data.directory("delayed", group=login) == data.directory("delayed", group="searcher")
    assert data.directory("shared", group=box) == data.directory("shared", group="bob")
    assert not hasattr(data, "__truediv__")


def test_selector_under_and_host_metrics() -> None:
    data = Volume.encrypted("data", key=Secret("data-key"))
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


def test_image_ssh_slot_accepts_login_sequence_or_ssh_access() -> None:
    data = Volume.encrypted("data", key=Secret("data-key"))
    app = Service("app", ["/usr/bin/app"], state=data.directory("app"))
    login = Login(
        "op",
        owner=True,
        commands={
            "ok": Command(["/usr/bin/true"]),
            "sh": Command(["/usr/bin/bash"], dev=True),
        },
    )
    via_components = Image(
        "demo", services=[app], components=[SshAccess(login=login)], dev=DevAccess(password="x")
    )
    via_login = Image("demo", services=[app], ssh=login, dev=DevAccess(password="x"))
    via_list = Image("demo", services=[app], ssh=[login], dev=DevAccess(password="x"))
    via_access = Image(
        "demo", services=[app], ssh=SshAccess(login=login), dev=DevAccess(password="x")
    )

    expected = {e.path: e.content for e in compile(via_components).entries}
    for candidate in (via_login, via_list, via_access):
        assert {e.path: e.content for e in compile(candidate).entries} == expected

    with pytest.raises(ValidationError, match="ssh= and components= both declare SSH access"):
        Image("both", services=[app], components=[SshAccess(login=login)], ssh=login)

    with pytest.raises(ValidationError, match="ssh= holds"):
        Image("bad", ssh="op")  # type: ignore[arg-type]


def test_image_replace_replaces_fields_and_revalidates() -> None:
    base = Image("demo", packages=["curl"])
    derived = base.replace(name="staging", dev=DevAccess(password="tdx"))
    assert derived.name == "staging"
    assert derived.packages == ("curl",)
    assert derived.dev == DevAccess(password="tdx")
    with pytest.raises(ValidationError):
        base.replace(name="bad/name")


def test_endpoint_at_and_arg_preserve_implied_readiness() -> None:
    api = Service("api", ["/usr/bin/api"], readiness=TcpProbe(8080))
    ep = api.endpoint(8080)
    sync_ep = ep.at("/eth/v1/node/syncing")
    assert sync_ep.url == "http://127.0.0.1:8080/eth/v1/node/syncing"
    assert sync_ep.ready == ep.ready

    client = Service(
        "client",
        ["/usr/bin/client", ep.arg("--upstream="), sync_ep],
    )
    assert client.command() == (
        "/usr/bin/client",
        "--upstream=http://127.0.0.1:8080/",
        "http://127.0.0.1:8080/eth/v1/node/syncing",
    )
    unit = plan(Image("demo", services=[api, client])).service("client")
    assert unit.requires("api-ready.service")
    arg_only = Service("arg-only", ["/usr/bin/client", ep.arg("--upstream=")])
    assert (
        plan(Image("demo", services=[api, arg_only]))
        .service("arg-only")
        .requires("api-ready.service")
    )


def test_command_param_arg_expands_option_pair_and_joined_flag() -> None:
    lines = CommandParam.int("--lines", min=1, max=10000, default=200, help="tail lines")
    pair = Command(["/usr/bin/tail", lines.arg(), "/var/log/a"])
    explicit = Command(params=[lines], runs=["/usr/bin/tail", "--lines", "{{lines}}", "/var/log/a"])
    assert pair == explicit

    short = Command(["/usr/bin/tail", lines.arg("-n"), "/var/log/a"])
    assert short.runs == ("/usr/bin/tail", "-n", "{{lines}}", "/var/log/a")

    joined = Command(["/usr/bin/tail", lines.arg("--lines="), "/var/log/a"])
    assert joined.runs == ("/usr/bin/tail", "--lines={{lines}}", "/var/log/a")

    with pytest.raises(ValidationError, match="not boolean flags"):
        CommandParam.flag("--follow").arg()

    with pytest.raises(ValidationError, match="positional params have no option flag"):
        CommandParam.choice("mode", ["a", "b"]).arg()


def test_recording_rule_selector_and_promql_combinators() -> None:
    app = Service("app", ["/usr/bin/app"])
    cpu_ratio = RecordingRule(
        "app:cpu_ratio",
        f"{app.metrics.cpu_seconds.rate('5m').sum()} / {HostMetrics.cpus}",
        export=False,
    )
    assert cpu_ratio.expr == (
        'sum(rate(tundravm_unit_cpu_seconds_total{unit="app.service"}[5m]))'
        ' / count(node_cpu_seconds_total{mode="idle"})'
    )
    assert app.metrics.active.max() == 'max(tundravm_unit_active{unit="app.service"})'
    assert cpu_ratio.selector.avg_over("15m").under(0.8) == (
        "avg_over_time(app:cpu_ratio[15m]) < bool 0.8"
    )
    assert cpu_ratio.selector.max_over("10m", offset="5m").under(0.7) == (
        "max_over_time(app:cpu_ratio[10m] offset 5m) < bool 0.7"
    )
    with pytest.raises(ValidationError, match="PromQL duration"):
        cpu_ratio.selector.avg_over("bad")


def test_ingress_accepts_positional_or_keyword_upstream() -> None:
    app = Service("app", ["/usr/bin/app"], readiness=TcpProbe(8080))
    cert = Secret("tls")
    assert AttestedTLS(443, app.endpoint(8080)) == AttestedTLS(443, upstream=app.endpoint(8080))
    assert TLS(443, app.endpoint(8080), certificate=cert) == TLS(
        443, upstream=app.endpoint(8080), certificate=cert
    )


def test_network_static_implies_dhcp_false_while_still_refusing_conflicts() -> None:
    addr = StaticAddress("10.0.0.5/24", gateway="10.0.0.1")
    inferred = Network(static=addr)
    explicit = Network(dhcp=False, static=addr)
    assert inferred == explicit
    assert inferred.dhcp is False
    assert Network().dhcp is True

    with pytest.raises(ValidationError, match="both are set"):
        Network(dhcp=True, static=addr)
    with pytest.raises(ValidationError, match="neither is set"):
        Network(dhcp=False)


def test_volume_directory_file_and_arg_helpers() -> None:
    data_key = Secret("data-key")
    data = Volume.encrypted("data", key=data_key)
    assert data == Volume("data", key=data_key)
    assert data.is_encrypted and data.pins_owner
    scratch = Volume.unencrypted("scratch")
    assert scratch == Volume("scratch", key=None)
    assert not scratch.is_encrypted and not scratch.pins_owner
    sealed_key = Secret("sealed-key", source=TpmSeal(platform="azure", pcrs=[7]))
    assert Volume.encrypted("sealed", key=sealed_key) == Volume("sealed", key=sealed_key)
    kms_key = Secret("kms-key", source=AttestedPull("https://kms.example/k", audience="tdx"))
    assert Volume.encrypted("kms", key=kms_key) == Volume("kms", key=kms_key)
    for symbol in (
        AttestedPull,
        AwsSecretsManager,
        AzureKeyVault,
        GcpSecretManager,
        OperatorPush,
        SecretBinding,
        TpmSeal,
        Vault,
    ):
        assert symbol is not None
    state = data.directory("app")
    assert state.file("output.log") == "/persistent/data/app/output.log"
    assert not hasattr(state, "__truediv__")
    assert state.arg("--datadir=") == "--datadir=/persistent/data/app"
    with pytest.raises(ValidationError, match="one line"):
        state.arg("--dir=\n")


def test_direct_edit_and_remove_match_ref_methods() -> None:
    motd = File.text("/etc/motd", "prod\n")
    app = Service("app", ["/usr/bin/app"])
    pkg = Package("curl")

    assert motd.edit(content="staging\n") == motd.ref.edit(content="staging\n")
    assert motd.remove() == motd.ref.remove()
    assert app.edit(environment={"A": "1"}) == app.ref.edit(environment={"A": "1"})
    assert app.remove() == app.ref.remove()
    assert pkg.remove() == pkg.ref.remove()

    image = Image(
        "demo",
        packages=[pkg],
        files=[motd],
        services=[app],
        profiles={"staging": Profile(changes=[motd.edit(content="staging\n"), pkg.remove()])},
    )
    assert plan(image, "staging").file("/etc/motd").text == "staging\n"
    assert "curl" not in plan(image, "staging").packages


def test_egress_union_combines_and_validates() -> None:
    peer = Host("api.example", ["203.0.113.7"], port=443)
    combined = Egress(ports=[TCP(443)], hosts=[peer]) | Egress(
        ports=[TCP(443), UDP(53)], hosts=["10.0.0.5:8545"], metadata=True
    )
    assert combined == Egress(
        ports=[TCP(443), UDP(53)], hosts=[peer, "10.0.0.5:8545"], metadata=True
    )
    with pytest.raises(ValidationError, match="deny= and hosts="):
        _ = Egress(hosts=[peer]) | Egress(deny=[peer])


def test_container_binds_accepts_volume_directory_directly() -> None:
    data = Volume.encrypted("data", key=Secret("data-key"))
    logs = data.directory("logs")
    box_direct = Container("web", ["/usr/bin/sleep", "1"], packages=["busybox"], binds=[logs])
    box_explicit = Container(
        "web", ["/usr/bin/sleep", "1"], packages=["busybox"], binds=[Bind(logs)]
    )
    assert box_direct == box_explicit
    assert box_direct.binds == (Bind(logs),)


def test_probes_accept_tcp_and_endpoint() -> None:
    app = Service("app", ["/usr/bin/app"], readiness=TcpProbe(TCP(8080)))
    assert app.readiness == TcpProbe(8080)
    assert TcpProbe(app.endpoint(8080)) == TcpProbe(8080)
    assert HttpProbe(app.endpoint(8080).at("/health")) == HttpProbe("http://127.0.0.1:8080/health")


def test_command_presets_match_explicit_commands() -> None:
    assert Command.tail("/var/log/a", help="logs") == Command(
        [
            "/usr/bin/tail",
            CommandParam.int(
                "--lines", min=1, max=10000, default=200, help="lines from the end"
            ).arg(),
            CommandParam.flag("--follow", "-f", help="keep printing as the file grows"),
            "/var/log/a",
        ],
        help="logs",
    )
    assert Command.reboot() == Command(
        ["/usr/bin/systemctl", "reboot"], sudo=True, help="reboot the VM"
    )
    assert Command.shell(help="a shell") == Command(["/usr/bin/bash"], dev=True, help="a shell")


def test_selector_and_service_groups_proxy_host_and_bare_observability() -> None:
    app = Service("app", ["/usr/bin/app"])
    rule = RecordingRule("app:cpu", app.metrics.cpu_seconds.rate("5m").sum(), export=False)
    combined = (
        rule.selector.avg_over("15m").under(0.8).and_(rule.selector.max_over("10m").under(0.7))
    )
    assert combined == (
        "(avg_over_time(app:cpu[15m]) < bool 0.8) * (max_over_time(app:cpu[10m]) < bool 0.7)"
    )

    box = Container("bob", ["/usr/bin/sleep", "1"], packages=["busybox"])
    login = Login("op", owner=True, commands={"ok": Command(["/usr/bin/true"])})
    helper = Service("helper", ["/usr/bin/true"], groups=[box, login])
    assert helper.groups == ("bob", "op")

    assert Proxy.passthrough("10.88.0.100", 443) == Proxy("10.88.0.100", 443, relay=True)
    assert Proxy.tls("10.0.0.9", 3128, name="proxy.example") == Proxy(
        "10.0.0.9", 3128, tls_name="proxy.example"
    )

    assert Host("api.example", "203.0.113.7", port=443) == Host(
        "api.example", ["203.0.113.7"], port=443
    )

    metrics = PrometheusRemoteWrite("https://metrics.example/api/v1/write", export="health")
    logs = JournalExport("https://logs.example:19532")
    assert Image("m", observability=metrics) == Image(
        "m", observability=Observability(metrics=metrics)
    )
    assert Image("l", observability=logs) == Image("l", observability=Observability(logs=logs))


def test_one_way_ports_drop_outbound_replies_before_conntrack_established() -> None:
    box = Container(
        "bob",
        packages=["busybox"],
        ssh=ContainerSsh(port=10022, keys=Secret("bob-key")),
        expose=[UDP(27017, one_way=True)],
    )
    ingest = Service("ingest", ["/usr/bin/ingest"], expose=[UDP(27019, one_way=True)])
    rules = plan(Image("oneway", components=[box], services=[ingest])).file("/etc/nftables.conf")
    text = rules.text

    drop_fwd = 'iifname "ve-bob" udp sport 27017 drop comment "bob: one-way"'
    drop_out = 'udp sport 27019 drop comment "ingest.service: one-way"'
    assert drop_fwd in text
    assert drop_out in text

    fwd_chain = text.split("chain forward {", 1)[1].split("\t}", 1)[0]
    assert fwd_chain.index(drop_fwd) < fwd_chain.index("ct state established,related")

    out_chain = text.split("chain output {", 1)[1].split("\t}", 1)[0]
    assert out_chain.index(drop_out) < out_chain.index("ct state established,related")

    from tundravm._describe import call

    assert call(UDP(27017)) == "UDP(27017)"
    assert call(UDP(27017, one_way=True)) == "UDP(27017, one_way=True)"
    assert call(TCP(80)) == "TCP(80)"
    assert call(TCP(80, one_way=True)) == "TCP(80, one_way=True)"


def test_ssh_only_container_accepts_hardening_and_auto_wires_host_key_unit() -> None:
    box = Container(
        "bob",
        packages=["busybox"],
        ssh=ContainerSsh(port=10022, keys=Secret("bob-key")),
        hardening="jit",
    )
    proxy = Service("input-proxy", ["/usr/bin/proxy", "-key", box.host_key])
    planned = plan(Image("sshbox", components=[box], services=[proxy]))

    bob_unit = planned.file("/usr/lib/systemd/system/bob.service").text
    assert "MemoryDenyWriteExecute=yes" not in bob_unit
    assert "~@resources" not in bob_unit
    assert "ProtectSystem=strict" in bob_unit

    proxy_unit = planned.file("/usr/lib/systemd/system/input-proxy.service").text
    assert "bob-ssh-keys.service" in proxy_unit
    assert box.host_key.ready is not None
    assert box.host_key.ready.unit == "bob-ssh-keys.service"
    assert Credential("tok", "/etc/tok").ready is None


def test_host_metrics_root_and_command_restart_and_kernel_needs() -> None:
    assert HostMetrics.root.used_ratio.under(0.9) == (
        '(1 - node_filesystem_avail_bytes{mountpoint="/"} '
        '/ node_filesystem_size_bytes{mountpoint="/"}) < bool 0.9'
    )

    class Single(Component):
        def compose(self) -> Iterator[object]:
            yield Service("beacon", ["/usr/bin/beacon"])

    class Multi(Component):
        def compose(self) -> Iterator[object]:
            yield Service("a", ["/usr/bin/a"])
            yield Service("b", ["/usr/bin/b"])

    beacon_svc = Service("beacon", ["/usr/bin/beacon"])
    expected = Command(
        ["/usr/bin/systemctl", "restart", "beacon.service"],
        sudo=True,
        help="restart beacon",
    )
    assert Command.restart("beacon") == expected
    assert Command.restart("beacon.service") == expected
    assert Command.restart(beacon_svc) == expected
    assert Command.restart(Single()) == expected
    assert Command.restart(Single().service("beacon")) == expected
    with pytest.raises(ValidationError, match="composes 2 services"):
        Command.restart(Multi())

    from tundravm._image._lower import kernel_of
    from tundravm.kernel_modules import DISK_MODULES, MODULE_OPTIONS

    assert "algif_hash" in DISK_MODULES
    assert MODULE_OPTIONS["algif_hash"] == "CONFIG_CRYPTO_USER_API_HASH"

    img = Image(
        "modes-kernel",
        network=Network(modes={"production": Mode(), "maintenance": Mode()}),
        kernel=Kernel.build(
            "6.18.57",
            Git("https://github.com/gregkh/linux", "0" * 40),
            base=DebianConfig("6.18.15-1~bpo13+1", snapshot="20261003T143013Z", sha256="a" * 64),
        ),
    )
    merged = {k: v for frag in kernel_of(img).fragments for k, v in frag.options.items()}
    assert merged["CONFIG_NF_CONNTRACK_MARK"] == "y"


def test_generated_key_methods_and_validation() -> None:
    keys = [
        GeneratedKey.hex("jwt", bytes=32),
        GeneratedKey.hex("h64", bytes=64),
        GeneratedKey.base64("b64", bytes=48),
        GeneratedKey.raw("raw", bytes=32),
        GeneratedKey.ed25519("ed"),
        GeneratedKey.ecdsa("ec-p256", curve="p256"),
        GeneratedKey.ecdsa("ec-k256", curve="secp256k1"),
        GeneratedKey.rsa("rsa-3k", bits=3072),
        GeneratedKey.rsa("rsa-4k", bits=4096),
    ]
    assert repr(keys[0]) == "GeneratedKey.hex('jwt', bytes=32)"
    assert repr(keys[1]) == "GeneratedKey.hex('h64', bytes=64)"
    assert repr(keys[2]) == "GeneratedKey.base64('b64', bytes=48)"
    assert repr(keys[3]) == "GeneratedKey.raw('raw', bytes=32)"
    assert repr(keys[4]) == "GeneratedKey.ed25519('ed')"
    assert repr(keys[5]) == "GeneratedKey.ecdsa('ec-p256', curve='p256')"
    assert repr(keys[6]) == "GeneratedKey.ecdsa('ec-k256', curve='secp256k1')"
    assert repr(keys[7]) == "GeneratedKey.rsa('rsa-3k', bits=3072)"
    assert repr(keys[8]) == "GeneratedKey.rsa('rsa-4k', bits=4096)"

    svc = Service("app", ["/usr/bin/app"], credentials=keys)
    planned = plan(Image("keys", services=[svc]), "production")

    def cmd(name: str) -> str:
        return planned.unit(f"tundravm-generated-{name}.service").get("Service", "ExecStart") or ""

    assert "od -An -v -N32 -tx1 /dev/urandom" in cmd("jwt")
    assert "od -An -v -N64 -tx1 /dev/urandom" in cmd("h64")
    assert "head -c 48 /dev/urandom | base64 -w0" in cmd("b64")
    assert "head -c 32 /dev/urandom > /run/tundravm/secrets/raw.tmp" in cmd("raw")
    assert "openssl genpkey -algorithm ED25519" in cmd("ed")
    assert "ec_paramgen_curve:prime256v1" in cmd("ec-p256")
    assert "ec_paramgen_curve:secp256k1" in cmd("ec-k256")
    assert "rsa_keygen_bits:3072" in cmd("rsa-3k")
    assert "rsa_keygen_bits:4096" in cmd("rsa-4k")

    # No implicit defaults for method or size/curve/bits.
    with pytest.raises(ValidationError, match="needs method="):
        GeneratedKey("jwt")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        GeneratedKey.hex("x")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        GeneratedKey.ecdsa("x")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        GeneratedKey.rsa("x")  # type: ignore[call-arg]
    with pytest.raises(ValidationError, match="bytes="):
        GeneratedKey("x", method="hex")
    with pytest.raises(ValidationError, match="curve="):
        GeneratedKey("x", method="ecdsa")
    with pytest.raises(ValidationError, match="bits="):
        GeneratedKey("x", method="rsa")
    with pytest.raises(ValidationError, match="not supported"):
        GeneratedKey("x", method="md5")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="curve="):
        GeneratedKey.ecdsa("x", curve="secp128r1")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="bits="):
        GeneratedKey.rsa("x", bits=1024)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="takes no size"):
        GeneratedKey("x", method="ed25519", bytes=32)


def test_container_resolv_conf_protected_proxy_volume_kernel_and_node_exporter(
    tmp_path: Path,
) -> None:
    data = Volume.encrypted("data", key=Secret("data-key"))
    box = Container(
        "bob",
        packages=["busybox"],
        state=data.directory("bob"),
        ssh=ContainerSsh(port=10022, keys=Secret("bob-key")),
        modes={"maintenance": Egress(ports=[UDP(53), TCP(443)])},
    )
    img = Image(
        "audit",
        components=[box],
        network=Network(
            dns=["9.9.9.9#dns.quad9.net"],
            modes={"production": Mode(), "maintenance": Mode(ingress=[box.ssh])},
        ),
        observability=Observability(
            metrics=PrometheusRemoteWrite(
                url="https://metrics.example/api/v1/write", export="health"
            ),
            proxy=Proxy.passthrough("10.88.0.100", 443),
        ),
        kernel=Kernel.build(
            "6.18.57",
            Git("https://github.com/gregkh/linux", "0" * 40),
            base=DebianConfig("6.18.15-1~bpo13+1", snapshot="20261003T143013Z", sha256="a" * 64),
        ),
    )
    planned = plan(img, "production")

    # Container with DNS egress receives /etc/resolv.conf matching Network(dns=)
    compile(img).write(tmp_path)
    resolv = (tmp_path / "mkosi.images/bob/mkosi.extra/etc/resolv.conf").read_text(encoding="utf-8")
    assert "nameserver 9.9.9.9\n" in resolv

    # Container is refused access to the Observability proxy IP
    nft = planned.file("/etc/nftables.conf").text
    fwd = nft.split("chain forward {", 1)[1].split("\t}", 1)[0]
    block_proxy = (
        'iifname "ve-bob" ip daddr 10.88.0.100 meta l4proto tcp '
        'reject with tcp reset comment "bob: protected host"'
    )
    allow_443 = 'iifname "ve-bob" tcp dport 443'
    assert block_proxy in fwd
    assert fwd.index(block_proxy) < fwd.index(allow_443)

    # Encrypted volume requests AF_ALG options in built kernel
    from tundravm._image._lower import kernel_of

    merged = {k: v for frag in kernel_of(img).fragments for k, v in frag.options.items()}
    assert merged["CONFIG_CRYPTO_USER_API"] == "y"
    assert merged["CONFIG_CRYPTO_USER_API_HASH"] == "y"
    assert merged["CONFIG_CRYPTO_USER_API_SKCIPHER"] == "y"

    # Node exporter disables unused default collectors
    exporter = planned.file("/etc/default/prometheus-node-exporter").text
    assert "--collector.disable-defaults" in exporter
    assert "--collector.boottime" in exporter
    assert "--collector.filesystem.mount-points-exclude=" in exporter


def test_mode_transition_guards_and_loopback_antispoof() -> None:
    import json

    net = Network(
        modes={
            "production": Mode(),
            "stopped": Mode(lasts="15m"),
            "maintenance": Mode(ingress=[TCP(22)], after="stopped", wait="5m"),
        }
    )
    planned = plan(Image("guarded", network=net), "production")
    cfg = json.loads(planned.file("/etc/tundravm/modes.json").text)
    by_name = {entry["name"]: entry for entry in cfg["modes"]}
    assert by_name["stopped"] == {"name": "stopped", "mark": 2, "lasts": 900}
    assert by_name["maintenance"] == {
        "name": "maintenance",
        "mark": 3,
        "lasts": 1800,
        "after": "stopped",
        "wait": 300,
    }

    nft = planned.file("/etc/nftables.conf").text
    assert 'iifname != "lo" ip saddr 127.0.0.0/8 drop comment "loopback spoof"' in nft
    assert 'iifname != "lo" ip6 saddr ::1 drop comment "loopback spoof"' in nft
    assert 'oifname != "lo" ip daddr 127.0.0.0/8 drop comment "loopback spoof"' in nft
    assert 'oifname != "lo" ip6 daddr ::1 drop comment "loopback spoof"' in nft

    with pytest.raises(ValidationError, match="requires after="):
        Mode(wait="5m")
    with pytest.raises(ValidationError, match="not declared"):
        Network(modes={"production": Mode(), "maintenance": Mode(after="stopped", wait="5m")})
    with pytest.raises(ValidationError, match="expires after"):
        Network(
            modes={
                "production": Mode(),
                "stopped": Mode(lasts="5m"),
                "maintenance": Mode(after="stopped", wait="5m"),
            }
        )


def test_logrotate_component_composes_and_lowers() -> None:
    default = Logrotate("app-logs", "/var/log/app/*.log")
    assert default.config_path == "/etc/tundravm/app-logs.conf"
    assert default.resolved_timer == Every("1d")
    assert default.resolved_write_paths == ("-/var/log/app",)
    assert default.config_text == (
        "/var/log/app/*.log {\n"
        "    daily\n"
        "    rotate 7\n"
        "    compress\n"
        "    missingok\n"
        "    notifempty\n"
        "}\n"
    )
    assert not hasattr(File, "logrotate")

    # Size-triggered rules default to an hourly timer; glob parent dirs walk up cleanly.
    sized = Logrotate(
        "nested-logs",
        ["/var/log/app/*/*.log", "/var/log/extra/out.log"],
        frequency="daily",
        maxsize="2G",
        size="500M",
        rotate=5,
        compress=True,
        delaycompress=True,
        notifempty=False,
        create="0640 app app",
        user="app",
    )
    assert sized.resolved_timer == Every("1h")
    assert sized.resolved_write_paths == ("-/var/log/app", "-/var/log/extra")
    assert sized.config_text == (
        "/var/log/app/*/*.log /var/log/extra/out.log {\n"
        "    daily\n"
        "    maxsize 2G\n"
        "    size 500M\n"
        "    rotate 5\n"
        "    compress\n"
        "    delaycompress\n"
        "    missingok\n"
        "    create 0640 app app\n"
        "}\n"
    )

    assert Logrotate("wk", "/var/log/wk/a.log", frequency="weekly").resolved_timer == Every("1w")
    assert Logrotate("mo", "/var/log/mo/a.log", frequency="monthly").resolved_timer == Calendar(
        "monthly"
    )

    custom_timer = Logrotate(
        "size-only",
        "/var/log/size/a.log",
        frequency=None,
        size="100k",
        rotate=0,
        compress=False,
        copytruncate=True,
        timer=Calendar("*-*-* 03:00:00"),
        write_paths=["-/var/log/size", "/var/log/archive"],
        description="Rotate size-only logs",
    )
    assert custom_timer.resolved_timer == Calendar("*-*-* 03:00:00")
    assert custom_timer.resolved_write_paths == ("-/var/log/size", "/var/log/archive")
    assert custom_timer.config_text == (
        "/var/log/size/a.log {\n"
        "    size 100k\n"
        "    rotate 0\n"
        "    missingok\n"
        "    notifempty\n"
        "    copytruncate\n"
        "}\n"
    )

    # Multiple Logrotate components coexist cleanly in one image.
    planned = plan(Image("rot", components=[default, custom_timer]), "production")
    assert "logrotate" in planned.packages
    assert planned.file("/etc/tundravm/app-logs.conf").text == default.config_text
    assert planned.file("/etc/tundravm/size-only.conf").text == custom_timer.config_text
    assert (
        "/usr/sbin/logrotate -s /var/lib/app-logs/status /etc/tundravm/app-logs.conf"
        in planned.file("/usr/lib/systemd/system/app-logs.service").text
    )
    assert "OnUnitActiveSec=1d" in planned.file("/usr/lib/systemd/system/app-logs.timer").text
    assert (
        "ReadWritePaths=-/var/log/app"
        in planned.file("/usr/lib/systemd/system/app-logs.service.d/20-tundravm.conf").text
    )
    assert (
        "OnCalendar=*-*-* 03:00:00" in planned.file("/usr/lib/systemd/system/size-only.timer").text
    )


@pytest.mark.parametrize(
    ("call", "match"),
    [
        (lambda: Logrotate("Bad_Name", "/var/log/a/a.log"), "logrotate unit name"),
        (lambda: Logrotate("app-logs", []), "non-empty"),
        (lambda: Logrotate("app-logs", "var/log/a.log"), "invalid target"),
        (lambda: Logrotate("app-logs", "/var/log/a b.log"), "invalid target"),
        (lambda: Logrotate("app-logs", "/var/log/{a}.log"), "invalid target"),
        (lambda: Logrotate("app-logs", "/root.log"), "subdirectory"),
        (lambda: Logrotate("app-logs", "/*.log"), "subdirectory"),
        (
            lambda: Logrotate("app-logs", "/var/log/a/a.log", frequency="yearly"),  # type: ignore[arg-type]
            "frequency",
        ),
        (lambda: Logrotate("app-logs", "/var/log/a/a.log", rotate=-1), "non-negative"),
        (lambda: Logrotate("app-logs", "/var/log/a/a.log", rotate=True), "non-negative"),
        (lambda: Logrotate("app-logs", "/var/log/a/a.log", maxsize="0G"), "logrotate size"),
        (lambda: Logrotate("app-logs", "/var/log/a/a.log", size="2T"), "logrotate size"),
        (
            lambda: Logrotate(
                "app-logs",
                "/var/log/a/a.log",
                compress="yes",  # type: ignore[arg-type]
            ),
            "True or False",
        ),
        (
            lambda: Logrotate("app-logs", "/var/log/a/a.log", compress=False, delaycompress=True),
            "requires compress=True",
        ),
        (
            lambda: Logrotate(
                "app-logs",
                "/var/log/a/a.log",
                copytruncate=True,
                create="0640 app app",
            ),
            "cannot be combined",
        ),
        (lambda: Logrotate("app-logs", "/var/log/a/a.log", create="bad"), "create spec"),
        (
            lambda: Logrotate("app-logs", "/var/log/a/a.log", timer="1h"),  # type: ignore[arg-type]
            "Every",
        ),
        (
            lambda: Logrotate("app-logs", "/var/log/a/a.log", groups="app"),
            "groups= must be a list",
        ),
        (
            lambda: Logrotate("app-logs", "/var/log/a/a.log", write_paths="/var/log"),
            "write_paths= must be a list",
        ),
        (
            lambda: Logrotate("app-logs", "/var/log/a/a.log", write_paths=["relative/path"]),
            "absolute path",
        ),
        (
            lambda: Logrotate("app-logs", "/var/log/a/a.log", rotte=5),  # type: ignore[call-arg]
            "takes no keyword rotte=",
        ),
    ],
)
def test_logrotate_component_validation(call: object, match: str) -> None:
    assert callable(call)
    with pytest.raises(ValidationError, match=match):
        call()
