"""``SshAccess(login=Login(...))``: a non-root login into static ``logincli`` or a shell, keys
baked, delivered or the owner's, its commands argparse-like (``Command``, ``CommandParam``,
a ``ParamType``) and offered by firewall mode and by build, measured JSON manifests
(``/etc/tundravm/cli/<name>.json``), privileged execution through ``ops-exec``
(``/etc/tundravm/ops.json``, ``/run/tundravm/ops.sock``, zero ``sudo``), Dropbear hardening,
what ``show`` says of it, its probe rows and its lint."""

from __future__ import annotations

import json
import os
import pwd
import re
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from tests.helpers import REPO_ROOT
from tundravm import Image, Profile, Service
from tundravm._describe import declared, declared_sections, render_sections
from tundravm.components.access import (
    Command,
    CommandParam,
    Login,
    ParamType,
    SshAccess,
)
from tundravm.components.network import Mode, Network
from tundravm.declarative import _login
from tundravm.declarative.utils import (
    DROPBEAR_UNIT,
    LOGIN_CLI,
    LOGIN_CLI_DIR,
    OPS_EXEC,
    OPS_GROUP,
    OPS_SOCKET,
    OPS_UNIT,
)
from tundravm.errors import ValidationError
from tundravm.ports import TCP
from tundravm.secrets import Secret
from tundravm.storage import OperatorKey, Volume
from tundravm.testing import plan

pytestmark = pytest.mark.usefixtures("isolated_cwd")

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl me@host"
STATUS = {"status": Command(runs=["/usr/bin/systemctl", "status", "app"])}
DROPBEAR = f"/usr/lib/systemd/system/{DROPBEAR_UNIT}"
OPS_SERVICE = f"/usr/lib/systemd/system/{OPS_UNIT}"
MANIFEST = "/etc/tundravm/cli/tenant.json"
NO_FWD = "no-port-forwarding,no-agent-forwarding,no-X11-forwarding"
DATA = Volume("data", unlock=OperatorKey())
MODES = Network(modes={"production": Mode(), "maintenance": Mode(ingress=[TCP(22)])})
LINES = CommandParam("--lines", type=int, min=1, max=1000, default=100, help="lines")
FOLLOW = CommandParam("--follow", type=bool)
MODE = CommandParam("mode", choices=["a", "b"])


@dataclass(frozen=True)
class Hex(ParamType):
    digits: int

    def usage(self) -> str:
        return f"{self.digits} hex digits"

    def check(self) -> str:
        return f'Match(value, "{self.pattern()}")'

    def pattern(self) -> str:
        return f"^[0-9a-f]{{{self.digits}}}$"


@dataclass(frozen=True)
class Pattern(ParamType):
    regex: str

    def usage(self) -> str:
        return self.regex

    def check(self) -> str:
        return f"Match(value, {json.dumps(self.regex)})"

    def pattern(self) -> str:
        return self.regex


@dataclass(frozen=True)
class Unbounded(ParamType):
    def usage(self) -> str:
        return "anything"

    def check(self) -> str:
        return "nil"

    def pattern(self) -> None:
        return None


def _image(*logins: Login, from_delivery: bool = False, firewall: Network = MODES) -> Image:
    return Image(
        "x",
        services=[Service("app", ["/usr/bin/app"], state=DATA.directory("app"))],
        components=[SshAccess(login=list(logins), from_delivery=from_delivery)],
        network=firewall,
        profiles={"dev": Profile(production=False), "staging": Profile()},
    )


def _postinst(planned: object) -> str:
    entries = planned.tree.entries  # type: ignore[attr-defined]
    return "".join((e.content or b"").decode() for e in entries if "mkosi.postinst.d" in e.path)


@pytest.mark.parametrize(
    ("login", "files", "absent", "shell", "home", "has_ops"),
    [
        (
            Login("tenant", keys=[KEY], commands=STATUS),
            {
                "/etc/tundravm/ssh/tenant/.ssh/authorized_keys": (
                    f'restrict,command="{LOGIN_CLI}" {KEY}\n'
                ),
            },
            [OPS_SERVICE],
            LOGIN_CLI,
            "/etc/tundravm/ssh/tenant",
            False,
        ),
        (
            Login("tenant", keys=[KEY], shell="/usr/bin/menu", home=True),
            {
                "/home/tenant/.ssh/authorized_keys": f"{NO_FWD} {KEY}\n",
            },
            [MANIFEST, OPS_SERVICE],
            "/usr/bin/menu",
            "/home/tenant",
            False,
        ),
        (
            Login(
                "tenant",
                owner=True,
                commands={"web": Command(runs=["/usr/bin/systemctl", "restart"], sudo=True)},
            ),
            {},
            ["/etc/tundravm/ssh/tenant/.ssh/authorized_keys"],
            LOGIN_CLI,
            "/etc/tundravm/ssh/tenant",
            True,
        ),
    ],
)
def test_a_login_lowers_to_its_account_keys_program_and_rules(
    login: Login,
    files: dict[str, str],
    absent: list[str],
    shell: str,
    home: str,
    has_ops: bool,
) -> None:
    planned = plan(_image(login), "production")
    for path, text in files.items():
        assert text in planned.file(path).text, path
    for path in absent:
        assert path not in planned.files, path
    assert "/etc/tundravm/ops.json" not in planned.files
    user = planned.users["tenant"]
    assert (user.shell, user.home) == (shell, home)
    assert user.groups == ((OPS_GROUP,) if has_ops else ())
    assert "dropbear-bin" in planned.packages
    assert "openssh-server" not in planned.packages
    assert "sudo" not in planned.packages
    assert "systemd-user-sessions.service" in _postinst(planned)
    dropbear = planned.file(DROPBEAR).text
    assert "NoNewPrivileges=yes\n" in dropbear
    assert "RestrictSUIDSGID=yes\n" in dropbear
    assert ("logincli" in planned.builds) == (login.commands is not None)
    assert ("ops-exec" in planned.builds) == has_ops
    if login.commands is not None:
        manifest = json.loads(planned.file(MANIFEST).text)
        assert manifest["login"] == "tenant"
        assert "ops_socket" not in manifest
    if has_ops:
        assert OPS_UNIT in dropbear
        ops_unit = planned.file(OPS_SERVICE).text
        assert f"{OPS_EXEC} --dir {LOGIN_CLI_DIR} --socket {OPS_SOCKET}" in ops_unit


@pytest.mark.parametrize(
    ("login", "from_delivery", "ssh", "refuses_root"),
    [
        (
            Login("tenant", owner=True, commands=STATUS),
            False,
            'ssh:\n  login: "tenant"\n'
            '  authorized_keys: "/etc/tundravm/ssh/tenant/.ssh/authorized_keys"\n'
            f'  command: "{LOGIN_CLI}"\n',
            True,
        ),
        (Login("tenant", keys=[KEY], commands=STATUS), False, None, True),
        (Login("tenant", keys=[KEY], commands=STATUS), True, 'ssh:\n  dir: "/root/.ssh"\n', False),
    ],
)
def test_the_owners_key_goes_to_the_owner_login_and_root_takes_none_without_asking(
    login: Login, from_delivery: bool, ssh: str | None, refuses_root: bool
) -> None:
    planned = plan(_image(login, from_delivery=from_delivery), "production")
    config = planned.file("/etc/tdx/secrets.yaml").text
    assert (ssh in config) if ssh else ("ssh:" not in config)
    dropbear = planned.file(DROPBEAR).text
    assert (" -w\n" in dropbear or " -w " in dropbear) is refuses_root
    if login.owner:
        assert "-/etc/tundravm/ssh" in planned.unit("tundravm-endpoint.service").text


@pytest.mark.parametrize(
    ("command", "expected_runs", "expected_modes"),
    [
        (Command(runs=["/usr/bin/toggle"], sudo=True), ["/usr/bin/toggle"], []),
        (
            Command(runs=["/usr/bin/x", "*"], sudo=True),
            ["/usr/bin/x", "*"],
            [],
        ),
        (
            Command(params=[LINES], runs=["/usr/bin/x", "--n={{lines}}"], sudo=True),
            ["/usr/bin/x", {"parts": [{"lit": "--n="}, {"param": "lines"}]}],
            [],
        ),
        (
            Command(params=[LINES], runs=["/usr/bin/x", "{{lines}}", "{{lines}}"], sudo=True),
            ["/usr/bin/x", {"parts": [{"param": "lines"}]}, {"parts": [{"param": "lines"}]}],
            [],
        ),
        (
            Command(
                params=[FOLLOW, MODE],
                runs=["/usr/bin/x", "{{mode}}", "{{#follow}}-f{{/follow}}", "--to={{mode}}"],
                sudo=True,
            ),
            [
                "/usr/bin/x",
                {"parts": [{"param": "mode"}]},
                {"flag": "follow", "word": "-f"},
                {"parts": [{"lit": "--to="}, {"param": "mode"}]},
            ],
            [],
        ),
        (
            Command(
                params=[CommandParam("digest", type=Hex(64))],
                runs=["/usr/bin/x", "{{digest}}"],
                sudo=True,
            ),
            ["/usr/bin/x", {"parts": [{"param": "digest"}]}],
            [],
        ),
        (
            Command(runs=["/usr/bin/x"], modes=["maintenance"], sudo=True),
            ["/usr/bin/x"],
            ["maintenance"],
        ),
        (Command(runs=["/usr/bin/x"]), None, []),
    ],
)
def test_a_root_command_lowers_to_the_ops_allowlist(
    command: Command, expected_runs: list[object] | None, expected_modes: list[str]
) -> None:
    login = Login("tenant", keys=[KEY], commands={"run": command, **STATUS})
    assert login.has_root_commands is (expected_runs is not None)
    manifest = json.loads(login.manifest())
    root_cmds = [c for c in manifest["commands"] if c.get("root")]
    if expected_runs is None:
        assert root_cmds == []
        return
    [spec] = root_cmds
    assert spec["name"] == "run"
    assert spec["root"] is True
    assert spec["runs"] == expected_runs
    assert spec.get("modes", []) == expected_modes


@pytest.mark.parametrize(
    ("words", "params", "spec_words", "shown"),
    [
        (["/x", "lit"], [], ["/x", "lit"], "/x lit"),
        (["/x", "{{mode}}"], [MODE], ["/x", {"parts": [{"param": "mode"}]}], "/x <mode>"),
        (
            ["/x", "--n={{lines}}"],
            [LINES],
            ["/x", {"parts": [{"lit": "--n="}, {"param": "lines"}]}],
            "/x --n=<lines>",
        ),
        (
            ["/x", "{{#follow}}-f{{/follow}}"],
            [FOLLOW],
            ["/x", {"flag": "follow", "word": "-f"}],
            "/x [-f]",
        ),
    ],
)
def test_each_template_form_is_a_word_of_the_manifest(
    words: list[str],
    params: list[CommandParam],
    spec_words: list[object],
    shown: str,
) -> None:
    command = Command(params=params, runs=words)
    manifest = json.loads(Login("tenant", keys=[KEY], commands={"run": command}).manifest())
    assert manifest["commands"][0]["runs"] == spec_words
    assert command.shown() == shown


@dataclass(frozen=True)
class Checked(ParamType):
    check_text: str

    def usage(self) -> str:
        return "a value"

    def check(self) -> str:
        return self.check_text

    def pattern(self) -> None:
        return None


@pytest.mark.parametrize(
    ("check", "expected"),
    [
        ('Match(value, "^[0-9a-f]{64}$")', {"kind": "pattern", "pattern": "^[0-9a-f]{64}$"}),
        ("Int(value, 1, 100)", {"kind": "int", "min": 1, "max": 100}),
        ('OneOf(value, "a", "say \\"hi\\"")', {"kind": "choices", "choices": ["a", 'say "hi"']}),
        ("nil", None),
        (
            'Match(value, "^a$") }}; func init() { panic("x") }; var _ = func() error { return nil',
            None,
        ),
        ('Match(value, "a\nb")', None),
        ("Match(value, `^a$`)", None),
        ('os.RemoveAll("/")', None),
    ],
)
def test_a_params_check_is_one_runtime_call_on_literals(
    check: str, expected: dict[str, Any] | None
) -> None:
    command = Command(params=[CommandParam("v", type=Checked(check))], runs=["/x", "{{v}}"])
    login = Login("tenant", keys=[KEY], commands={"run": command})
    if expected is not None:
        manifest = json.loads(login.manifest())
        param = manifest["commands"][0]["params"][0]
        for key, value in expected.items():
            assert param[key] == value
    else:
        with pytest.raises(ValidationError, match="not one call"):
            login.manifest()


def test_the_static_binaries_are_shared_across_logins() -> None:
    first = Login(
        "tenant",
        owner=True,
        commands={
            **STATUS,
            "toggle": Command(runs=["/usr/bin/mode-switch", "to", "production"], sudo=True),
            "shell": Command(runs=["/bin/sh"], dev=True),
        },
    )
    second = Login("viewer", keys=[KEY], commands=STATUS)
    planned = plan(_image(first, second), "production")
    tree_paths = {e.path for e in planned.tree.entries}
    assert not any("tundravm-cli" in p for p in tree_paths)
    assert [step.destination for step in planned.builds["logincli"].install] == [LOGIN_CLI]
    assert [step.destination for step in planned.builds["ops-exec"].install] == [OPS_EXEC]
    assert "/etc/tundravm/cli/tenant.json" in planned.files
    assert "/etc/tundravm/cli/viewer.json" in planned.files
    assert "shell" not in json.dumps(json.loads(planned.file("/etc/tundravm/cli/tenant.json").text))
    dev_manifest = json.loads(
        plan(_image(first, second), "dev").file("/etc/tundravm/cli/tenant.json").text
    )
    assert "shell" in [c["name"] for c in dev_manifest["commands"]]


def test_static_logincli_and_ops_exec_compile_and_run_end_to_end(tmp_path: Path) -> None:
    go = shutil.which("go")
    if go is None:
        pytest.skip("no go on PATH to build logincli and ops-exec")
    me = pwd.getpwuid(os.geteuid()).pw_name
    if me == "root" or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", me):
        pytest.skip(f"current user {me!r} is not a valid Login account name")

    cli_bin = tmp_path / "logincli"
    prod_cli_bin = tmp_path / "logincli-prod"
    ops_bin = tmp_path / "ops-exec"
    for target, extra, pkg in (
        (cli_bin, ("-tags", "testcli"), "./cmd/logincli"),
        (prod_cli_bin, (), "./cmd/logincli"),
        (ops_bin, (), "./cmd/ops-exec"),
    ):
        done = subprocess.run(
            [go, "build", "-C", str(REPO_ROOT / "tools"), *extra, "-o", str(target), pkg],
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, f"go build {pkg}: {done.stdout}{done.stderr}"

    sock = tmp_path / "ops.sock"
    events = tmp_path / "events"
    events.write_text("tundravm:mode:production:1\n", encoding="utf-8")

    login = Login(
        me,
        keys=[KEY],
        help="operate the service",
        commands={
            "logs": Command(
                params=[LINES, FOLLOW],
                runs=[
                    "/bin/echo",
                    "--lines",
                    "{{lines}}",
                    "{{#follow}}-f{{/follow}}",
                    "/var/log/app.log",
                ],
                help="show logs",
            ),
            "hash": Command(params=[CommandParam("id", type=Hex(8))], runs=["/bin/echo", "{{id}}"]),
            "elevated": Command(
                params=[MODE],
                runs=["/bin/echo", "root-ran", "{{mode}}"],
                sudo=True,
                modes=["maintenance"],
                help="privileged echo",
            ),
            "shell": Command(runs=["/usr/bin/bash"], dev=True, help="a shell"),
        },
    )

    prod_dir = tmp_path / "prod-cli"
    dev_dir = tmp_path / "dev-cli"
    prod_dir.mkdir()
    dev_dir.mkdir()
    (prod_dir / f"{me}.json").write_text(
        _login.manifest(me, login.help, login.entries, ops_socket=str(sock)), encoding="utf-8"
    )
    dev_login = login.development()
    (dev_dir / f"{me}.json").write_text(
        _login.manifest(me, dev_login.help, dev_login.entries, ops_socket=str(sock)),
        encoding="utf-8",
    )

    # 1. Production logincli binary ignores TUNDRAVM_CLI_DIR env override (fixed paths only).
    prod_env = {
        **os.environ,
        "TUNDRAVM_CLI_DIR": str(prod_dir),
        "TUNDRAVM_EVENTS_PATH": str(events),
        "SSH_ORIGINAL_COMMAND": "",
    }
    prod_locked = subprocess.run([str(prod_cli_bin)], env=prod_env, capture_output=True, text=True)
    assert prod_locked.returncode == 2
    assert "/etc/tundravm/cli/" in prod_locked.stderr

    # 2. Listing & --help on production vs dev manifests (including Dropbear -c form).
    dev_env = {**prod_env, "TUNDRAVM_CLI_DIR": str(dev_dir)}
    prod_list = subprocess.run([str(cli_bin)], env=prod_env, capture_output=True, text=True)
    dev_list = subprocess.run([str(cli_bin)], env=dev_env, capture_output=True, text=True)
    assert prod_list.returncode == 0 and dev_list.returncode == 0
    assert f"{me}: operate the service" in prod_list.stdout
    assert "shell" not in prod_list.stdout
    assert "shell" in dev_list.stdout

    dropbear_env = {k: v for k, v in prod_env.items() if k != "SSH_ORIGINAL_COMMAND"}
    help_run = subprocess.run(
        [str(cli_bin), "-c", "logs --help"],
        env=dropbear_env,
        capture_output=True,
        text=True,
    )
    assert help_run.returncode == 0
    assert "runs: /bin/echo --lines <lines> [-f] /var/log/app.log" in help_run.stdout

    # 3. Live ops-exec over binary Unix socket reading the exact same prod_dir manifest.
    server = subprocess.Popen(
        [str(ops_bin), "--dir", str(prod_dir), "--socket", str(sock), "--events", str(events)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.02)
        assert sock.exists(), "ops-exec did not create socket"

        # Refused in production mode (both client and server enforce mode gate).
        denied = subprocess.run(
            [str(cli_bin)],
            env={**prod_env, "SSH_ORIGINAL_COMMAND": "elevated a"},
            capture_output=True,
            text=True,
        )
        assert denied.returncode == 1
        assert "maintenance only" in denied.stderr

        # Switch to maintenance mode -> succeeds via ops-exec socket.
        events.write_text(
            "tundravm:mode:production:1\ntundravm:mode:maintenance:2\n", encoding="utf-8"
        )
        allowed = subprocess.run(
            [str(cli_bin)],
            env={**prod_env, "SSH_ORIGINAL_COMMAND": "elevated b"},
            capture_output=True,
            text=True,
        )
        assert allowed.returncode == 0, allowed.stderr
        assert allowed.stdout.strip() == "root-ran b"
    finally:
        server.terminate()
        server.wait(timeout=5)


@pytest.mark.parametrize(
    ("modes", "firewall", "found"),
    [
        (["maintenance"], MODES, None),
        (["debug"], MODES, "offered in debug, which the image's Firewall does not declare"),
        (["maintenance"], Network(), "(it has no modes)"),
    ],
)
def test_a_command_names_only_modes_the_firewall_declares(
    modes: list[str], firewall: Network, found: str | None
) -> None:
    command = Command(runs=["/x"], modes=modes, sudo=True)
    login = Login("tenant", owner=True, commands={**STATUS, "x": command})
    messages = [
        d.message
        for d in plan(_image(login, firewall=firewall), "production").lint()
        if d.code == "login-mode-undeclared"
    ]
    assert [str(found) in message for message in messages] == ([] if found is None else [True])


@pytest.mark.parametrize(
    ("profile", "has_ops", "terminal"),
    [
        ("production", False, False),
        ("staging", False, False),
        ("dev", True, True),
    ],
)
def test_a_dev_command_exists_in_development_builds_only(
    profile: str, has_ops: bool, terminal: bool
) -> None:
    login = Login(
        "tenant",
        owner=True,
        commands={
            **STATUS,
            "shell": Command(runs=["/usr/bin/bash"], dev=True),
            "debug": Command(runs=["/usr/bin/debug"], dev=True, sudo=True),
        },
    )
    baked = Login(
        "guest", keys=[KEY], commands={**STATUS, "sh": Command(runs=["/bin/sh"], dev=True)}
    )
    planned = plan(_image(login, baked), profile)
    guest_keys = planned.file("/etc/tundravm/ssh/guest/.ssh/authorized_keys").text
    expected_prefix = (
        f'{NO_FWD},command="{LOGIN_CLI}" ' if terminal else f'restrict,command="{LOGIN_CLI}" '
    )
    assert guest_keys.startswith(expected_prefix)
    assert ("  pty: true\n" in planned.file("/etc/tdx/secrets.yaml").text) == terminal
    assert "sudo" not in planned.packages
    manifest = json.loads(planned.file(MANIFEST).text)
    names = [cmd["name"] for cmd in manifest["commands"]]
    assert ("debug" in names and "shell" in names) is has_ops
    if not has_ops:
        assert OPS_SERVICE not in planned.files
        assert [c["name"] for c in manifest["commands"] if c.get("root")] == []
    else:
        assert [c["name"] for c in manifest["commands"] if c.get("root")] == ["debug"]
        assert OPS_SERVICE in planned.files


def test_a_dev_command_needs_a_development_profile() -> None:
    shell = Command(runs=["/bin/sh"], dev=True)
    login = Login("tenant", owner=True, commands={**STATUS, "shell": shell})
    image = Image(
        "x",
        services=[Service("app", ["/usr/bin/app"], state=DATA.directory("app"))],
        components=[SshAccess(login=login)],
    )
    with pytest.raises(ValidationError, match="no development profile"):
        plan(image, "production").files  # noqa: B018


def test_show_prints_each_logins_listing_and_what_each_command_runs() -> None:
    login = Login(
        "tenant",
        owner=True,
        help="run the app",
        commands={
            "logs": Command(
                params=[LINES, FOLLOW],
                runs=["/usr/bin/tail", "-n", "{{lines}}", "{{#follow}}-f{{/follow}}", "/a.log"],
                sudo=True,
                help="the app's log",
            ),
            "shell": Command(runs=["/usr/bin/bash"], dev=True, help="a shell"),
            "toggle": MODES.commands.switch,
            "debug": Command(runs=["/usr/bin/debug"], modes=["maintenance"], sudo=True),
        },
    )
    report = declared(_image(login), ["production", "dev", "staging"], {"firewall": MODES})
    shown = render_sections(declared_sections(report))
    assert '"toggle": firewall.commands.switch' in shown
    assert shown.split("Logins (1):\n")[1] == (
        f"  tenant  the owner's key, {LOGIN_CLI}\n"
        "    tenant: run the app\n"
        "    ssh tenant@HOST COMMAND\n"
        "      debug                        (as root, maintenance only)\n"
        "      logs [--lines N] [--follow]  the app's log (as root)\n"
        "      shell                        a shell (profiles dev)\n"
        "      toggle <mode>                switch the firewall mode (as root)\n"
        "    debug   runs: /usr/bin/debug (as root)\n"
        "    logs    runs: /usr/bin/tail -n <lines> [-f] /a.log (as root)\n"
        "    shell   runs: /usr/bin/bash\n"
        "    toggle  runs: /usr/bin/mode-switch to <mode> (as root)"
    )
    rows: Any = report["logins"]
    assert rows[0]["commands"][1] == {
        "name": "logs",
        "help": "the app's log",
        "params": [
            {
                "name": "lines",
                "option": "--lines",
                "type": "int",
                "usage": "1-1000",
                "default": "100",
                "help": "lines",
            },
            {
                "name": "follow",
                "option": "--follow",
                "type": "bool",
                "usage": "",
                "default": None,
                "help": None,
            },
        ],
        "runs": ["/usr/bin/tail", "-n", "{{lines}}", "{{#follow}}-f{{/follow}}", "/a.log"],
        "sudo": True,
        "modes": [],
        "profiles": ["production", "dev", "staging"],
        "usage": "logs [--lines N] [--follow]",
        "shown": "/usr/bin/tail -n <lines> [-f] /a.log (as root)",
    }


def test_the_dev_probe_checks_each_login_its_program_and_root() -> None:
    logs = Command(params=[LINES], runs=["/bin/x", "{{lines}}"], sudo=True)
    login = Login("tenant", owner=True, commands={"logs": logs})
    probe = plan(_image(login), "dev").file("/usr/lib/tundravm/probe").text
    assert (
        f"probe_login tenant '{LOGIN_CLI}' '/etc/tundravm/ssh/tenant/.ssh/authorized_keys' '-'\n"
        in probe
    )
    assert (
        f"probe_menu tenant {LOGIN_CLI} {MANIFEST} {OPS_SOCKET} 'logs --lines 1001' logs\n" in probe
    )
    assert "check=ssh:root\nprobe_no_root\n" in probe


@pytest.mark.parametrize(
    ("shell", "production", "found"),
    [(True, True, True), (False, True, False), (True, False, False)],
)
def test_a_production_shell_login_warns(shell: bool, production: bool, found: bool) -> None:
    login = (
        Login("tenant", keys=[KEY], shell="/bin/bash")
        if shell
        else Login("tenant", keys=[KEY], commands=STATUS)
    )
    codes = {d.code for d in plan(_image(login), "production" if production else "dev").lint()}
    assert ("ssh-login-shell" in codes) is found


@pytest.mark.parametrize(
    ("make", "message"),
    [
        (lambda: Login("root", keys=[KEY], commands=STATUS), "root is not a login"),
        (lambda: Login("Tenant", keys=[KEY], commands=STATUS), "not an account name"),
        (lambda: Login("tenant", commands=STATUS), "no key to accept"),
        (lambda: Login("tenant", keys=KEY, commands=STATUS), "takes a list"),
        (lambda: Login("tenant", keys=["nope"], commands=STATUS), "not one OpenSSH"),
        (lambda: Login("tenant", owner=True, keys=[KEY], commands=STATUS), "names others"),
        (lambda: Login("tenant", owner=True, keys=Secret("k"), commands=STATUS), "names another"),
        (lambda: Login("tenant", keys=[KEY]), "runs nothing"),
        (lambda: Login("tenant", keys=[KEY], shell="/bin/sh", commands=STATUS), "both"),
        (lambda: Login("tenant", keys=[KEY], shell="/bin/sh -r"), "not one absolute path"),
        (
            lambda: Login("t", keys=[KEY], commands={"x": ["/bin/x", "a"]}),  # type: ignore[dict-item]
            r'Command\(runs=\["/bin/x", "a"\]\) runs it as the login',
        ),
        (lambda: Login("t", keys=[KEY], commands={"X": STATUS["status"]}), "not a command word"),
        (lambda: Login("t", keys=[KEY], commands={"help": STATUS["status"]}), "program's own"),
        (
            lambda: Login("t", keys=[KEY], commands={"x": Command(runs=["/x"], dev=True)}),
            "empty program",
        ),
        (
            lambda: Command("/usr/bin/x", "reboot", sudo=True),  # type: ignore[arg-type]
            r'Command\(runs=\["/usr/bin/x", "reboot"\], sudo=True\)',
        ),
        (lambda: Command(), "runs nothing"),
        (lambda: Command(runs=[]), "runs= is empty"),
        (lambda: Command(runs=["x"]), "not the program's absolute path"),
        (lambda: Command(params=[MODE], runs=["{{mode}}"]), "not the program's absolute path"),
        (lambda: Command(runs=["/x", "a b"]), "never split"),
        (lambda: Command(params=[MODE], runs=["/x"]), "login-param-unused"),
        (lambda: Command(runs=["/x", "{{mode}}"]), "login-param-unknown"),
        (lambda: Command(params=[MODE, MODE], runs=["/x", "{{mode}}"]), "twice"),
        (lambda: Command(params=[FOLLOW], runs=["/x", "{{follow}}"]), "is a flag"),
        (lambda: Command(params=[MODE], runs=["/x", "{{#mode}}-m{{/mode}}"]), "no flag"),
        (lambda: Command(params=[FOLLOW], runs=["/x", "-{{#follow}}f{{/follow}}"]), "flag's word"),
        (lambda: Command(runs=["/x", "a}}"]), "brace"),
        (lambda: Command(runs=["/x"], modes="maintenance"), "not a list"),
        (lambda: Command(runs=["/x"], modes=["tdx"]), "security mode"),
        (lambda: Command(runs=["/x"], modes=["Maint"]), "not a firewall mode"),
        *(
            (
                lambda pattern=pattern: Command(
                    params=[CommandParam("v", type=Pattern(pattern))],
                    runs=["/x", "{{v}}"],
                    sudo=True,
                ),
                "of one word",
            )
            for pattern in ("[0-9]+", "^[0-9]+", "^a$|^b$", "^a.+$", "^a[^/]+$", "^a\tb$", "^é$")
        ),
        (
            lambda: Command(
                params=[CommandParam("--v", type=Unbounded(), default="a")],
                runs=["/x", "{{v}}"],
                sudo=True,
            ),
            "has no pattern",
        ),
        *(
            (lambda kind=kind: CommandParam("v", type=kind), "login-param-option-like")
            for kind in (
                Pattern("^[-0-9a-f]+$"),
                Pattern("^.*$"),
                Pattern("^a|-b$"),
                Checked('Match(value, "[0-9-]+")'),
            )
        ),
        (lambda: CommandParam("n", type=int), "takes min= and max="),
        (lambda: CommandParam("n", type=int, min=9, max=1), "min first"),
        (lambda: CommandParam("n"), "takes choices="),
        (lambda: CommandParam("n", choices=["-f"]), "offer '-f'"),
        (lambda: CommandParam("n", choices=["a", "a"]), "a value twice"),
        (lambda: CommandParam("n", choices=["a", "help"]), "'help', the program's own help"),
        (lambda: CommandParam("n", choices=["-h"]), "offer '-h'"),
        (lambda: CommandParam("f", type=bool), "is an option"),
        (lambda: CommandParam("--f", type=bool, default=True), "has no default"),
        (lambda: CommandParam("n", choices=["a"], default="a"), "is required"),
        (lambda: CommandParam("--n", choices=["a"]), "needs default="),
        (lambda: CommandParam("--n", type=int, min=1, max=9, default=10), "from 1 to 9"),
        (lambda: CommandParam("--help", type=bool), "program's own help"),
        (lambda: CommandParam("-h", type=bool), "program's own help"),
        (lambda: CommandParam("-n", type=bool), "neither a positional"),
        (lambda: CommandParam("n", type=float), "not int, str, bool"),
        (lambda: SshAccess(login=["tenant"]), "takes a Login"),  # type: ignore[list-item]
        (
            lambda: SshAccess(
                login=[
                    Login("a", owner=True, commands=STATUS),
                    Login("b", owner=True, commands=STATUS),
                ]
            ).compose(),
            "a and b both say owner=True",
        ),
        (
            lambda: SshAccess(
                login=[Login("a", owner=True, commands=STATUS)], from_delivery=True
            ).compose(),
            "gives it to root",
        ),
    ],
)
def test_a_bad_login_is_refused(make: object, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        result = make()  # type: ignore[operator]
        list(result) if not isinstance(result, (Login, Command, CommandParam, SshAccess)) else None


def test_an_owner_login_needs_the_attested_endpoint() -> None:
    image = Image(
        "x",
        services=[Service("app", ["/usr/bin/app"])],
        components=[SshAccess(login=Login("tenant", owner=True, commands=STATUS))],
    )
    with pytest.raises(ValidationError, match="runs no attested endpoint"):
        plan(image, "production").files  # noqa: B018
