"""CLI UX bundle: TTY styling, grouped help, per-action help, run/deploy list,
single-instance auto-selection, ssh `-- --help` pass-through, concise show, and clean."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest

from tests.cli.conftest import Cli
from tests.cli.test_ssh import _instance as make_ssh_instance
from tundravm import _style, clean, instances
from tundravm.builds import Build
from tundravm.cli import EXIT_ERROR, EXIT_OK, build_parser, doctor, report_error
from tundravm.errors import ValidationError


class _Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


def test_style_respects_tty_no_color_and_force_color(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.delenv("TUNDRAVM_COLOR", raising=False)
    monkeypatch.delenv("TERM", raising=False)

    assert not _style.enabled(io.StringIO())
    assert _style.enabled(_Tty())

    monkeypatch.setenv("NO_COLOR", "1")
    assert not _style.enabled(_Tty())

    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert _style.enabled(io.StringIO())


def test_report_error_and_doctor_style_only_on_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    monkeypatch.delenv("TUNDRAVM_COLOR", raising=False)
    monkeypatch.delenv("TERM", raising=False)

    plain = io.StringIO()
    tty = _Tty()
    err = ValidationError("bad input", hint="fix it")
    report_error(err, stream=plain)
    report_error(err, stream=tty)
    assert "\x1b[" not in plain.getvalue()
    assert "\x1b[" in tty.getvalue()
    assert "bad input" in tty.getvalue() and "fix it" in tty.getvalue()

    from tests.cli.test_doctor import LINUX_FILES, _host

    host, _ = _host(files=LINUX_FILES)
    doc_plain = io.StringIO()
    doc_tty = _Tty()
    assert doctor(doc_plain, host=host) == EXIT_OK
    assert doctor(doc_tty, host=host) == EXIT_OK
    assert "\x1b[" not in doc_plain.getvalue()
    assert "\x1b[" in doc_tty.getvalue()
    assert "Build" in doc_tty.getvalue() and "Verify" in doc_tty.getvalue()


def test_top_level_help_groups_commands_and_mentions_completion() -> None:
    help_text = build_parser().format_help()
    for heading in ("Author:", "Build:", "Run & Deploy:", "Trust & Host:"):
        assert heading in help_text
    assert "python -m tundravm.completion" in help_text


def test_per_action_help_for_run_and_deploy(cli: Cli, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli("run", "status", "--help")
    assert exc.value.code == EXIT_OK
    out = capsys.readouterr().out
    assert "usage: tundravm run status [INSTANCE]" in out
    assert "tundravm run switch" not in out

    with pytest.raises(SystemExit) as exc2:
        cli("deploy", "upgrade", "--help")
    assert exc2.value.code == EXIT_OK
    out2 = capsys.readouterr().out
    assert "usage: tundravm deploy upgrade INSTANCE" in out2


def test_run_list_and_single_instance_auto_select(
    built: Build, cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = Path(".tundravm/instances")
    inst = instances.create(root, built, kind="run", platform="qemu", mode="simulated")
    inst.data.update({"state": "stopped", "ports": {"22": 2222, "8080": 18080}})
    inst.save()
    (inst.path / instances.CONSOLE).write_text("boot ok\n", encoding="utf-8")

    listed = cli("run", "list")
    assert listed.code == EXIT_OK
    assert inst.id in listed.out and ":22->2222" in listed.out

    listed_json = json.loads(cli("run", "list", "--json").out)
    assert [row["id"] for row in listed_json["instances"]] == [inst.id]

    # Single instance is auto-selected when INSTANCE is omitted.
    status = cli("run", "status")
    assert status.code == EXIT_OK, status.err
    assert f"using {inst.id}" in status.err
    assert inst.id in status.out

    logs = cli("run", "logs")
    assert logs.code == EXIT_OK and "boot ok" in logs.out

    # With two stopped instances, omitting INSTANCE refuses cleanly and lists both.
    second = instances.create(root, built, kind="run", platform="qemu", mode="simulated")
    second.data["state"] = "stopped"
    second.save()
    ambiguous = cli("run", "status")
    assert ambiguous.code == EXIT_ERROR
    assert inst.id in ambiguous.err and second.id in ambiguous.err

    # Unknown instance suggests closest match.
    typo = cli("run", "status", inst.id[:-1] + "9")
    assert typo.code == EXIT_ERROR
    assert "Did you mean" in typo.err and f"Instances: {inst.id}, {second.id}." in typo.err


def test_ssh_passes_help_through_and_auto_selects_single_instance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cli: Cli, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO())
    found = make_ssh_instance(tmp_path)

    # `-- --help` reaches the remote command rather than printing tundravm's own help.
    dash_help = cli("ssh", found.id, "--print", "--", "--help")
    assert dash_help.code == EXIT_OK, dash_help.err
    assert dash_help.out.strip().endswith("--help")

    # `logs --help` also passes `--help` to the remote command.
    cmd_help = cli("ssh", found.id, "--print", "logs", "--help")
    assert cmd_help.code == EXIT_OK, cmd_help.err
    assert cmd_help.out.strip().endswith("logs --help")

    # Omitting INSTANCE auto-selects the single active instance.
    auto = cli("ssh", "--print")
    assert auto.code == EXIT_OK, auto.err
    assert f"using {found.id}" in auto.err
    assert "searcher@203.0.113.7" in auto.out

    # `tundravm ssh --help` still prints tundravm's own ssh help.
    with pytest.raises(SystemExit) as exc:
        cli("ssh", "--help")
    assert exc.value.code == EXIT_OK
    help_out = capsys.readouterr().out
    assert "--print" in help_out and "usage: tundravm ssh" in help_out


def test_show_collapses_files_by_default_and_lists_with_flag(project: Path, cli: Cli) -> None:
    concise = cli("show", "demo.py")
    assert concise.code == EXIT_OK
    assert "(pass --files to list)" in concise.out
    assert "/etc/nftables.conf" not in concise.out

    full = cli("show", "demo.py", "--files")
    assert full.code == EXIT_OK
    assert "(pass --files to list)" not in full.out
    assert "/etc/nftables.conf" in full.out


def test_clean_dry_run_and_apply_keep_latest_and_running_instances(
    built: Build, cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Create an older build beside `built` and a workspace `_work` directory.
    prod_dir = built.path.parent
    old_build = prod_dir / "old-build-000"
    old_build.mkdir()
    (old_build / "qemu.raw").write_bytes(b"x" * 4096)
    os.utime(old_build, (1_000_000, 1_000_000))

    from tundravm import builds

    work = prod_dir.parent / builds.WORK
    work.mkdir(exist_ok=True)
    (work / "cache.bin").write_bytes(b"y" * 2048)

    # Create one stopped and one "running" local instance.
    inst_root = Path(".tundravm/instances")
    stopped = instances.create(inst_root, built, kind="run", platform="qemu", mode="simulated")
    stopped.data["state"] = "stopped"
    stopped.save()
    (stopped.path / "disk.img").write_bytes(b"z" * 1024)

    running = instances.create(inst_root, built, kind="run", platform="qemu", mode="simulated")
    running.data["state"] = "running"
    running.save()
    monkeypatch.setattr(instances, "alive", lambda inst: inst.id == running.id)

    dry = cli("clean", "--dry-run")
    assert dry.code == EXIT_OK, dry.err
    assert "would remove" in dry.out
    assert old_build.name in dry.out and stopped.id in dry.out
    assert f"kept running instance(s): {running.id}" in dry.out
    assert old_build.exists() and stopped.path.exists()

    applied = cli("clean")
    assert applied.code == EXIT_OK, applied.err
    assert not old_build.exists()
    assert not stopped.path.exists()
    assert built.path.exists()  # latest kept
    assert running.path.exists()  # running instance spared
    assert work.exists()  # workspaces kept unless --workspaces / --all

    ws_json = json.loads(cli("clean", "--workspaces", "--json").out)
    assert ws_json["schema"] == "tundravm.clean/1"
    assert not work.exists()

    # Cache cleanup uses DEFAULT_CACHE cleanly when tested via plan_clean.
    fake_cache = tmp_path / "tundravm-cache"
    fake_cache.mkdir()
    (fake_cache / "tool.tgz").write_bytes(b"c" * 512)
    plan = clean.plan_clean(
        build_root=Path("build"),
        instances_root=inst_root,
        cache_dir=fake_cache,
        include_instances=False,
        include_builds=False,
        include_cache=True,
    )
    assert plan.total_bytes == 512
    clean.apply_clean(plan)
    assert not fake_cache.exists()


def test_color_flag_controls_ansi_on_show_diff_check_and_doctor(
    project: Path, cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    colored_show = cli("show", "demo.py", "--profile", "production", "--color", "always")
    assert colored_show.code == EXIT_OK
    assert "\x1b[1m" in colored_show.out and "\x1b[36m" in colored_show.out
    assert "\x1b[32min\x1b[0m" in colored_show.out
    yellow_profile = "\x1b[1m\x1b[33mproduction\x1b[0m"
    assert f"\x1b[1mBuilt into \x1b[0m{yellow_profile}\x1b[1m:\x1b[0m" in colored_show.out
    assert f"\n  {yellow_profile} " in colored_show.out  # the Profiles row

    top_color = cli("--color", "always", "check", "demo.py")
    assert top_color.code == EXIT_OK
    assert "\x1b[" in top_color.out

    never = cli("show", "demo.py", "--profile", "production", "--color", "never")
    assert never.code == EXIT_OK and "\x1b[" not in never.out

    # --json never emits ANSI escapes even when --color always is passed.
    as_json = cli("show", "demo.py", "--color", "always", "--json")
    assert as_json.code == EXIT_OK and "\x1b[" not in as_json.out
    assert json.loads(as_json.out)["schema"] == "tundravm.show/1"

    changed = (project / "demo.py").read_text(encoding="utf-8").replace("8080", "9090")
    (project / "next.py").write_text(changed, encoding="utf-8")
    diff = cli("show", "--diff", "demo.py", "next.py", "--color", "always")
    assert diff.code == EXIT_OK
    assert "\x1b[31m- " in diff.out and "\x1b[32m+ " in diff.out
    assert f"\x1b[1mBuilt into \x1b[0m{yellow_profile}\x1b[1m:\x1b[0m" in diff.out

    doc = cli("doctor", "--color", "always")
    assert "\x1b[1mBuild\x1b[0m" in doc.out
    assert "\x1b[1mBuild toolchains\x1b[0m" in doc.out
    assert "\x1b[1mVerify\x1b[0m" in doc.out
    doc_plain = cli("doctor", "--color", "never")
    assert "\x1b[" not in doc_plain.out
