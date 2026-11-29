"""``show``: an image as it resolves, a build read back, and ``show --diff`` of two builds."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tests.cli.conftest import STARTER, Cli
from tests.helpers import ATTESTED_NODE, FLASHBOX, REPO_ROOT
from tundravm._source import SourceBuild
from tundravm.builds import Build
from tundravm.cli import EXIT_ERROR, EXIT_OK
from tundravm.declarative import lifecycle
from tundravm.show import IMAGE_KEYS
from tundravm.testing import UPDATE_GOLDEN_ENV

GOLDEN = Path(__file__).parent
"""``show-<project>.txt``: ``tundravm show`` of what ``new`` writes and of the ``prover``
fixture with :data:`BOX` (``TUNDRAVM_UPDATE_GOLDEN=1`` rewrites them)."""

INTERNAL = ("dev-access", "devtools", "app-ready", "SALT=", "mkosi-chroot", "Hooks")
"""What ``show`` never prints: internal fragment and unit names, and shell."""

BOX = """
from dataclasses import replace

from tundravm.components.container import Container
from tundravm.ports import UDP

box = Container(
    "box",
    ["/usr/bin/busybox", "nc", "-lu", "-p", "9000"],
    packages=["busybox"],
    state=data.directory("box"),
    expose=[UDP(9000)],
    egress=Egress(hosts=["192.0.2.7:443"]),
)
image = replace(image, components=[box])
"""
"""The smallest container with a port DNATed to it and an egress of its own."""


@pytest.mark.parametrize("which", ["new", "prover"])
def test_show_reads_like_the_image_file(
    which: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cli: Cli,
    request: pytest.FixtureRequest,
) -> None:
    if which == "new":
        monkeypatch.chdir(tmp_path)
        assert cli("new", "demo").code == EXIT_OK
        monkeypatch.chdir(tmp_path / "demo")
    else:
        with (request.getfixturevalue("prover") / "prover.py").open("a") as prover:
            prover.write(BOX)
    result = cli("show")
    assert result.code == EXIT_OK, result.err
    golden = GOLDEN / f"show-{which}.txt"
    if os.environ.get(UPDATE_GOLDEN_ENV) == "1":
        golden.write_text(result.out, encoding="utf-8")
    assert result.out == golden.read_text(encoding="utf-8")
    for internal in INTERNAL:
        assert internal not in result.out, internal


@pytest.mark.parametrize(
    ("keywords", "block"),
    [
        ("", "  app\n    program    /usr/bin/app\n    hardening  static\n    probe      no\n"),
        (
            ", quotes=True",
            "  app\n    program    /usr/bin/app\n    hardening  static\n    probe      no\n"
            "    quotes     yes\n",
        ),
    ],
    ids=["plain", "quotes"],
)
def test_show_says_which_service_asks_for_quotes(
    keywords: str, block: str, tmp_path: Path, cli: Cli
) -> None:
    image = tmp_path / "q.py"
    image.write_text(
        "from tundravm import Image, Service\n"
        f'image = Image("q", services=[Service("app", ["/usr/bin/app"]{keywords})])\n',
        encoding="utf-8",
    )
    result = cli("show", image)
    assert result.code == EXIT_OK, result.err
    assert f"Services (1):\n{block}\n" in result.out


def test_show_names_who_hands_the_control_plane_each_value(prover: Path, cli: Cli) -> None:
    text = (prover / "prover.py").read_text(encoding="utf-8")
    broker = 'AttestedPull("https://broker.example.com", audience="prover")'
    text = text.replace(
        "from tundravm.secrets import Secret",
        "from tundravm.secrets import AttestedPull, Secret",
    ).replace('Secret("data-key")', f'Secret("data-key", source={broker})')
    (prover / "broker.py").write_text(text, encoding="utf-8")
    result = cli("show", "broker.py", "--profile", "production")
    assert result.code == EXIT_OK, result.err
    assert (
        "  Control plane (3):\n"
        "    endpoint          8745/tcp, TLS bound to the quote\n"
        "    secret data-key   attested-pull https://broker.example.com, audience prover\n"
        "    secret api-token  the operator, over the endpoint\n"
    ) in result.out


def test_show_selects_profiles(project: Path, cli: Cli) -> None:
    """--profile P picks some, --dev the dev profile, each shown whole."""
    dev = cli("show", "demo.py", "--dev")
    assert dev.code == EXIT_OK, dev.err
    assert dev.out == cli("show", "demo.py", "--profile", "dev").out
    assert "\nBuilt into dev:\n" in dev.out and "Built into production" not in dev.out
    twice = cli("show", "demo.py", "--dev", "--profile", "production")
    assert twice.code == EXIT_ERROR and "twice" in twice.err


def test_show_json_has_the_sections_show_prints(project: Path, cli: Cli) -> None:
    payload = json.loads(cli("show", "demo.py", "--json").out)
    assert set(payload) == set(IMAGE_KEYS)
    assert (payload["schema"], payload["image"], payload["file"]) == (
        "tundravm.show/1",
        "demo",
        "demo.py",
    )
    assert [row["name"] for row in payload["profiles"]] == ["production", "dev"]
    assert set(payload["resolved"]) == {"production", "dev"}


@pytest.mark.parametrize("example", [ATTESTED_NODE, FLASHBOX], ids=lambda path: path.name)
def test_show_describes_each_examples_metrics_export(
    example: Path, monkeypatch: pytest.MonkeyPatch, cli: Cli
) -> None:
    monkeypatch.chdir(REPO_ROOT)
    image = example.relative_to(REPO_ROOT) / "image.py"
    text, payload = cli("show", image), cli("show", image, "--json")
    assert (text.code, payload.code) == (EXIT_OK, EXIT_OK), text.err + payload.err
    metrics = json.loads(payload.out)["resolved"]["production"]["metrics"]
    assert metrics["url"].endswith("/api/v1/write") and "tundravm_mode" in metrics["series"]
    assert f"Metrics export to {metrics['url']}\n" in text.out
    assert f"Exported series ({len(metrics['series'])}): " in text.out


def test_show_json_carries_each_declarations_provenance(project: Path, cli: Cli) -> None:
    payload = json.loads(cli("show", "demo.py", "--json").out)
    rows = {row["declaration"]: row["origins"] for row in payload["provenance"]["production"]}
    (origin,) = rows["File('/srv/www/index.html')"]
    assert origin["action"] == "declared" and origin["location"].startswith("demo.py:")
    assert (origin["profile"], origin["components"]) == ("image", [])


def test_without_a_build_show_reads_the_project_image(project: Path, cli: Cli) -> None:
    assert cli("show").out == cli("show", "demo.py").out


def test_show_the_image_units_and_tree(project: Path, cli: Cli) -> None:
    units = cli("show", "demo.py", "--units", "--profile", "production")
    assert units.code == EXIT_OK
    assert "# payload/mkosi.extra/usr/lib/systemd/system/app.service" in units.out
    assert "ExecStart=/usr/bin/busybox httpd" in units.out
    assert (
        "\n# egress\ntee-base  time.cloudflare.com:4460/tcp as _chrony, nts.netnod.se:4460/tcp "
        "as _chrony, 123/udp as _chrony\nnetwork   1.1.1.1:853/tcp as systemd-resolve" in units.out
    )
    opened = STARTER.replace(".access import DevAccess", ".network import Network, Open")
    opened = opened.replace('dev=DevAccess(password="tdx")', "network=Network(egress=Open())")
    (project / "opened.py").write_text(opened, encoding="utf-8")
    out = cli("show", "opened.py", "--units").out
    assert out.endswith("\n# egress: not filtered (egress=Open())\n")
    egress = json.loads(cli("show", "demo.py", "--units", "--json").out)["egress"]
    assert egress["tee-base"][1:] == ["nts.netnod.se:4460/tcp as _chrony", "123/udp as _chrony"]
    tree = json.loads(cli("show", "demo.py", "--tree", "--json").out)["tree"]
    paths = {row["path"] for row in tree}
    assert "mkosi.conf" in paths and "payload/mkosi.extra/srv/www/index.html" in paths


def test_an_image_has_no_measurements(project: Path, cli: Cli) -> None:
    result = cli("show", "demo.py", "--measurements")
    assert result.code == EXIT_ERROR
    assert "no measurements until it is built" in result.err


def test_show_a_build(built: Build, cli: Cli) -> None:
    result = cli("show", "latest")
    assert result.code == EXIT_OK, result.err
    first = result.out.splitlines()[0]
    assert first == f"build {built.id}  demo production (production)"
    assert "  signed        no" in result.out
    assert "reproduction  not attempted" in result.out
    report = json.loads(cli("show", built.id, "--json").out)
    assert report["schema"] == "tundravm.show/1"
    assert report["manifest"]["id"] == built.id and report["signed"] is False
    assert report["observations"]["id"] == built.id
    assert [row["name"] for row in report["report"]["artifacts"]] == ["payload.efi", "qemu.raw"]


GO_RELEASE = {
    "name": "go1.25.0",
    "module": "golang.org/toolchain@v0.0.1-go1.25.0.linux-amd64",
    "sum": "h1:toolchain=",
}
RUST_RELEASE = {
    "name": "1.91.0-x86_64-unknown-linux-gnu",
    "channel": "1.91.0",
    "host": "x86_64-unknown-linux-gnu",
    "rustc": "rustc 1.91.0 (f8297e351 2025-10-28)",
    "commit": "f8297e351a40c1439a467bbbb6879088047f50b3",
    "profile": "minimal",
    "components": [],
    "targets": [],
}
PROBE = """
from dataclasses import replace

from tundravm import Service
from tundravm.sources import CargoBinary, Git

probe = CargoBinary(Git("https://example.com/probe.git", "b" * 40))
image = replace(image, services=[*image.services, Service("probe", [probe])])
"""


@pytest.mark.parametrize(
    ("added", "kind", "release", "shown"),
    [
        ("", "go", GO_RELEASE, ("tdxs", "go1.25.0")),
        (PROBE, "cargo", RUST_RELEASE, ("probe", "1.91.0")),
    ],
    ids=["go", "rust"],
)
def test_a_build_records_and_shows_each_sources_toolchain(
    project: Path,
    cli: Cli,
    monkeypatch: pytest.MonkeyPatch,
    added: str,
    kind: str,
    release: dict[str, object],
    shown: tuple[str, str],
) -> None:
    """The toolchain the host prefetch recorded is the manifest's, by source, and show's
    sources table names its release."""
    with (project / "demo.py").open("a", encoding="utf-8") as demo:
        demo.write(added)

    def prefetch(build: SourceBuild, pin: str, checkout: Path, root: Path, **_: object) -> str:
        toolchain = release if build.build.kind == kind else {"name": "local", "reason": "-"}
        (root / "deps").mkdir(parents=True, exist_ok=True)
        marker = root / "deps" / str(build.deps_marker(pin))
        marker.write_text(json.dumps({"toolchain": toolchain}))
        return "prefetched"

    monkeypatch.setattr(lifecycle, "prefetch_deps", prefetch)
    assert cli("lock").code == EXIT_OK
    assert cli("build").code == EXIT_OK
    key = "go_toolchain" if kind == "go" else "rust_toolchain"
    sources = json.loads(cli("show", "latest", "--json").out)["manifest"]["sources"]
    assert [source[key] for source in sources if key in source] == [release]
    rows = [line.split() for line in cli("show", "latest").out.splitlines()]
    name, toolchain = shown
    assert [row[4] for row in rows if row[:1] == [name]] == [toolchain]


def test_show_a_build_by_path(built: Build, cli: Cli) -> None:
    assert cli("show", str(built.path)).out == cli("show", "latest").out


def test_show_a_builds_units_tree_and_measurements(built: Build, cli: Cli) -> None:
    units = cli("show", "latest", "--units")
    assert "app.service" in units.out and "[Service]" in units.out
    tree = cli("show", "latest", "--tree")
    assert any(
        line.endswith("  mkosi.conf") or " mkosi.conf " in line for line in tree.out.splitlines()
    )
    measured = cli("show", "latest", "--measurements")
    assert "qemu/uki  payload.efi  predicted" in measured.out
    assert "qemu/disk  qemu.raw  predicted" in measured.out
    colored = cli("show", "latest", "--measurements", "--color", "always").out
    assert "\x1b[1mqemu/uki  payload.efi  \x1b[0m\x1b[32mpredicted\x1b[0m" in colored
    assert "  \x1b[36mRTMR1\x1b[0m    " in colored and "\x1b[33munknown:\x1b[0m" in colored
    records = json.loads(cli("show", "latest", "--measurements", "--json").out)
    assert records["measurements"]["schema"] == "tundravm.measurements/1"


def test_profile_does_not_apply_to_a_build(built: Build, cli: Cli) -> None:
    result = cli("show", "latest", "--profile", "dev")
    assert result.code == EXIT_ERROR


def test_no_build_yet(project: Path, cli: Cli) -> None:
    result = cli("show", "latest")
    assert result.code == EXIT_ERROR
    assert "No production build under build/." in result.err
    assert "tundravm build" in result.err


def test_show_the_latest_development_build(dev_built: Build, cli: Cli) -> None:
    result = cli("show", "latest-development")
    assert result.code == EXIT_OK
    assert result.out.startswith(f"build {dev_built.id}  demo dev (development)")
    refused = cli("show", "latest", "--dev")
    assert refused.code == EXIT_ERROR
    assert "`tundravm show latest-development`" in refused.err


def test_diff_of_the_production_and_development_builds(dev_built: Build, cli: Cli) -> None:
    result = cli("show", "--diff", "latest", "latest-development")
    assert result.code == EXIT_OK, result.err
    lines = result.out.splitlines()
    assert lines[0].endswith(f"-> {dev_built.id}")
    assert "Packages:\n  unknown: neither build has a package manifest\n" in result.out
    assert "  + payload/mkosi.profiles/dev/mkosi.conf" in lines
    assert "Boot payload:" in lines and "Policy coverage:" not in lines
    report = json.loads(cli("show", "--diff", "latest", "latest-development", "--json").out)
    assert report["schema"] == "tundravm.show/1"
    diff = report["diff"]
    assert diff["new"]["id"] == dev_built.id
    assert {f["path"] for f in diff["files"]} >= {"payload/mkosi.profiles/dev/mkosi.conf"}
    assert set(diff["boot"]) == {"uki", "cmdline"}
    assert set(diff["measurements"]) == {"qemu/disk", "qemu/uki"}
    assert set(diff["measurements"]["qemu/uki"]["registers"]) == {"RTMR1", "RTMR2"}
    assert diff["coverage"] == {}


def test_a_build_against_itself_differs_in_nothing(built: Build, cli: Cli) -> None:
    diff = json.loads(cli("show", "--diff", built.id, "latest", "--json").out)["diff"]
    assert diff["files"] == [] and diff["boot"] == {} and diff["units"] == []
    assert "Files:" not in cli("show", "--diff", built.id, "latest").out


def test_diff_of_two_image_files(project: Path, cli: Cli) -> None:
    """The sections show prints, only the lines that differ."""
    changed = STARTER.replace('"8080"', '"9090"').replace("TCP(8080)", "TCP(9090)")
    (project / "next.py").write_text(changed, encoding="utf-8")
    result = cli("show", "--diff", "demo.py", "next.py")
    assert result.code == EXIT_OK, result.err
    assert result.out.splitlines()[:4] == ["demo.py -> next.py", "", "Services:", "  app"]
    lines = result.out.splitlines()
    assert {"    - ports  TCP(8080)", "    + ports  TCP(9090)"} <= set(lines)
    assert {"  Firewall", "    - in  8080/tcp  app.service"} <= set(lines)
    assert "Profiles" not in result.out
    assert cli("show", "--diff", "demo.py", "demo.py").out == "demo.py -> demo.py: no difference\n"
    mixed = cli("show", "--diff", "demo.py", "latest")
    assert mixed.code == EXIT_ERROR and "two image files or two builds" in mixed.err


def test_diff_says_a_profile_one_side_builds_in_one_line(project: Path, cli: Cli) -> None:
    """A program line is cut past where the two differ, so the difference shows."""
    long = '"/srv/www", "' + "x" * 90 + '", "old"'
    (project / "old.py").write_text(STARTER.replace('"/srv/www"', long), encoding="utf-8")
    new = STARTER.replace('"/srv/www"', long.replace("old", "new"))
    (project / "new.py").write_text(new.replace('dev=DevAccess(password="tdx"),', ""))
    lines = cli("show", "--diff", "old.py", "new.py").out.splitlines()
    assert [line.split(" (")[0] for line in lines if "profile" in line] == ["  - profile dev"]
    programs = [line for line in lines if " program " in line]
    assert [line.split()[0] for line in programs] == ["-", "+"]
    assert programs[0].endswith("old") and programs[1].endswith("new")


def _git(repo: Path, *args: str) -> None:
    import subprocess

    subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        env={
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.com",
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        },
    )


def test_show_diff_integrates_with_git_revisions(project: Path, cli: Cli) -> None:
    """``show --diff`` compares git revisions against the working tree or each other."""
    # Outside git, bare --diff refuses with an actionable hint.
    outside = cli("show", "--diff")
    assert outside.code == EXIT_ERROR and "not in a git repository" in outside.err

    _git(project, "init", "-q")
    _git(project, "add", "demo.py", "pyproject.toml")
    _git(project, "commit", "-q", "-m", "initial")

    # Clean working tree against HEAD: no difference.
    clean = cli("show", "--diff")
    assert clean.code == EXIT_OK, clean.err
    assert clean.out == "HEAD:demo.py -> demo.py: no difference\n"

    # Modify demo.py in the working tree (port 8080 -> 9090): bare --diff sees it.
    v2 = STARTER.replace('"8080"', '"9090"').replace("TCP(8080)", "TCP(9090)")
    (project / "demo.py").write_text(v2, encoding="utf-8")
    dirty = cli("show", "--diff")
    assert dirty.code == EXIT_OK, dirty.err
    assert dirty.out.splitlines()[0] == "HEAD:demo.py -> demo.py"
    assert "    - ports  TCP(8080)" in dirty.out and "    + ports  TCP(9090)" in dirty.out

    # Commit v2, then make an uncommitted v3 (port 9090 -> 9191) to test all git forms.
    _git(project, "commit", "-aq", "-m", "port 9090")
    v3 = STARTER.replace('"8080"', '"9191"').replace("TCP(8080)", "TCP(9191)")
    (project / "demo.py").write_text(v3, encoding="utf-8")

    # 1-arg ref vs working tree, explicit subject + ref, REF:path, and range forms.
    vs_prev = cli("show", "--diff", "HEAD~1")
    assert vs_prev.code == EXIT_OK, vs_prev.err
    assert vs_prev.out.splitlines()[0] == "HEAD~1:demo.py -> demo.py"
    assert "    - ports  TCP(8080)" in vs_prev.out and "    + ports  TCP(9191)" in vs_prev.out

    by_range = cli("show", "--diff", "HEAD~1..HEAD")
    assert by_range.code == EXIT_OK, by_range.err
    assert by_range.out.splitlines()[0] == "HEAD~1:demo.py -> HEAD:demo.py"
    assert "    - ports  TCP(8080)" in by_range.out and "    + ports  TCP(9090)" in by_range.out

    two_refs = cli("show", "--diff", "HEAD~1", "HEAD")
    assert two_refs.code == EXIT_OK and two_refs.out == by_range.out

    with_subject = cli("show", "demo.py", "--diff", "HEAD~1", "HEAD")
    assert with_subject.code == EXIT_OK and with_subject.out == by_range.out

    ref_and_file = cli("show", "--diff", "HEAD~1", "demo.py")
    assert ref_and_file.code == EXIT_OK and ref_and_file.out == vs_prev.out

    ref_path = cli("show", "--diff", "HEAD~1:demo.py", "demo.py")
    assert ref_path.code == EXIT_OK and ref_path.out.splitlines()[0] == "HEAD~1:demo.py -> demo.py"

    as_json = json.loads(cli("show", "--diff", "HEAD~1..HEAD", "--json").out)
    assert as_json["diff"]["old"]["file"] == "HEAD~1:demo.py"
    assert as_json["diff"]["new"]["file"] == "HEAD:demo.py"

    bad_ref = cli("show", "--diff", "no-such-ref")
    assert bad_ref.code == EXIT_ERROR and "could not be resolved" in bad_ref.err

    too_many = cli("show", "--diff", "HEAD~1", "HEAD", "demo.py")
    assert too_many.code == EXIT_ERROR and "at most two" in too_many.err
