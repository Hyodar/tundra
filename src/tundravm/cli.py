"""The ``tundravm`` command line: the operator's loop in fourteen commands.

``new`` scaffolds a project; ``check`` validates an image without building it; ``lock``
pins its inputs; ``build`` makes an immutable build directory (``tundravm.builds``); ``show``
reads an image or a build back, and diffs two builds; ``run`` starts a local instance and
``deploy`` a cloud one, each with a receipt (``tundravm.instances``); ``dev`` is the inner
loop as one verb, a dev build run with its probe (``tundravm.dev``); ``attest`` checks an
instance's evidence and ``secrets`` delivers credentials (including volume encryption keys)
after a fresh
check (``tundravm.bootstrap``); ``verify`` checks a build directory against its manifest;
``convert`` turns an mkosi tree or unit files into source; ``doctor`` says what this host
can do; ``ssh`` logs in to an instance with the host key ``attest`` pinned (``tundravm._ssh``).

Exit codes: 0 success; 1 a failed check (``check`` errors, ``lock --check`` drift, a
failing ``verify``, an ``attest`` that does not pass, a ``build --reproduce`` that differs,
a blocked ``doctor`` row, a ``lock --check`` without a lockfile); 2 an error, so a script
tells "the image has findings" from "tundravm could not do it": a refusal (one block on
stderr, :func:`report_error`: ``error [E_CODE]: message``, its ``fix:`` line, its context
and the image file's line, or one ``tundravm.error/1`` JSON line with ``--json``), a crash
or a usage error; 141 a reader that closed the pipe (``| head``), silently. Every ``--json`` report
carries ``"schema": "tundravm.<command>/1"``. Shell completion scripts are generated from
this parser: ``python -m tundravm.completion bash|zsh|fish``.
"""

from __future__ import annotations

import argparse
import contextlib
import difflib
import json
import os
import re
import shlex
import sys
import textwrap
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Literal, TextIO, cast

from . import (
    __version__,
    _git,
    _ssh,
    _style,
    bootstrap,
    builds,
    clean,
    deployments,
    instances,
    show,
)
from . import manifest as mf
from . import templates as scaffold
from ._image._lower import component_classes
from ._location import raised_at
from ._modules.base import TOOLS_LOCAL
from ._reporting import TextReporter
from ._source import (
    SOURCES_DIRNAME,
    CargoBuild,
    DotnetBuild,
    GoBuild,
    LocalSource,
    SourceBuild,
    checkout_rust_toolchain,
)
from .attestation import render_attestation
from .backends.base import BuildBackend
from .capabilities import AREAS, GO_TOOLS, Capability, Host, ToolchainNeeds, capabilities, failed
from .check import (
    RULES,
    component_rules,
    explain,
    explain_command,
    failing,
    lock_pins,
    render,
    render_github,
    render_summary,
    shipped_rules,
    summarize,
)
from .declarative._lowered import Lowered
from .declarative.lifecycle import (
    NO_LOCK,
    Backend,
    BackendKind,
    Lock,
    ProbeRunner,
    check_report,
    lock_image,
    lock_status,
    read_lock,
    write_lock,
)
from .declarative.resolve import resolve
from .dev import rebuild_reason
from .diagnostics import Diagnostic
from .diff import diff_against
from .errors import SourceError, StateError, TdxError, ValidationError
from .formats import in_github_actions, workflow_command
from .project import RESOLUTION_HELP, Settings, given_image, lock_command, settings
from .recipe import RecipeFile, load_file
from .templates import (
    GITIGNORE_BLOCK,
    WORKFLOW_PATH,
    render_pyproject,
    render_readme,
    render_recipe_template,
    render_test_module,
    render_workflow,
)
from .toolchain import running_toolchain, toolchain_drift

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_ERROR = 2
"""tundravm could not do it: a refusal, a crash, or a command line argparse refuses."""
EXIT_BROKEN_PIPE = 141
"""A reader closed stdout (``show --json | head``): 128 + SIGPIPE, as a shell reports it."""

COMMANDS = (
    "new",
    "check",
    "lock",
    "build",
    "show",
    "run",
    "dev",
    "deploy",
    "attest",
    "secrets",
    "verify",
    "convert",
    "doctor",
    "ssh",
    "clean",
)
RUN_ACTIONS = ("list", "status", "logs", "stop", "mode", "switch", "probe")
DEPLOY_ACTIONS = ("list", "status", "logs", "mode", "switch", "upgrade", "rollback")
DOCTOR_AREAS = ("build", "run", "tdx", "azure", "gcp")

_COMMAND_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Author", ("new", "check", "show", "convert")),
    ("Build", ("lock", "build", "clean")),
    ("Run & Deploy", ("dev", "run", "deploy", "ssh")),
    ("Trust & Host", ("attest", "secrets", "verify", "doctor")),
)

_RUN_ACTION_HELP: dict[str, str] = {
    "list": (
        "usage: tundravm run list [--json]\n\nList local QEMU instances under .tundravm/instances."
    ),
    "status": (
        "usage: tundravm run status [INSTANCE] [--json]\n\n"
        "Show process state, readiness, instance key and firewall mode.\n"
        "Omits INSTANCE when exactly one local instance is active."
    ),
    "logs": (
        "usage: tundravm run logs [INSTANCE]\n\n"
        "Print the serial console log of a local instance (default: the single active one)."
    ),
    "stop": (
        "usage: tundravm run stop [INSTANCE]\n\n"
        "Stop a running local QEMU instance cleanly via its monitor socket."
    ),
    "mode": (
        "usage: tundravm run mode [INSTANCE] [--json]\n\n"
        "Report the instance's security mode (simulated or tdx) and what it means for evidence."
    ),
    "switch": (
        "usage: tundravm run switch INSTANCE MODE [--json]\n\n"
        "Switch the instance's firewall mode over the attested endpoint (extended into RTMR3)."
    ),
    "probe": (
        "usage: tundravm run probe [INSTANCE] [--timeout SECONDS] [--json]\n\n"
        "Wait for the boot probe on a dev instance, print its checks, and write probe.json."
    ),
}

_DEPLOY_ACTION_HELP: dict[str, str] = {
    "azure": (
        "usage: tundravm deploy azure --build BUILD "
        "[--volume NAME=create:SIZE|existing:ID] [--plan] [--json]\n\n"
        "Publish BUILD to Azure and launch a Confidential VM (TDX)."
    ),
    "gcp": (
        "usage: tundravm deploy gcp --build BUILD "
        "[--volume NAME=create:SIZE|existing:ID] [--plan] [--json]\n\n"
        "Publish BUILD to GCP and launch a Confidential VM (TDX)."
    ),
    "list": (
        "usage: tundravm deploy list [--json]\n\nList cloud deployments under .tundravm/instances."
    ),
    "status": (
        "usage: tundravm deploy status [INSTANCE] [--json]\n\n"
        "Show cloud instance status, address and firewall mode."
    ),
    "logs": (
        "usage: tundravm deploy logs [INSTANCE]\n\n"
        "Fetch the serial console log of a cloud deployment."
    ),
    "mode": (
        "usage: tundravm deploy mode [INSTANCE] [--json]\n\nShow the deployment's security mode."
    ),
    "switch": (
        "usage: tundravm deploy switch INSTANCE MODE [--validator ENDPOINT] [--json]\n\n"
        "Switch a cloud deployment's firewall mode over the attested endpoint."
    ),
    "upgrade": (
        "usage: tundravm deploy upgrade INSTANCE --build BUILD --policy FILE [NAME=@FILE...]\n"
        "       [--identity KEY] [--validator ENDPOINT]\n\n"
        "Launch a replacement VM, attest it, deliver credentials, move volumes and verify."
    ),
    "rollback": (
        "usage: tundravm deploy rollback INSTANCE --policy FILE [NAME=@FILE...]\n"
        "       [--identity KEY] [--validator ENDPOINT]\n\n"
        "Roll back a deployment to the previous instance it replaced."
    ),
}

QUICKSTART = """\
tundravm builds, runs and verifies confidential VM images declared as one Image. Start here:
  tundravm doctor               what this host can build and run, and the fix for the rest
  tundravm new demo && cd demo  a project: demo.py, its tests, pyproject.toml
  uv run tundravm check         the image without a build: lint, lock and tree drift
  uv run tundravm dev           build the dev profile, boot it without TDX, probe it, follow it

`tundravm --help` lists all fifteen commands."""
"""What ``tundravm`` with no arguments prints: the first four commands of a new project."""


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    runner: ProbeRunner | None = None,
) -> int:
    """Run the CLI and return an exit code (never raises for SDK errors).

    *runner* replaces the host-tool probe ``doctor`` and ``new`` run (tests). Usage errors
    exit :data:`EXIT_ERROR` through argparse's ``SystemExit``.
    """
    out = stdout if stdout is not None else sys.stdout
    parser = build_parser()
    tokens = list(sys.argv[1:] if argv is None else argv)
    if not tokens:
        print(QUICKSTART, file=out)
        return EXIT_OK
    args = _parse(parser, tokens)
    args.runner = runner
    handler: Callable[[argparse.Namespace, TextIO], int] = args.handler
    color_mode: _style.ColorMode = (
        "never"
        if getattr(args, "json", False) is True
        else (getattr(args, "color", None) or getattr(args, "_top_color", None) or "auto")
    )
    with _style.mode(color_mode):
        try:
            with given_image(getattr(args, "image", None)):
                code = handler(args, out)
            out.flush()
            return code
        except TdxError as exc:
            if getattr(args, "traceback", False):
                raise
            return report_error(exc, json_line=getattr(args, "json", False) is True)
        except KeyboardInterrupt:
            print("interrupted", file=sys.stderr)
            return 130
        except BrokenPipeError:
            _silence_stdout()
            return EXIT_BROKEN_PIPE
        except Exception as exc:
            if getattr(args, "traceback", False):
                raise
            print(
                f"error: tundravm failed: {type(exc).__name__}: {exc}\n"
                "fix: Run it again with --traceback, and report what it prints.",
                file=sys.stderr,
            )
            return EXIT_ERROR


def _silence_stdout() -> None:
    """Point stdout at /dev/null, so the flush at exit cannot fail on the closed pipe again."""
    try:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    except (OSError, ValueError):
        pass


def schema(verb: str) -> str:
    """The ``schema`` key of *verb*'s ``--json`` report."""
    return f"tundravm.{verb}/1"


ERROR_SCHEMA = schema("error")


def report_error(exc: TdxError, *, json_line: bool = False, stream: TextIO | None = None) -> int:
    """Print *exc* on stderr as one block and return :data:`EXIT_ERROR`: every command's
    error, in the words of the exception's own text.

    The block is ``error [E_CODE]: <what is wrong>``, the ``fix:`` line, the context, and
    ``  at: FILE:LINE`` when the error was raised from a line of the image file.
    """
    out = stream if stream is not None else sys.stderr
    if json_line:
        print(json.dumps(error_payload(exc), separators=(",", ":")), file=out)
        return EXIT_ERROR
    at = raised_at(exc)
    known = any(
        at and at in value
        for value in (str(exc.args[0]) if exc.args else "", *exc.context.values())
    )
    color = _style.enabled(out)
    body = str(exc)
    if color:
        lines = body.splitlines()
        styled_lines: list[str] = []
        for idx, line in enumerate(lines):
            if idx == 0:
                styled_lines.append(line)
            elif line.startswith("fix:"):
                styled_lines.append(_style.cyan("fix:", color=True) + line[4:])
            else:
                styled_lines.append(_style.dim(line, color=True))
        body = "\n".join(styled_lines)
    prefix = _style.red(f"error [{exc.code}]:", color=color)
    suffix = f"\n{_style.dim(f'  at: {at}', color=color)}" if at and not known else ""
    print(f"{prefix} {body}{suffix}", file=out)
    return EXIT_ERROR


def error_payload(exc: TdxError) -> dict[str, object]:
    """The JSON line an SDK error prints to stderr under ``--json``."""
    return {
        "schema": ERROR_SCHEMA,
        "code": exc.code,
        "message": str(exc.args[0]) if exc.args else "",
        "hint": exc.hint,
        "context": dict(exc.context),
        "at": raised_at(exc) or None,
    }


def json_report(verb: str, payload: Mapping[str, object]) -> str:
    return json.dumps({"schema": schema(verb), **payload}, indent=2, sort_keys=True)


def _split_ssh_remote(tokens: list[str]) -> tuple[list[str], list[str] | None]:
    """Split ``ssh`` *tokens* into ``(tundravm_tokens, remote_tokens)`` so flags after ``--``
    or after the remote command name (e.g. ``--help``) go to the remote login program instead
    of triggering tundravm's own help."""
    if not tokens or tokens[0] != "ssh":
        return tokens, None
    rest = tokens[1:]
    # Options belonging to `tundravm ssh` itself (some take a value).
    valued = {"--login", "--identity", "--color"}
    flags = {"--print", "--traceback"}
    seen_instance = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            return ["ssh", *rest[:i]], rest[i + 1 :]
        if tok in ("-h", "--help") and not seen_instance:
            return tokens, None
        if tok in valued:
            i += 2
            continue
        if any(tok.startswith(f"{opt}=") for opt in valued) or tok in flags:
            i += 1
            continue
        if tok.startswith("-"):
            # Unknown option before remote command; let argparse report it unless after instance.
            if seen_instance:
                return ["ssh", *rest[:i]], rest[i:]
            i += 1
            continue
        if not seen_instance:
            seen_instance = True
            i += 1
            continue
        # First non-option word after INSTANCE starts the remote command.
        return ["ssh", *rest[:i]], rest[i:]
    return tokens, None


def _action_help(tokens: list[str]) -> str | None:
    """Return focused help text for ``run <action> --help`` or ``deploy <action> --help``."""
    if len(tokens) < 3 or not any(tok in ("-h", "--help") for tok in tokens[2:]):
        return None
    if tokens[0] == "run" and tokens[1] in _RUN_ACTION_HELP:
        return _RUN_ACTION_HELP[tokens[1]]
    if tokens[0] == "deploy" and tokens[1] in _DEPLOY_ACTION_HELP:
        return _DEPLOY_ACTION_HELP[tokens[1]]
    return None


def _parse(parser: argparse.ArgumentParser, tokens: list[str]) -> argparse.Namespace:
    """``parse_args`` with "did you mean" for an unknown command or flag, focused action help
    for ``run``/``deploy`` actions, and clean remote-arg pass-through for ``ssh``."""
    verbs = _subcommands(parser)
    first = next((t for t in tokens if not t.startswith("-")), None)
    if first is not None and first not in verbs and tokens.index(first) == 0:
        match = difflib.get_close_matches(first, list(verbs), n=1)
        hint = f"did you mean {match[0]!r}?" if match else f"choose from {', '.join(verbs)}"
        parser.error(f"unknown command {first!r} ({hint})")
    if (focused := _action_help(tokens)) is not None:
        print(focused)
        raise SystemExit(EXIT_OK)
    parse_tokens, ssh_remote = _split_ssh_remote(tokens)
    args, extras = parser.parse_known_args(parse_tokens)
    if ssh_remote is not None:
        args.remote = list(ssh_remote)
    if isinstance(getattr(args, "rest", None), list):
        # `deploy upgrade INSTANCE --build B NAME=@FILE`: argparse gives a `*` positional
        # only the words before the first option; the credentials after it are its too
        args.rest += [token for token in extras if not token.startswith("-")]
        extras = [token for token in extras if token.startswith("-")]
    if extras:
        command = verbs[args.command]
        flags = list(command._option_string_actions)
        found = [
            m[0]
            for token in extras
            if token.startswith("-")
            and (m := difflib.get_close_matches(token.split("=")[0], flags, n=1))
        ]
        hint = f" (did you mean {', '.join(dict.fromkeys(found))}?)" if found else ""
        command.error(f"unrecognized arguments: {' '.join(extras)}{hint}")
    return args


def _subcommands(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


# ── parser ───────────────────────────────────────────────────────────────


class _GroupedHelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Render top-level subcommands grouped by lifecycle phase."""

    def _format_action(self, action: argparse.Action) -> str:
        if not isinstance(action, argparse._SubParsersAction):
            return super()._format_action(action)
        helps = {choice.dest: choice.help or "" for choice in action._choices_actions}
        width = max((len(name) for name in helps), default=8)
        lines: list[str] = []
        grouped: set[str] = set()
        for heading, names in _COMMAND_GROUPS:
            present = [name for name in names if name in helps]
            if not present:
                continue
            lines.append(f"  {heading}:")
            for name in present:
                grouped.add(name)
                lines.append(f"    {name:<{width}}  {helps[name]}")
            lines.append("")
        extra = [name for name in helps if name not in grouped]
        if extra:
            lines.append("  Other:")
            for name in extra:
                lines.append(f"    {name:<{width}}  {helps[name]}")
            lines.append("")
        return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tundravm",
        description="Build, run and verify confidential VM images declared as one Image.",
        epilog=(
            f"{RESOLUTION_HELP}\nShell completion: python -m tundravm.completion bash|zsh|fish."
        ),
        formatter_class=_GroupedHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--color",
        dest="_top_color",
        choices=_style.COLOR_MODES,
        default=None,
        help=argparse.SUPPRESS,
    )
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--color",
        choices=_style.COLOR_MODES,
        default=None,
        metavar="WHEN",
        help="Color output: auto, always, or never (default: auto).",
    )
    common.add_argument(
        "--traceback", action="store_true", help="Raise errors with the Python traceback."
    )
    image = argparse.ArgumentParser(add_help=False)
    image.add_argument(
        "image",
        type=Path,
        nargs="?",
        default=None,
        metavar="IMAGE",
        help="The image file (default: $TUNDRAVM_IMAGE, else [tool.tundravm] image).",
    )
    loading = image.add_argument_group("loading the image file")
    loading.add_argument(
        "--attr",
        default=None,
        metavar="NAME",
        help="The name the image (or a zero-argument factory) is bound to in the file.",
    )
    loading.add_argument(
        "--pythonpath",
        action="append",
        default=None,
        metavar="DIR",
        help="Extra import directory for the file (repeatable); the working directory is one.",
    )
    as_json = argparse.ArgumentParser(add_help=False)
    as_json.add_argument("--json", action="store_true", help="Print a JSON report.")

    def command(
        name: str,
        handler: Callable[[argparse.Namespace, TextIO], int],
        help: str,
        description: str,
        *parents: argparse.ArgumentParser,
    ) -> argparse.ArgumentParser:
        found = sub.add_parser(
            name,
            help=help,
            description=description,
            parents=[*parents, common],
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        found.set_defaults(handler=handler)
        return found

    new = command(
        "new",
        _cmd_new,
        "Create a project: an image file, its tests, pyproject.toml.",
        "Write NAME/NAME.py, stage 1 of the guide's attested node (the boot: Debian from one\n"
        "snapshot, the TEE baseline, filtered egress and a dev profile), tests/test_NAME.py,\n"
        'pyproject.toml with [tool.tundravm] image = "NAME.py", README.md and .gitignore;\n'
        "--ci adds the image's GitHub workflow: check, lock --check and a production build on\n"
        "every push; a v* tag also rebuilds on a second runner (verify --rebuild), attests\n"
        "provenance and releases the image, manifest, measurements and SBOM.",
    )
    new.add_argument("name", metavar="NAME", help="Project directory and image name.")
    new.add_argument("--ci", action="store_true", help=f"Also write {WORKFLOW_PATH}.")

    check = command(
        "check",
        _cmd_check,
        "Check the image: declarations, lint, lock drift, tree drift.",
        "Everything short of a build: resolution and declaration errors, every lint rule,\n"
        "drift from BUILD/tundravm.lock when it exists, the toolchain against the lock's,\n"
        "and with --tree a committed mkosi tree against what the image compiles to.\n"
        "Exit 1 on an error (or a drifted lock or tree); warnings are reported only.\n"
        "In GitHub Actions the findings are workflow annotations. --explain CODE says what\n"
        "a finding's code checks and how to fix it, an image's own component code through\n"
        "the image (docs/reference/lint.md lists the rest).",
        image,
        as_json,
    )
    check.add_argument(
        "--profile",
        action="append",
        default=None,
        metavar="P",
        help="Check this profile (repeatable; default: every profile).",
    )
    check.add_argument(
        "--tree", type=Path, default=None, metavar="DIR", help="A committed tree to compare."
    )
    check.add_argument(
        "--explain",
        action="append",
        default=None,
        metavar="CODE",
        help="Print what this finding code checks and how to fix it (repeatable); checks nothing.",
    )

    lock = command(
        "lock",
        _cmd_lock,
        "Resolve or check the lock: snapshot, sources, toolchain.",
        "Write BUILD/tundravm.lock: the image's section digests, a pin per source, the\n"
        "toolchain. Pins already locked are kept while their source is unchanged; --update\n"
        "resolves the named inputs again (every one when none is named; `toolchain` records\n"
        "the running toolchain). --check never writes and never touches the network: it\n"
        "prints the drift and exits 1 when the lock is stale or missing. A production build\n"
        "never changes the lock; a development build writes a missing one and re-pins\n"
        "changed Local sources.",
        image,
        as_json,
    )
    mode = lock.add_mutually_exclusive_group()
    mode.add_argument(
        "--update",
        nargs="*",
        default=None,
        metavar="INPUT",
        help="Resolve these inputs again (no name: all of them).",
    )
    mode.add_argument("--check", action="store_true", help="Report drift; exit 1 when stale.")

    build = command(
        "build",
        _cmd_build,
        "Build into an immutable build directory, with its manifest.",
        "Build one profile into BUILD/<image>/production/<id>/ (development/ for a\n"
        "non-production profile): payload.efi, qemu.raw and each --target's disk,\n"
        "measurements.json, sbom.spdx.json, inputs/, tree/, manifest.json (the identity;\n"
        "<id> is its digest), manifest.sig with --sign, observations.json. The directory\n"
        "appears atomically and is never written again; latest-production points at the\n"
        "newest. A production build needs the lock (`tundravm lock`) and refuses a stale\n"
        "one; a development build writes a missing one and re-pins changed Local sources.\n"
        "--tree-only writes the standalone mkosi project instead and builds nothing.",
        image,
    )
    which = build.add_mutually_exclusive_group()
    which.add_argument(
        "--profile", default=None, metavar="P", help="The profile (default: production)."
    )
    which.add_argument(
        "--dev",
        action="store_true",
        help="The dev profile (DevAccess): non-production, incremental.",
    )
    build.add_argument(
        "--target",
        action="append",
        default=None,
        metavar="T[,T]",
        help="Build these of the image's targets= (default: all of them); qemu is always built.",
    )
    build.add_argument(
        "--reproduce",
        action="store_true",
        help="Build again in an independent workspace and record the comparison; exit 1 "
        "when an artifact differs.",
    )
    build.add_argument(
        "--tree-only",
        type=Path,
        default=None,
        metavar="DIR",
        help="Only write the mkosi tree to DIR.",
    )
    build.add_argument(
        "--offline", action="store_true", help="No network: build only what the lock pins."
    )
    build.add_argument(
        "--sign",
        type=Path,
        default=None,
        metavar="KEY",
        help="Sign the manifest with this SSH key.",
    )
    build.add_argument(
        "--clean-cache",
        action="store_true",
        help="Drop the image's workspace first (fetched sources, mkosi's tools tree, its caches).",
    )
    build.add_argument("-v", "--verbose", action="store_true", help="Echo mkosi's output.")

    show_cmd = command(
        "show",
        _cmd_show,
        "Show the image as written and what it builds, or a build; --diff revisions or builds.",
        "Without BUILD: the image as its file wrote it (components with their keywords,\n"
        "services with their program, source, ports, hardening, volume, credentials and\n"
        "probe, profiles with what each changes), then what each profile builds: packages,\n"
        "sources, files, units, firewall, build steps; a profile beyond the one it extends.\n"
        "--json has the same sections and where each declaration came from. With BUILD (a\n"
        "build directory, an id prefix, `latest` or `latest-development`): the report\n"
        "`build` printed, the manifest's provenance, unchecked guarantees and boot probe\n"
        "checks. --units, --tree and --measurements narrow it. --diff prints the lines that\n"
        "differ: --diff alone compares git HEAD to the working tree; --diff REF compares REF\n"
        "to the working tree; --diff OLD..NEW or --diff OLD NEW compares two git revisions,\n"
        "two image files, or two builds.",
        as_json,
    )
    show_cmd.add_argument(
        "subject", nargs="?", default=None, metavar="BUILD", help="A build, or an image file."
    )
    part = show_cmd.add_mutually_exclusive_group()
    part.add_argument("--units", action="store_true", help="The unit files.")
    part.add_argument("--tree", action="store_true", help="The tree's files.")
    part.add_argument(
        "--measurements", action="store_true", help="The measurement records (a build)."
    )
    part.add_argument(
        "--diff",
        nargs="*",
        default=None,
        metavar="REF",
        help="Compare git revisions ([OLD [NEW]], OLD..NEW), two image files, or two builds.",
    )
    show_cmd.add_argument(
        "--files",
        action="store_true",
        help="Include the full list of generated files in each profile.",
    )
    show_cmd.add_argument(
        "--profile",
        action="append",
        default=None,
        metavar="P",
        help="Profiles of the image (repeatable; default: all).",
    )
    show_cmd.add_argument(
        "--dev", action="store_true", help="The image's dev profile (DevAccess), as build --dev."
    )
    show_cmd.add_argument(
        "--attr", default=None, metavar="NAME", help="The image's name in its file."
    )

    run = command(
        "run",
        _cmd_run,
        "Run a build locally as a named instance; list|status|logs|stop|mode|switch|probe.",
        "tundravm run [BUILD] --mode simulated|tdx [--dev] [--detach] [--probe]\n"
        "    boot qemu.raw through OVMF from its ESP on a snapshot (the build is never\n"
        "    written), forward every TCP port the image's firewall accepts or its services\n"
        "    declare (:8745 only where the key delivery listens) from 127.0.0.1, and write\n"
        "    .tundravm/instances/<image>-<n>/.\n"
        "    simulated: no TDX (KVM if usable, else TCG), verdicts are `simulated`; a\n"
        "      production build boots fail-closed (tdx-evidence.service refuses, no service\n"
        "      starts, nothing is delivered), a --dev build runs its services.\n"
        "    tdx: TDVF and a tdx-guest object; refused unless `doctor --for tdx` is ready.\n"
        "    --probe: wait for the dev build's boot probe, print its table, pin the host\n"
        "      keys its attested endpoint binds as known_hosts (for `tundravm ssh`), exit 1\n"
        "      on a failed check (a production build carries no probe).\n"
        "tundravm run list                list local instances and their ports\n"
        "tundravm run status [INSTANCE]   the process, control-plane and application readiness\n"
        "tundravm run logs [INSTANCE]     the serial console\n"
        "tundravm run stop [INSTANCE]     quit QEMU\n"
        "tundravm run mode [INSTANCE]     the security mode and what it means for evidence\n"
        "tundravm run switch INSTANCE MODE\n"
        "    put a firewall mode in force over the attested endpoint (signed by the pinned\n"
        "    operator); the switch is extended into RTMR3 and a window closes on its own\n"
        "tundravm run probe [INSTANCE]    the boot probe's checks; writes probe.json\n"
        "Pass `tundravm run ACTION --help` for focused help on one action.",
        as_json,
    )
    run.add_argument(
        "subject", nargs="?", default=None, metavar="BUILD|ACTION", help="A build, or an action."
    )
    run.add_argument(
        "instance", nargs="?", default=None, metavar="INSTANCE", help="The instance of an action."
    )
    run.add_argument(
        "target", nargs="?", default=None, metavar="MODE", help="The firewall mode of `switch`."
    )
    run.add_argument(
        "--mode", choices=instances.MODES, default=None, help="Security mode (required to start)."
    )
    run.add_argument(
        "--dev", action="store_true", help="The latest development build (default: production)."
    )
    run.add_argument(
        "--detach", action="store_true", help="Return once QEMU runs (default: show the console)."
    )
    run.add_argument(
        "--probe",
        action="store_true",
        help="Wait for the boot probe and print its checks (implies --detach).",
    )
    run.add_argument(
        "--timeout",
        type=float,
        default=instances.PROBE_TIMEOUT,
        metavar="SECONDS",
        help="How long --probe waits (default: %(default)s).",
    )
    run.add_argument("--memory", default="2G", help="Guest memory (default: %(default)s).")
    run.add_argument("--cpus", type=int, default=2, help="Guest CPUs (default: %(default)s).")

    dev_cmd = command(
        "dev",
        _cmd_dev,
        "Build the dev profile, boot it, probe it, follow its console; Ctrl-C stops it.",
        "The inner loop as one verb: `build --dev` (a missing lock written, changed Local\n"
        "sources re-pinned, the report printed), then `run --mode simulated --probe` on the\n"
        "build: the probe's table, then the console until Ctrl-C, which stops the instance\n"
        "and keeps the build. The latest development build is run as it is while nothing\n"
        "it was built from changed (the image, the lock, a Local source's content); one\n"
        "line says which changed, or which build it reuses. A build is incremental: mkosi\n"
        "keeps the base tree and the compiler caches under build/, and the next build\n"
        "says what it reused (`cached: packages (...)`). Exit 1 on a failed check, 0\n"
        "after the stop. --no-follow returns right after the probe, the instance running\n"
        "(scripts, CI); --mode tdx boots with TDX where `doctor --for tdx` is ready.",
        image,
    )
    dev_cmd.add_argument(
        "--mode",
        choices=instances.MODES,
        default="simulated",
        help="Security mode (default: %(default)s).",
    )
    dev_cmd.add_argument(
        "--no-follow",
        action="store_true",
        help="Return after the probe, the instance running (`tundravm run stop` ends it).",
    )

    deploy = command(
        "deploy",
        _cmd_deploy,
        "Deploy a build to Azure or GCP; list|status|logs|mode|switch|upgrade|rollback.",
        "tundravm deploy azure|gcp --build BUILD [--volume NAME=create:SIZE|existing:ID] [--plan]\n"
        "    publish the build's disk and start a TDX VM from it, with a receipt; every\n"
        "    volume the image declares needs --volume (GCP attaches it as tundravm-NAME,\n"
        "    Azure at the LUN of its place among the image's volumes). Settings come\n"
        "    from [tool.tundravm.gcp] (project, bucket, zone, machine_type) and\n"
        "    [tool.tundravm.azure] (storage_account, resource_group, location, vm_size,\n"
        "    gallery), or TUNDRAVM_GCP_* / TUNDRAVM_AZURE_*. BUILD is never guessed.\n"
        "    --plan prints each step and every cloud call in order and runs none of them.\n"
        "tundravm deploy list\n"
        "tundravm deploy status|logs|mode [INSTANCE]\n"
        "tundravm deploy switch INSTANCE MODE\n"
        "    put a firewall mode in force, as `run switch` does\n"
        "tundravm deploy upgrade INSTANCE --build BUILD --policy FILE [NAME=@FILE...]\n"
        "    the replacement workflow (GCP): launch the candidate, attest it and deliver its\n"
        "    credentials, stop the old one, move the volumes, deliver volume keys, wait until\n"
        "    ready\n"
        "tundravm deploy rollback INSTANCE --policy FILE [NAME=@FILE...]\n"
        "    the same back to the instance it replaced\n"
        "Pass `tundravm deploy ACTION --help` for focused help on one action.",
        as_json,
    )
    deploy.add_argument(
        "action",
        metavar="azure|gcp|ACTION",
        choices=(*deployments.CLOUDS, *DEPLOY_ACTIONS),
        help="Where to deploy, or an action.",
    )
    deploy.add_argument(
        "rest", nargs="*", metavar="ARG", help="INSTANCE, then NAME=@FILE credentials."
    )
    deploy.add_argument(
        "--build", default=None, metavar="BUILD", help="The build to deploy (required)."
    )
    deploy.add_argument(
        "--volume",
        action="append",
        default=[],
        metavar="NAME=create:SIZE|existing:ID",
        help="A disk for the image's volume NAME (repeatable).",
    )
    deploy.add_argument(
        "--policy",
        type=Path,
        default=None,
        metavar="FILE",
        help="The verifier policy (upgrade, rollback).",
    )
    deploy.add_argument(
        "--identity", type=Path, default=None, metavar="KEY", help="The operator's SSH key."
    )
    deploy.add_argument("--validator", default=None, metavar="ENDPOINT", help="A tdxs validator.")
    deploy.add_argument(
        "--plan", action="store_true", help="Print what the deploy would do; run nothing."
    )

    attest = command(
        "attest",
        _cmd_attest,
        "Verify an instance's evidence against a policy; delivers nothing.",
        "Ask the instance's attested endpoint (:8745) for evidence bound to a fresh nonce and\n"
        "check MRTD and RTMR0..2 against FILE: an operator-approved tundravm.policy/2 file, or\n"
        "a build's measurements.json (the record for the instance's platform). With\n"
        "--validator a tdxs validator judges the quote's signature and collateral; only then\n"
        "can it be `trusted`. Verdicts: trusted, partial, measurements-match,\n"
        "measurements-mismatch, simulated (accepted for a simulated instance), untrusted.\n"
        "Exit 0 when it passes.\n\n"
        + _wrapped(
            f"Channel: {bootstrap.CHANNEL}. The quote binds the nonce, the session's TLS key, "
            "the SSH host keys, the instance public key and each AttestedTLS port's "
            "certificate key; evidence with another nonce or key is refused. On success the "
            "host keys become known_hosts and the operator's SSH public key (--identity) goes "
            "over that session. --tls PORT also connects to the AttestedTLS listener on guest "
            "PORT and refuses unless the certificate it presents carries the key this same "
            "evidence binds for it; the verdict then shows the certificate's fingerprint. "
            "--issuer checks a quote from a tdxs issuer the operator relays instead, bound to "
            "no session."
        ),
        as_json,
    )
    attest.add_argument(
        "instance",
        nargs="?",
        default=None,
        metavar="INSTANCE",
        help="The instance (default: the single active instance).",
    )
    attest.add_argument(
        "--policy", type=Path, required=True, metavar="FILE", help="The verifier policy."
    )
    attest.add_argument(
        "--tls",
        type=int,
        default=None,
        metavar="PORT",
        help="An AttestedTLS port: check the certificate it presents against the binding.",
    )
    attest.add_argument(
        "--output",
        type=Path,
        default=None,
        metavar="REPORT",
        help="Write the record (tundravm.attestation/3).",
    )
    attest.add_argument(
        "--identity",
        type=Path,
        default=None,
        metavar="KEY",
        help="The SSH key to hand over on success (default: ~/.ssh/id_ed25519 if present).",
    )
    attest.add_argument(
        "--issuer",
        default=None,
        metavar="ENDPOINT",
        help="unix:PATH or tcp://HOST:PORT instead of the attested endpoint.",
    )
    attest.add_argument(
        "--validator",
        default=None,
        metavar="ENDPOINT",
        help="A tdxs validator (unix:PATH or tcp://HOST:PORT).",
    )

    secrets = command(
        "secrets",
        _cmd_secrets_help,
        "Deliver secrets (including volume keys) or rotate volume ownership after attestation.",
        "tundravm secrets deliver INSTANCE [--policy FILE] NAME=@FILE...\n"
        "    verify again (with --policy FILE or the policy of the last `attest`), then write\n"
        "    each value where the image declares it (a Secret: /run/tundravm/credentials/NAME,\n"
        "    0600, including encrypted volume keys); a production build needs `trusted`.\n"
        "tundravm secrets rotate INSTANCE --identity KEY\n"
        "    hand operator-owned encrypted volumes to another SSH key, signed by the owner's.\n\n"
        + _wrapped(
            f"Channel: {bootstrap.CHANNEL}, verified afresh by each command. Values travel in "
            "that session's request bodies only: never on argv, in a log, a tree, a manifest "
            "or a receipt. An image with an operator-pushed encrypted volume takes writes signed "
            "by one SSH key, its owner, pinned in the volume's header by the first signed write: "
            "each command signs with the key the last `attest` used (--identity)."
        ),
    )
    verbs = secrets.add_subparsers(dest="secrets_command", required=True, metavar="deliver|rotate")
    for name, help_text in (
        ("deliver", "Deliver NAME=@FILE credentials (including volume keys)."),
        ("rotate", "Hand operator-owned encrypted volumes to another SSH key."),
    ):
        action = verbs.add_parser(
            name,
            help=help_text,
            description=_wrapped(f"{help_text} Channel: {bootstrap.CHANNEL}."),
            parents=[common],
        )
        action.add_argument("instance", metavar="INSTANCE")
        if name == "deliver":
            action.set_defaults(handler=_cmd_deliver)
            action.add_argument(
                "--policy",
                type=Path,
                default=None,
                metavar="FILE",
                help="The verifier policy (defaults to the policy of the last `attest`).",
            )
            action.add_argument(
                "values", nargs="+", metavar="NAME=@FILE", help="A secret and the file holding it."
            )
        else:
            action.set_defaults(handler=_cmd_rotate)
            action.add_argument(
                "--identity",
                type=Path,
                required=True,
                metavar="KEY",
                help="The new owner's SSH private key (KEY.pub beside it).",
            )
        action.add_argument(
            "--validator", default=None, metavar="ENDPOINT", help="A tdxs validator."
        )

    verify = command(
        "verify",
        _cmd_verify,
        "Check a build directory against its manifest.",
        "Offline: the manifest is canonical and its id is its digest and the directory's\n"
        "name; every artifact, input and the tree hash to what it records, and nothing else\n"
        "is there; the UKI and its root hash are the recorded ones. Each check is ok, failed,\n"
        "missing or unchecked. A signature is checked with --allowed-signers (an OpenSSH\n"
        "allowed-signers file, namespace tundravm-manifest); --require-signature fails\n"
        "without a good one. --rebuild builds the recorded inputs again in an independent\n"
        "workspace and compares (it runs the project's code). Exit 1 when a check fails.",
        as_json,
    )
    verify.add_argument(
        "build", metavar="BUILD", help="A build directory, an id prefix, or `latest`."
    )
    verify.add_argument(
        "--require-signature", action="store_true", help="Fail without a valid signature."
    )
    verify.add_argument(
        "--allowed-signers", type=Path, default=None, metavar="FILE", help="Who may sign."
    )
    verify.add_argument("--rebuild", action="store_true", help="Rebuild independently and compare.")
    verify.add_argument(
        "--attr", default=None, metavar="NAME", help="--rebuild: the image's name in its file."
    )
    verify.add_argument(
        "--pythonpath",
        action="append",
        default=None,
        metavar="DIR",
        help="--rebuild: extra import directory for the image file (repeatable).",
    )

    convert = command(
        "convert",
        _cmd_convert,
        "Turn an mkosi tree or systemd unit files into source.",
        "--from systemd: unit files (a file, or a directory) as an Image file, one Service per\n"
        "service with its drop-ins, timer or socket; where a unit differs from what the image\n"
        "implies a note says so, and what no slot holds is reported. --from mkosi: the tree\n"
        "resolved by mkosi itself, as an Image file, then a report with one line per setting\n"
        "the tree sets: kept (the image's tree resolves it to the same value), mapped (the\n"
        "slot that carries it), defaulted (the opinion that replaced it) or refused (why\n"
        "nothing carries it). Save the file beside the tree: its paths are relative to it.\n"
        "Parsing a tree runs its executable mkosi.version or mkosi.configure: refused unless\n"
        "--allow-scripts. --json prints the source and the report as one object.",
        as_json,
    )
    convert.add_argument("path", type=Path, metavar="PATH")
    convert.add_argument(
        "--from", dest="source", choices=("mkosi", "systemd"), required=True, help="What PATH is."
    )
    convert.add_argument(
        "--allow-scripts",
        action="store_true",
        help="Let mkosi run the tree's scripts while parsing.",
    )

    doctor = command(
        "doctor",
        _cmd_doctor,
        "Report what this host can build, run, deploy and verify.",
        "One row per capability: ready, blocked, optional, unavailable or unsupported, then\n"
        "a fix: block, the one command that clears each row (apt packages on Debian or\n"
        "Ubuntu). --for limits it to one: build, run (simulated), tdx, azure, gcp. Exit 1\n"
        "when a build row (or, with --for, a row of that area) is blocked. build:go and\n"
        "build:dotnet never block (tundravm fetches pinned Go and .NET toolchains); build:rustup\n"
        "blocks only when IMAGE has a Cargo source that pins a Rust toolchain.",
        image,
        as_json,
    )
    doctor.add_argument(
        "--for", dest="area", choices=DOCTOR_AREAS, default=None, help="One capability."
    )

    ssh_cmd = command(
        "ssh",
        _cmd_ssh,
        "Log in to an instance as its image's login, with the host key attest pinned.",
        "tundravm ssh INSTANCE [--login NAME] [--identity KEY] [--print] [COMMAND ...]\n\n"
        + _wrapped(
            "Run ssh against the instance's address and port from its receipt (a local "
            "instance's forward), checking the host key strictly against the known_hosts the "
            "last passing `attest` wrote (a local boot's probe pins the same keys), which it "
            "refuses without. The account is the image's one Login; --login names another, a "
            "ContainerSsh user on its own port, or root on a development build. The key is "
            "the one `attest --identity` recorded, else ssh's defaults. COMMAND and its words "
            "go to the login's program as typed, and none lists its commands; a terminal gets "
            "-t when COMMAND is empty or the build is a development one, and anything else "
            "(a script, CI) gets BatchMode, so nothing waits on a prompt. A guest that stops "
            "answering for 30s ends the session. --print prints the ssh command line instead "
            "of running it."
        ),
    )
    ssh_cmd.add_argument(
        "instance",
        nargs="?",
        default=None,
        metavar="INSTANCE",
        help="The instance (default: the single active instance).",
    )
    ssh_cmd.add_argument(
        "remote",
        nargs=argparse.REMAINDER,
        action=_RemoteCommand,
        metavar="COMMAND",
        help="The login's command and its words (none: the program lists its commands).",
    )
    ssh_cmd.add_argument(
        "--login",
        default=None,
        metavar="NAME",
        help="The account (default: the one Login; root on a development build).",
    )
    ssh_cmd.add_argument(
        "--identity",
        type=Path,
        default=None,
        metavar="KEY",
        help="The SSH key (default: the one `attest --identity` recorded).",
    )
    ssh_cmd.add_argument(
        "--print",
        dest="print_only",
        action="store_true",
        help="Print the ssh command line; run nothing.",
    )

    clean_cmd = command(
        "clean",
        _cmd_clean,
        "Reclaim disk space from stopped instances, older builds and caches.",
        "Remove stopped local instances under .tundravm/instances and older build directories\n"
        "under build/ while keeping the latest production and development build of each image\n"
        "(override with --keep N or --all). Running local QEMU instances are never deleted.\n"
        "--workspaces also removes mkosi .work/ directories; --cache also removes\n"
        "~/.cache/tundravm. Pass --dry-run to inspect space without deleting anything.",
        as_json,
    )
    clean_cmd.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        help="Report what would be removed and how much space it frees; delete nothing.",
    )
    clean_cmd.add_argument(
        "--keep",
        type=int,
        default=1,
        metavar="N",
        help="Newest builds to keep per image and profile kind (default: %(default)s).",
    )
    clean_cmd.add_argument(
        "--workspaces",
        action="store_true",
        help="Also remove mkosi build workspaces (build/<image>/.work).",
    )
    clean_cmd.add_argument(
        "--cache",
        action="store_true",
        help="Also remove the user cache (~/.cache/tundravm).",
    )
    clean_cmd.add_argument(
        "--all",
        dest="clean_all",
        action="store_true",
        help="Remove all builds (--keep 0) and mkosi workspaces.",
    )
    return parser


# ── shared ───────────────────────────────────────────────────────────────


def _wrapped(text: str) -> str:
    """*text* wrapped for a raw-formatted description."""
    return textwrap.fill(text, width=86)


def _settings(args: argparse.Namespace) -> Settings:
    return settings(getattr(args, "image", None))


def _loaded(args: argparse.Namespace, found: Settings) -> RecipeFile:
    if found.image is None:
        raise ValidationError(
            "No image file: pass IMAGE.",
            hint='Or name it in pyproject.toml ([tool.tundravm] image = "image.py"), or set '
            "TUNDRAVM_IMAGE.",
        )
    extra = [os.getcwd(), *(getattr(args, "pythonpath", None) or [])]
    loaded = load_file(found.image, attribute=getattr(args, "attr", None), extra_paths=extra)
    if found.backend is not None and (
        loaded.backend is None or loaded.backend.name != found.backend
    ):
        loaded.backend = Backend(cast(BackendKind, found.backend)).build_backend()
        loaded.image = None
    return loaded


def _lowered(loaded: RecipeFile, found: Settings) -> Lowered:
    return replace(loaded.lowered(), lock_file=found.lockfile, build_dir=found.build)


def _locked(found: Settings) -> Lock | None:
    return read_lock(found.lockfile) if found.lockfile.is_file() else None


def _profiles(img: Lowered, given: Sequence[str] | None) -> tuple[str, ...]:
    if not given:
        return img.profile_names
    img.select(given)
    return tuple(dict.fromkeys(given))


def _err(text: str) -> None:
    print(text, file=sys.stderr)


# ── new ──────────────────────────────────────────────────────────────────


def _cmd_new(args: argparse.Namespace, out: TextIO) -> int:
    name = args.name
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", name):
        raise ValidationError(
            f"Invalid project name {name!r}.",
            hint="Use lowercase letters, digits, `-` and `_`, starting with a letter.",
        )
    root = Path(name)
    if root.exists() and any(root.iterdir()):
        raise ValidationError(f"{root} exists and is not empty.", hint="Pick another NAME.")
    stem = name.replace("-", "_")
    filename = f"{stem}.py"
    source = scaffold.tundravm_source()
    files: dict[Path, str] = {
        root / filename: render_recipe_template(title=name, filename=filename, release="trixie"),
        root / "tests" / f"test_{stem}.py": render_test_module(filename=filename),
        root / "pyproject.toml": render_pyproject(name=name, recipe=filename, source=source),
        root / "README.md": render_readme(title=name, filename=filename, tests=True),
        root / ".gitignore": GITIGNORE_BLOCK,
    }
    if args.ci:
        files[root / WORKFLOW_PATH] = render_workflow()
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"created {path}", file=out)
    if source.note is not None:
        print(f"note: {source.note}", file=out)
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        loaded = load_file(root / filename, extra_paths=[os.getcwd()])
    finally:
        sys.dont_write_bytecode = keep
    report = check_report(loaded.recipe, loaded.image, variants=loaded.variants)
    codes = sorted({d.code for d in report})
    detail = f" ({', '.join(codes)})" if codes else ""
    print(f"check {filename}: {render_summary(report)}{detail}", file=out)
    steps = (("cd " + name, ""), ("uv sync", ""), *scaffold.FIRST_STEPS)
    lines = scaffold.render_steps(steps, "  ").splitlines()
    print("next:", *(line.rstrip() for line in lines), sep="\n", file=out)
    return EXIT_OK


# ── check ────────────────────────────────────────────────────────────────


def _cmd_check(args: argparse.Namespace, out: TextIO) -> int:
    found = _settings(args)
    if args.explain:
        print(_explained(args, found), file=out)
        return EXIT_OK
    loaded = _loaded(args, found)
    names = loaded.variants
    if args.profile:
        unknown = [name for name in args.profile if name not in loaded.variants]
        if unknown:
            raise ValidationError(
                f"Unknown profile(s): {', '.join(unknown)}.",
                hint=f"Profiles: {', '.join(loaded.variants)}.",
            )
        names = tuple(dict.fromkeys(args.profile))
    locked = _locked(found)
    diagnostics = check_report(
        loaded.recipe, None, variants=names, lock=found.lockfile if locked else NO_LOCK
    )
    resolved = not any(d.severity == "error" for d in diagnostics)
    if locked is None:
        pins = lock_pins(_lowered(loaded, found).select(names)) if resolved else ""
        _err(
            f"note: no lockfile at {found.lockfile}: `{lock_command()}` "
            f"{f'pins {pins}' if pins else 'writes it'}; a production build stops without it "
            "(error lock-missing)"
        )
    elif resolved:
        diagnostics.extend(lock_status(loaded.recipe, locked, variants=names))
        diagnostics.extend(_toolchain(loaded.backend, locked))
    drift = None
    if args.tree is not None and resolved and not Path(args.tree).is_dir():
        diagnostics.append(
            Diagnostic(
                "tree-drift",
                "error",
                f"{args.tree} is not a directory: there is no committed tree to compare",
                subject=args.tree,
                hint=f"Write it with `tundravm build --tree-only {args.tree}` and commit it.",
            )
        )
    elif args.tree is not None and resolved:
        img = _lowered(loaded, found)
        drift = diff_against(img, args.tree, profiles=names)
        for change in drift.changes:
            diagnostics.append(
                Diagnostic(
                    "tree-drift",
                    "error",
                    _TREE_DRIFT[change.status].format(tree=args.tree),
                    subject=change.path,
                    hint=f"Rewrite it with `tundravm build --tree-only {args.tree}` and review "
                    "the diff.",
                )
            )
    bad = failing(diagnostics)
    if args.json:
        payload = {
            "diagnostics": [d.to_dict() for d in diagnostics],
            "summary": summarize(diagnostics),
            "tree": None if drift is None else drift.to_dict(),
            "passed": not bad,
        }
        print(json_report("check", payload), file=out)
        return EXIT_FAILURE if bad else EXIT_OK
    annotate = in_github_actions()
    color = _style.enabled(out)
    if annotate:
        print(render_github(diagnostics, found.image or ""), file=out)
    else:
        print(_style.style_check_output(render(diagnostics), color=color), file=out)
    if drift is not None and drift.is_clean:
        print(_style.green(f"tree {args.tree} is up to date", color=color), file=out)
    declared = component_rules(component_classes(loaded.recipe))
    if not annotate and (explained := explain_command(diagnostics, declared, image=args.image)):
        print(_style.dim(explained, color=color), file=out)
    return EXIT_FAILURE if bad else EXIT_OK


def _explained(args: argparse.Namespace, found: Settings) -> str:
    """``check --explain``: tundravm's codes and the shipped components' as they are; a code
    neither has is looked up in the components of the image, given or the project's."""
    shipped = shipped_rules()
    if found.image is None or all(code in RULES or code in shipped for code in args.explain):
        return explain(args.explain, shipped)
    loaded = _loaded(args, found)
    return explain(args.explain, {**component_rules(component_classes(loaded.recipe)), **shipped})


_TREE_DRIFT = {
    "added": "missing from {tree}: the image compiles it",
    "removed": "in {tree}, but the image does not compile it",
    "modified": "modified in {tree}: differs from what the image compiles to",
    "mode": "mode differs in {tree} from what the image compiles to",
}
"""A ``tree-drift`` message per status: the committed tree is the old side of the diff."""


def _toolchain(backend: BuildBackend | None, locked: Lock) -> tuple[Diagnostic, ...]:
    recorded = locked.lockfile.toolchain
    if recorded is None:
        return ()
    return toolchain_drift(recorded, running_toolchain(backend, locked=recorded))


# ── lock ─────────────────────────────────────────────────────────────────


def _cmd_lock(args: argparse.Namespace, out: TextIO) -> int:
    found = _settings(args)
    loaded = _loaded(args, found)
    img = _lowered(loaded, found)
    path = found.lockfile
    if args.check:
        if not path.is_file():
            return _no_lockfile(args, path, out)
        drift = img.select(img.profile_names).lock_status(path)
        if args.json:
            print(
                json_report(
                    "lock",
                    {
                        "path": str(path),
                        "clean": drift.is_clean,
                        "drift": [] if drift.is_clean else drift.render().splitlines(),
                    },
                ),
                file=out,
            )
        else:
            print(drift.github(path) if in_github_actions() else drift.render(), file=out)
        return EXIT_OK if drift.is_clean else EXIT_FAILURE
    previous = read_lock(path) if path.is_file() else None
    update: tuple[str, ...] = ()
    if args.update is not None:
        update = tuple(args.update) or tuple(img.lock_sources())
    sources = found.build / img.image_id / builds.WORK / SOURCES_DIRNAME
    locked = lock_image(img, img.profile_names, previous=previous, update=update, sources=sources)
    write_lock(locked, path)
    if args.json:
        print(
            json_report(
                "lock",
                {"path": str(path), "image_digest": locked.image_digest, "updated": list(update)},
            ),
            file=out,
        )
        return EXIT_OK
    print(f"locked {path}", file=out)
    for line in _pinned(locked):
        print(line, file=out)
    return EXIT_OK


def _pinned(locked: Lock) -> list[str]:
    """What *locked* pins: the snapshot, each source's ref and pin (the build report's
    sources table) and the toolchain."""
    lockfile = locked.lockfile
    lines = []
    distribution = lockfile.image.get("distribution")
    if isinstance(distribution, dict) and distribution.get("snapshot"):
        lines.append(f"  snapshot: {distribution.get('base')} {distribution['snapshot']}")
    sources = [
        {
            "name": fetch.name or fetch.source,
            "kind": fetch.kind,
            "ref": fetch.ref,
            "pin": fetch.digest,
        }
        for fetch in lockfile.fetches
    ]
    lines.extend(f"  {line}" for line in show.sources_table(sources, ("kind", "ref", "pin")))
    lines.extend(
        f"  repository: {item.name} InRelease {item.sha256[:12]} {item.date}"
        for item in lockfile.repositories
    )
    recorded = lockfile.toolchain
    if recorded is not None and recorded.mkosi is not None:
        lines.append(f"  toolchain: {recorded.summary()}")
    return lines


def _no_lockfile(args: argparse.Namespace, path: Path, out: TextIO) -> int:
    """``lock --check`` without a lockfile: drift like any other, exit 1."""
    line = f"no lockfile at {path}: run `{lock_command()}` and commit it"
    if args.json:
        print(json_report("lock", {"path": str(path), "clean": False, "drift": [line]}), file=out)
    elif in_github_actions():
        message = f"No lockfile at {path}. Run `{lock_command()}` and commit the lockfile."
        print(workflow_command("error", message, title="lock drift"), file=out)
    else:
        print(line, file=out)
    return EXIT_FAILURE


# ── build ────────────────────────────────────────────────────────────────


def _service_ports(loaded: RecipeFile, profile: str) -> tuple[int, ...]:
    """The TCP ports *profile*'s services and units say they listen on (``ports=``)."""
    found: set[int] = set()
    for item in resolve(loaded.recipe, variant=profile).items:
        for port in getattr(item, "ports", ()) or ():
            number = port if isinstance(port, int) else getattr(port, "number", None)
            if isinstance(number, int) and getattr(port, "protocol", "tcp") == "tcp":
                found.add(number)
    return tuple(sorted(found))


def _cmd_build(args: argparse.Namespace, out: TextIO) -> int:
    found = _settings(args)
    loaded = _loaded(args, found)
    img = _lowered(loaded, found)
    targets = builds.parse_targets(args.target)
    if args.tree_only is not None:
        if args.reproduce or args.sign or args.offline or args.clean_cache:
            raise ValidationError(
                "--tree-only builds nothing: --reproduce, --sign, --offline and --clean-cache "
                "do not apply.",
                hint="Drop them, or drop --tree-only.",
            )
        profiles = None
        if args.profile or args.dev:
            profiles = [builds.choose_profile(img, args.profile, dev=args.dev)]
        if targets is not None:
            for name in profiles or img.profile_names:
                img = replace(
                    img,
                    targets={**dict(img.targets), name: builds.choose_targets(img, name, targets)},
                )
        if _locked(found) is not None:
            img = replace(img, lock_file=found.lockfile)
        else:
            _err(
                f"note: no lockfile at {found.lockfile}: the tree builds its sources unpinned "
                f"and drifts once they are; run `{lock_command()}`, then write it again"
            )
        argv = builds.export_tree(img, profiles, args.tree_only)
        print(f"wrote {args.tree_only}", file=out)
        for name, options in zip(profiles or img.profile_names, argv, strict=True):
            words = ("mkosi -C", str(args.tree_only), options, "build")
            print(f"  {name}: {' '.join(word for word in words if word)}", file=out)
        return EXIT_OK
    profile = builds.choose_profile(img, args.profile, dev=args.dev)
    outcome = _build(
        loaded,
        img,
        found,
        profile,
        out,
        targets=targets,
        offline=args.offline,
        reproduce=args.reproduce,
        sign=args.sign,
        clean_cache=args.clean_cache,
        verbose=args.verbose,
    )
    if outcome.reproduction is not None:
        rec = outcome.reproduction
        detail = ", ".join(rec.get("differ") or ()) or rec.get("error", "")
        print(f"reproduction: {rec['state']}" + (f" ({detail})" if detail else ""), file=out)
        if rec["state"] != "matched":
            return EXIT_FAILURE
    return EXIT_OK


def _build(
    loaded: RecipeFile,
    img: Lowered,
    found: Settings,
    profile: str,
    out: TextIO,
    *,
    targets: Sequence[str] | None = None,
    offline: bool = False,
    reproduce: bool = False,
    sign: Path | None = None,
    clean_cache: bool = False,
    verbose: bool = False,
) -> builds.Outcome:
    """Build *profile* with progress on stderr, then print what ``build`` prints: the lock
    changes, the directory, its report and what it does not check."""
    if img.backend is None:
        raise ValidationError(
            "No build backend.", hint="Set TUNDRAVM_BACKEND or [tool.tundravm] backend."
        )
    reporter = TextReporter(sys.stderr, verbose=verbose)
    try:
        outcome = builds.build(
            img,
            root=found.build,
            profile=profile,
            targets=targets,
            offline=offline,
            reproduce=reproduce,
            sign_key=sign,
            clean_cache=clean_cache,
            reporter=reporter,
            ports=_service_ports(loaded, profile),
        )
    finally:
        reporter.close()
    result = outcome.build
    for name in outcome.repinned:
        print(f"lock: {name} re-pinned, local source changed", file=out)
    if outcome.lock_written:
        print(f"lock written: {found.lockfile} (commit it)", file=out)
    reused = None if outcome.cache is None else builds.cache_summary(outcome.cache)
    if reused is not None:
        print(f"{reused[0]}: {reused[1]}", file=out)
    state = "built" if outcome.created else "already built (identical; left untouched)"
    print(f"{state} {result.path}", file=out)
    for line in show.render_report(show.report(result)):
        print(line, file=out)
    for item in result.manifest.get("unchecked", ()):
        print(f"  unchecked: {item}", file=out)
    return outcome


# ── show ─────────────────────────────────────────────────────────────────


def _is_image(subject: str | None) -> bool:
    return subject is not None and subject.endswith(".py") and Path(subject).is_file()


def _cmd_show(args: argparse.Namespace, out: TextIO) -> int:
    if args.diff is not None:
        return _show_diff(args, out)
    if _is_image(args.subject) or (args.subject is None and _project_image()):
        return _show_image(args, out)
    if args.dev:
        what = f"{args.subject} is a build" if args.subject else "there is no image here"
        raise ValidationError(
            f"--dev selects an image's dev profile, and {what}.",
            hint="Drop --dev: `tundravm show latest-development` is the latest dev build.",
        )
    if args.profile:
        raise ValidationError(
            "--profile selects profiles of an image file, not of a build.", hint="Drop it."
        )
    found = settings(None)
    build = builds.resolve(args.subject, root=found.build, image=None)
    if args.units:
        units = show.build_units(build)
        print(
            json_report("show", {"units": units}) if args.json else show.render_units(units),
            file=out,
        )
    elif args.tree:
        rows = show.build_tree(build)
        print(
            json_report("show", {"tree": rows}) if args.json else show.render_files(rows), file=out
        )
    elif args.measurements:
        records = show.build_measurements(build)
        print(
            json_report("show", {"measurements": records})
            if args.json
            else _style.style_measurements_output(
                show.render_measurements(records), color=_style.enabled(out)
            ),
            file=out,
        )
    else:
        rendered = show.render_build(build)
        print(
            json_report("show", show.build_report(build))
            if args.json
            else _style.style_show_output(rendered, color=_style.enabled(out)),
            file=out,
        )
    return EXIT_OK


def _diff_target_image(args: argparse.Namespace) -> Path:
    """Resolve the image file a git-backed ``show --diff`` operates on."""
    if args.subject is not None:
        if not _is_image(args.subject):
            raise ValidationError(
                f"{args.subject!r} is not an image file.",
                hint="Pass an existing .py image file before `--diff`, e.g. "
                "`tundravm show image.py --diff HEAD~1`.",
            )
        return Path(args.subject)
    found = settings(None)
    if found.image is None:
        raise ValidationError(
            "No image file found for `--diff`.",
            hint="Pass the image file before `--diff` (`tundravm show image.py --diff HEAD~1`) "
            "or configure [tool.tundravm] image in pyproject.toml.",
        )
    return found.image


def _is_git_ref(ref: str, root: Path | None) -> bool:
    """Whether *ref* names a git revision or ``REF:path.py`` in *root* (and not a build name)."""
    if root is None:
        return False
    if (pair := _git.split_ref_path(ref)) is not None:
        return _git.resolve_commit(root, pair[0]) is not None
    if ref in ("latest", "latest-development") or Path(ref).exists():
        return False
    return _git.resolve_commit(root, ref) is not None


def _git_image_report(
    args: argparse.Namespace,
    root: Path,
    spec: str,
    default_image: Path,
) -> dict[str, object]:
    """Load an image report from git revision *spec* (``REF`` or ``REF:path.py``)."""
    pair = _git.split_ref_path(spec)
    if pair is not None:
        ref, rel_str = pair
        rel = Path(rel_str)
        label = spec
    else:
        ref = spec
        try:
            rel = default_image.resolve().relative_to(root)
        except ValueError as exc:
            raise ValidationError(
                f"Image file {default_image} is outside git repository {root}.",
                hint="Run from inside the repository or pass two image file paths to `--diff`.",
            ) from exc
        label = f"{ref}:{show._shown(default_image)}"
    with _git.checkout_image(root, ref, rel) as extracted:
        report = _image_report(args, extracted)[0]
    report["file"] = label
    return report


def _expand_diff_range(spec: str, root: Path | None) -> list[str] | None:
    """Split git range syntax ``OLD..NEW`` or ``OLD...NEW`` into two revisions."""
    if "..." in spec:
        left, _, right = spec.partition("...")
        left_ref = left or "HEAD"
        right_ref = right or "HEAD"
        if root is None:
            raise ValidationError(
                f"Cannot resolve git range {spec!r} outside a git repository.",
                hint="Run inside a git repository, or compare two image files or builds.",
            )
        base = _git.merge_base(root, left_ref, right_ref)
        if base is None:
            raise ValidationError(
                f"Could not find a merge-base for git range {spec!r}.",
                hint="Check both revisions exist, or use `OLD..NEW` to compare them directly.",
            )
        return [base, right_ref]
    if ".." in spec:
        left, _, right = spec.partition("..")
        return [left or "HEAD", right or "HEAD"]
    return None


def _require_git_root(path: Path, message: str) -> Path:
    root = _git.repo_root(path)
    if root is None:
        raise ValidationError(
            message,
            hint="Pass two image files or two builds: `tundravm show --diff OLD NEW`.",
        )
    return root


def _diff_against_working_tree(
    args: argparse.Namespace, ref: str, *, bare: bool
) -> tuple[dict[str, object], str]:
    target = _diff_target_image(args)
    reason = (
        "`tundravm show --diff` with no arguments compares git HEAD to the working tree, "
        "but this directory is not in a git repository."
        if bare
        else f"Cannot compare git revision {ref!r} outside a git repository."
    )
    root = _require_git_root(target, reason)
    old = _git_image_report(args, root, ref, target)
    new = _image_report(args, target)[0]
    diff = show.diff_images(old, new)
    return diff, show.render_image_diff(diff)


def _diff_two(
    args: argparse.Namespace, left_ref: str, right_ref: str
) -> tuple[dict[str, object], str]:
    left_img, right_img = _is_image(left_ref), _is_image(right_ref)
    if left_img and right_img:
        old, new = (_image_report(args, Path(ref))[0] for ref in (left_ref, right_ref))
        diff = show.diff_images(old, new)
        return diff, show.render_image_diff(diff)
    if left_img or right_img:
        img_path = Path(left_ref if left_img else right_ref)
        other = right_ref if left_img else left_ref
        root = _git.repo_root(img_path)
        if not _is_git_ref(other, root):
            raise ValidationError(
                "--diff compares two image files or two builds, not one of each.",
                hint="Build the image (`tundravm build`), then compare the two builds.",
            )
        assert root is not None
        loaded_img = _image_report(args, img_path)[0]
        loaded_git = _git_image_report(args, root, other, img_path)
        old, new = (loaded_img, loaded_git) if left_img else (loaded_git, loaded_img)
        diff = show.diff_images(old, new)
        return diff, show.render_image_diff(diff)
    probe_root = _git.repo_root(Path(args.subject) if args.subject else Path.cwd())
    if args.subject is not None or (
        _is_git_ref(left_ref, probe_root) and _is_git_ref(right_ref, probe_root)
    ):
        target = _diff_target_image(args)
        git_root = _require_git_root(
            target, "Cannot compare git revisions outside a git repository."
        )
        old = _git_image_report(args, git_root, left_ref, target)
        new = _git_image_report(args, git_root, right_ref, target)
        diff = show.diff_images(old, new)
        return diff, show.render_image_diff(diff)
    if args.dev or args.profile:
        raise ValidationError(
            "--dev and --profile select profiles of image files; a build is one profile.",
            hint="Drop them, or name the builds: `latest` and `latest-development`.",
        )
    found = settings(None)
    old_build, new_build = (
        builds.resolve(ref, root=found.build, image=None) for ref in (left_ref, right_ref)
    )
    diff = show.diff_builds(old_build, new_build)
    return diff, show.render_diff(diff)


def _show_diff(args: argparse.Namespace, out: TextIO) -> int:
    """``--diff [OLD [NEW]]``: git revisions, two image files, or two builds."""
    raw = list(args.diff)
    if len(raw) > 2:
        raise ValidationError(
            "--diff takes at most two references: [OLD [NEW]].",
            hint="Use `tundravm show --diff [REF]`, `--diff OLD..NEW`, or `--diff OLD NEW`.",
        )
    if len(raw) == 1 and ".." in raw[0]:
        target = _diff_target_image(args)
        expanded = _expand_diff_range(raw[0], _git.repo_root(target))
        assert expanded is not None
        raw = expanded
    if not raw:
        diff, text = _diff_against_working_tree(args, "HEAD", bare=True)
    elif len(raw) == 1:
        if _is_image(raw[0]):
            raise ValidationError(
                f"--diff with one image file ({raw[0]}) needs a second file or git revision.",
                hint=f"Use `tundravm show {raw[0]} --diff HEAD` or "
                f"`tundravm show --diff OLD.py {raw[0]}`.",
            )
        diff, text = _diff_against_working_tree(args, raw[0], bare=False)
    else:
        diff, text = _diff_two(args, raw[0], raw[1])
    rendered = (
        json_report("show", {"diff": diff})
        if args.json
        else _style.style_diff_output(text, color=_style.enabled(out))
    )
    print(rendered, file=out)
    return EXIT_OK


def _resolve_build(ref: str | None, found: Settings, *, dev: bool) -> builds.Build:
    """BUILD, else the latest production (with *dev*, development) build."""
    if dev and ref is not None:
        raise ValidationError(
            "--dev picks the latest development build; BUILD already names one.",
            hint="Drop --dev, or drop BUILD.",
        )
    return builds.resolve(ref, root=found.build, image=None, dev=dev)


def _project_image() -> bool:
    return settings(None).image is not None


def _image_report(
    args: argparse.Namespace, path: Path | None
) -> tuple[dict[str, object], RecipeFile, Lowered, tuple[str, ...]]:
    """The dry run of the image file at *path* (``None``: the project's) for the profiles
    ``--profile`` or ``--dev`` select, with what it was made from."""
    if args.dev and args.profile:
        raise ValidationError(
            "--profile and --dev choose the profile twice.", hint="Pass one of them."
        )
    args.image = path
    found = _settings(args)
    loaded = _loaded(args, found)
    img = _lowered(loaded, found)
    given = [builds.choose_profile(img, None, dev=True)] if args.dev else args.profile
    names = show.ordered_profiles(loaded.variants, _profiles(img, given or ()))
    report = show.image_report(
        img,
        names,
        file=found.image,
        declared=loaded.declared,
        recipe=loaded.recipe,
        bindings=loaded.bindings,
    )
    return report, loaded, img, names


def _show_image(args: argparse.Namespace, out: TextIO) -> int:
    if args.measurements:
        raise ValidationError(
            "An image has no measurements until it is built.",
            hint="Run `tundravm build`, then `tundravm show latest --measurements`.",
        )
    report, loaded, img, names = _image_report(args, Path(args.subject) if args.subject else None)
    locked = _locked(_settings(args))
    if args.units:
        units = show.image_units(img, names, locked)
        egress = show.image_egress(loaded.recipe, names[0])
        text = f"{show.render_units(units)}\n\n{show.render_egress(egress)}"
        print(
            json_report("show", {"units": units, "egress": egress}) if args.json else text, file=out
        )
        return EXIT_OK
    if args.tree:
        rows = show.image_tree(img, names, locked)
        print(
            json_report("show", {"tree": rows}) if args.json else show.render_files(rows), file=out
        )
        return EXIT_OK
    if args.json:
        report["provenance"] = show.provenance(loaded.recipe, names, declared=loaded.declared)
        print(json_report("show", report), file=out)
    else:
        rendered = show.render_image(report, show_files=getattr(args, "files", False))
        print(_style.style_show_output(rendered, color=_style.enabled(out)), file=out)
    return EXIT_OK


# ── run ──────────────────────────────────────────────────────────────────


_AUTO_SELECT_ACTIONS = frozenset({"status", "logs", "stop", "mode", "probe"})


def _instance(
    found: Settings,
    name: str | None,
    verb: str,
    action: str,
    *,
    platform: Literal["qemu", "cloud"] | None = None,
) -> instances.Instance:
    if not name:
        if action in _AUTO_SELECT_ACTIONS:
            chosen = instances.select_single(found.instances, platform=platform)
            if chosen is not None:
                _err(f"using {chosen.id}")
                return chosen
        known = [inst.id for inst in instances.list_instances(found.instances, platform=platform)]
        hint = (
            f"Instances: {', '.join(known)}. Run `tundravm {verb} {action} INSTANCE`."
            if known
            else f"tundravm {verb} {action} INSTANCE"
        )
        raise ValidationError(f"`{verb} {action}` needs INSTANCE.", hint=hint)
    return instances.open_instance(found.instances, name)


def _cmd_run(args: argparse.Namespace, out: TextIO) -> int:
    found = settings(None)
    if args.subject == "list":
        if args.instance is not None or args.target is not None:
            raise ValidationError("Unexpected arguments to `run list`.", hint="tundravm run list")
        items = instances.list_instances(found.instances, platform="qemu")
        if args.json:
            print(json_report("run", {"instances": [i.data for i in items]}), file=out)
        else:
            print(
                instances.render_instances_table(
                    items, empty=f"No local instances under {found.instances}."
                ),
                file=out,
            )
        return EXIT_OK
    if args.subject in RUN_ACTIONS:
        instance = _instance(found, args.instance, "run", args.subject, platform="qemu")
        if instance.platform != "qemu":
            raise ValidationError(
                f"{instance.id} is a {instance.platform} deployment.",
                hint=f"Use `tundravm deploy {args.subject} {instance.id}`.",
            )
        if args.target is not None and args.subject != "switch":
            raise ValidationError(
                f"Unexpected {args.target}.", hint=f"tundravm run {args.subject} INSTANCE"
            )
        return _run_action(args.subject, instance, args, out)
    if args.instance is not None:
        raise ValidationError(
            f"Unknown run action {args.subject!r}.", hint=f"Actions: {', '.join(RUN_ACTIONS)}."
        )
    if args.mode is None:
        raise ValidationError(
            "run needs --mode simulated or --mode tdx.",
            hint="The security mode is always explicit: --mode simulated boots without TDX "
            "(add --dev to start the services), --mode tdx needs `tundravm doctor --for tdx`.",
        )
    build = _resolve_build(args.subject, found, dev=args.dev)
    if args.probe:
        instances.probe_checks(build.manifest, f"build {build.id}")
    instance = instances.launch(
        found.instances,
        build,
        mode=args.mode,
        detach=args.detach or args.probe,
        out=out,
        memory=args.memory,
        cpus=args.cpus,
    )
    if args.probe:
        code = _probe(instance, out, timeout=args.timeout, as_json=args.json)
        print(f"stop it with `tundravm run stop {instance.id}`", file=out)
        return code
    if args.detach:
        print(f"stop it with `tundravm run stop {instance.id}`", file=out)
    return EXIT_OK


def _probe(instance: instances.Instance, out: TextIO, *, timeout: float, as_json: bool) -> int:
    """Wait for *instance*'s boot probe, print its table (or ``--json``) and, once it
    finished, pin its host keys (:func:`_pin`); 0 only when every check printed and none
    failed."""
    report = instances.probe(instance, timeout=timeout)
    pinned = _pin(instance) if report.done is not None else None
    if as_json:
        print(json_report("run", {"id": instance.id, "probe": report.to_dict()}), file=out)
    else:
        print(report.table(), file=out)
        if report.done is None:
            print(
                f"the probe did not finish within {timeout:g}s: `tundravm run logs "
                f"{instance.id}` shows where the boot stands (a volume waiting for "
                "`tundravm secrets deliver` holds the services)",
                file=out,
            )
        print(f"recorded in {instance.path / instances.PROBE}", file=out)
        if pinned is not None:
            print(pinned, file=out)
    return EXIT_OK if report.ok else EXIT_FAILURE


def _pin(instance: instances.Instance) -> str | None:
    """Pin a booted local instance's host keys from its attested endpoint where nothing has
    yet, so ``tundravm ssh`` checks them strictly; what was pinned, or ``None``."""
    hosts = instances.known_hosts(instance)
    if instance.port(instances.MANAGEMENT_PORT) is None or hosts.is_file():
        return None
    try:
        result = bootstrap.pin_host_keys(instance)
    except TdxError as exc:
        print(f"note: host keys not pinned: {exc.args[0]}", file=sys.stderr)
        return None
    if not result.passed:
        print(
            f"note: host keys not pinned: the evidence is {result.verdict} against "
            f"{instance.build.path / mf.MEASUREMENTS}",
            file=sys.stderr,
        )
        return None
    return f"host keys pinned in {hosts} ({result.verdict} quote)"


def _run_action(
    action: str, instance: instances.Instance, args: argparse.Namespace, out: TextIO
) -> int:
    if action == "status":
        report = instances.status(instance)
        if args.json:
            print(json_report("run", report), file=out)
        else:
            shown = ("id", "mode", "state", "services", "control_plane", "application")
            for key in (*shown, "instance_key", "owner", "operator"):
                if key in report:
                    print(f"{key:<14} {report[key]}", file=out)
            firewall = _firewall_line(instance)
            if firewall is not None:
                print(f"{'firewall':<14} {firewall}", file=out)
            build = cast(Mapping[str, object], report["build"])
            print(f"{'build':<14} {build['id']} ({build['kind']})", file=out)
        return EXIT_OK
    if action == "logs":
        for line in instances.logs(instance):
            print(line, file=out)
        return EXIT_OK
    if action == "stop":
        stopped = instances.stop(instance)
        print(f"{'stopped' if stopped else 'was not running:'} {instance.id}", file=out)
        return EXIT_OK
    if action == "mode":
        return _mode(instance, args, out)
    if action == "switch":
        return _switch(instance, args.target, args, out)
    return _probe(instance, out, timeout=args.timeout, as_json=args.json)


def _firewall_line(instance: instances.Instance) -> str | None:
    """The firewall mode the last ``attest`` or ``switch`` saw, from the receipt."""
    seen = instance.data.get("firewall_mode")
    if not isinstance(seen, dict):
        return None
    until = f", closes at {seen['until']}s of boot" if seen.get("until") else ""
    switches = f"{seen.get('switches')} switches since boot{until}"
    return f"{seen.get('mode')} ({switches}; seen {seen.get('at')})"


def _switch(
    instance: instances.Instance, mode: str | None, args: argparse.Namespace, out: TextIO
) -> int:
    verb = "run" if instance.platform == "qemu" else "deploy"
    if not mode:
        raise ValidationError(
            f"`{verb} switch` needs INSTANCE and MODE.",
            hint=f"tundravm {verb} switch {instance.id} maintenance",
        )
    result, done = bootstrap.switch(instance, mode, validator=getattr(args, "validator", None))
    if args.json:
        print(json_report(args.command, {"id": instance.id, **done}), file=out)
        return EXIT_OK
    until = f", closes at {done['until']}s" if done.get("until") else ""
    print(
        f"{instance.id}: {done.get('mode')} since {done.get('at')}s of boot{until} "
        f"(switch {done.get('switches')}, from {done.get('previous')}, extended into RTMR3; "
        f"verdict {result.verdict})",
        file=out,
    )
    print(f"channel: {bootstrap.CHANNEL}", file=out)
    return EXIT_OK


def _mode(instance: instances.Instance, args: argparse.Namespace, out: TextIO) -> int:
    build = instance.data["build"]
    production = instance.mode == "tdx" and build["kind"] == "production"
    report = {
        "id": instance.id,
        "mode": instance.mode,
        "platform": instance.platform,
        "build_kind": build["kind"],
        "issuer": instances.issuer(instance),
        "production_evidence": production,
        "meaning": "a TDX guest whose evidence a production policy can accept"
        if production
        else (
            instances.FAIL_CLOSED
            if instances.fail_closed(instance)
            else "no TDX: evidence is `simulated`, never production"
            if instance.mode == "simulated"
            else "a TDX guest of a development build: never production"
        ),
    }
    if args.json:
        print(json_report(args.command, report), file=out)
    else:
        print(
            f"{instance.id}: {instance.mode} on {instance.platform}, {build['kind']} build, "
            f"issuer {report['issuer']}: {report['meaning']}",
            file=out,
        )
    return EXIT_OK


# ── dev ──────────────────────────────────────────────────────────────────


def _cmd_dev(args: argparse.Namespace, out: TextIO) -> int:
    found = _settings(args)
    loaded = _loaded(args, found)
    img = _lowered(loaded, found)
    profile = builds.choose_profile(img, None, dev=True)
    instances.require_host(args.mode, command="dev")
    latest = None
    with contextlib.suppress(StateError):
        latest = builds.resolve(None, root=found.build, image=img.image_id, dev=True)
    reason = rebuild_reason(img, profile, latest, found.lockfile)
    if latest is None or reason is not None:
        print(f"building: {reason}", file=out)
        build = _build(loaded, img, found, profile, out).build
    else:
        build = latest
        print(f"reusing {found.build / img.image_id / 'development' / build.id}", file=out)
    instances.probe_checks(build.manifest, f"build {build.id}")
    instance = instances.launch(found.instances, build, mode=args.mode, detach=True, out=out)
    try:
        code = _probe(instance, out, timeout=instances.PROBE_TIMEOUT, as_json=False)
        if args.no_follow:
            print(f"stop it with `tundravm run stop {instance.id}`", file=out)
            return code
        print(
            f"following the console (`tundravm run logs {instance.id}` has it from boot); "
            f"Ctrl-C stops {instance.id}",
            file=out,
        )
        stopped = instances.follow(instance, out, tail=True)
    except KeyboardInterrupt:
        instances.stop(instance)
        print(f"stopped {instance.id}", file=out)
        raise
    print(f"{'stopped' if stopped else 'exited:'} {instance.id}", file=out)
    return code


# ── deploy ───────────────────────────────────────────────────────────────


def _credentials(values: Sequence[str]) -> list[str]:
    bad = [v for v in values if "=@" not in v]
    if bad:
        raise ValidationError(f"{bad[0]!r} is not NAME=@FILE.", hint="Credentials are NAME=@FILE.")
    return list(values)


def _cmd_deploy(args: argparse.Namespace, out: TextIO) -> int:
    found = settings(None)
    action = args.action
    if action in deployments.CLOUDS:
        if args.rest:
            raise ValidationError(
                f"Unexpected {' '.join(args.rest)}.", hint=f"tundravm deploy {action} --build BUILD"
            )
        if args.build is None:
            raise ValidationError(
                f"deploy {action} needs --build BUILD.",
                hint="A deployment names its build explicitly: "
                "--build build/<image>/production/<id>.",
            )
        build = builds.resolve(args.build, root=found.build, image=None)
        volumes = deployments.parse_volumes(args.volume)
        if args.plan:
            plan = deployments.plan(found.instances, action, build, volumes)
            if args.json:
                print(json_report("deploy", plan), file=out)
            else:
                print(deployments.render_plan(plan), file=out)
            return EXIT_OK
        instance = deployments.deploy(found.instances, action, build, volumes, out=out)
        if args.json:
            print(json_report("deploy", instance.data), file=out)
        else:
            print(f"deployed {build.id} to {action}: instance {instance.id}", file=out)
            print(f"  address   {instance.data.get('address') or 'unknown'}", file=out)
            print(f"  firewall  {instance.data['firewall']}", file=out)
            print(f"  receipt   {instance.path / instances.INSTANCE}", file=out)
        return EXIT_OK
    if action == "list":
        if args.rest:
            raise ValidationError(f"Unexpected {' '.join(args.rest)}.", hint="tundravm deploy list")
        items = instances.list_instances(found.instances, platform="cloud")
        if args.json:
            print(json_report("deploy", {"instances": [i.data for i in items]}), file=out)
        else:
            print(
                instances.render_instances_table(
                    items, empty=f"No cloud deployments under {found.instances}."
                ),
                file=out,
            )
        return EXIT_OK
    if args.plan:
        raise ValidationError(
            f"deploy {action} has no --plan.",
            hint="tundravm deploy azure|gcp --build BUILD --plan",
        )
    instance = _instance(
        found, args.rest[0] if args.rest else None, "deploy", action, platform="cloud"
    )
    rest = args.rest[1:]
    if action in ("status", "logs", "mode") and rest:
        raise ValidationError(
            f"Unexpected {' '.join(rest)}.", hint=f"tundravm deploy {action} INSTANCE"
        )
    if action == "switch":
        if len(rest) > 1:
            raise ValidationError(
                f"Unexpected {' '.join(rest[1:])}.",
                hint=f"tundravm deploy switch {instance.id} MODE",
            )
        return _switch(instance, rest[0] if rest else None, args, out)
    if action == "status":
        report = deployments.status(instance)
        if args.json:
            print(json_report("deploy", report), file=out)
        else:
            for key, value in report.items():
                if key != "build":
                    print(f"{key:<14} {value}", file=out)
            firewall = _firewall_line(instance)
            if firewall is not None:
                print(f"{'firewall':<14} {firewall}", file=out)
        return EXIT_OK
    if action == "logs":
        out.write(deployments.logs(instance))
        return EXIT_OK
    if action == "mode":
        return _mode(instance, args, out)
    if args.policy is None:
        raise ValidationError(
            f"deploy {action} needs --policy FILE.",
            hint="The candidate is attested before it gets anything.",
        )
    credentials = _credentials(rest)
    if action == "upgrade":
        if args.build is None:
            raise ValidationError(
                "deploy upgrade needs --build BUILD.", hint="Name the new build explicitly."
            )
        build = builds.resolve(args.build, root=found.build, image=None)
        candidate = deployments.upgrade(
            found.instances,
            instance,
            build,
            policy=args.policy,
            credentials=credentials,
            identity=args.identity,
            validator=args.validator,
            out=out,
        )
        print(f"upgraded {instance.id} -> {candidate.id}", file=out)
        return EXIT_OK
    previous = deployments.rollback(
        found.instances,
        instance,
        policy=args.policy,
        credentials=credentials,
        identity=args.identity,
        validator=args.validator,
        out=out,
    )
    print(f"rolled back {instance.id} -> {previous.id}", file=out)
    return EXIT_OK


# ── attest, secrets ──────────────────────────────────────────────────────


def _select_or_open(found: Settings, name: str | None, verb: str) -> instances.Instance:
    """Open *name*, or auto-select the single active instance when *name* is omitted."""
    if name is not None:
        return instances.open_instance(found.instances, name)
    chosen = instances.select_single(found.instances)
    if chosen is not None:
        _err(f"using {chosen.id}")
        return chosen
    known = [inst.id for inst in instances.list_instances(found.instances)]
    hint = (
        f"Instances: {', '.join(known)}. Run `tundravm {verb} INSTANCE`."
        if known
        else f"Start an instance first, or run `tundravm {verb} INSTANCE`."
    )
    raise ValidationError(f"`{verb}` needs INSTANCE.", hint=hint)


def _cmd_attest(args: argparse.Namespace, out: TextIO) -> int:
    found = settings(None)
    instance = _select_or_open(found, args.instance, "attest")
    result = bootstrap.attest(
        instance,
        args.policy,
        identity=args.identity,
        issuer=args.issuer,
        validator=args.validator,
        tls=args.tls,
    )
    if args.json:
        print(
            json_report(
                "attest",
                {
                    **json.loads(render_attestation(result, "json")),
                    "channel": bootstrap.CHANNEL if args.issuer is None else args.issuer,
                },
            ),
            file=out,
        )
    else:
        print(render_attestation(result, "text"), file=out)
        if args.issuer is None:
            print(f"channel: {bootstrap.CHANNEL}", file=out)
        owner = _owner_line(instance)
        if owner is not None:
            print(owner, file=out)
    if args.output is not None:
        result.save(args.output)
        _err(f"wrote {args.output}")
    return EXIT_OK if result.passed else EXIT_FAILURE


def _owner_line(instance: instances.Instance) -> str | None:
    """``owner: SHA256:...`` once the instance's volumes are owned, else the key that signs."""
    owner = instance.data.get("owner")
    if isinstance(owner, str):
        return f"owner: {owner} (pinned in the encrypted volume's header)"
    recorded = instance.data.get("operator")
    if isinstance(recorded, dict):
        return f"operator: {recorded['fingerprint']} ({recorded['identity']}) signs the writes"
    return None


def _cmd_secrets_help(args: argparse.Namespace, out: TextIO) -> int:
    del args
    print("tundravm secrets deliver|rotate: see `tundravm secrets --help`", file=out)
    return EXIT_ERROR


def _cmd_deliver(args: argparse.Namespace, out: TextIO) -> int:
    found = settings(None)
    instance = instances.open_instance(found.instances, args.instance)
    result, names = bootstrap.deliver(instance, args.policy, args.values, validator=args.validator)
    print(f"delivered {', '.join(names)} to {instance.id} (verdict {result.verdict})", file=out)
    print(f"channel: {bootstrap.CHANNEL}", file=out)
    owner = _owner_line(instance)
    if owner is not None:
        print(owner, file=out)
    return EXIT_OK


def _cmd_rotate(args: argparse.Namespace, out: TextIO) -> int:
    found = settings(None)
    instance = instances.open_instance(found.instances, args.instance)
    result, owner = bootstrap.rotate(instance, args.identity, validator=args.validator)
    print(f"{instance.id} is owned by {owner} (verdict {result.verdict})", file=out)
    print(f"channel: {bootstrap.CHANNEL}", file=out)
    return EXIT_OK


# ── verify ───────────────────────────────────────────────────────────────


def _cmd_verify(args: argparse.Namespace, out: TextIO) -> int:
    found = _settings(args)
    build = builds.resolve(args.build, root=found.build, image=None)
    result = mf.verify(
        build.path, require_signature=args.require_signature, allowed_signers=args.allowed_signers
    )
    checks = list(result.checks)
    if args.rebuild:
        checks.append(_rebuild(args, found, build))
        result = replace(result, checks=tuple(checks))
    print(json_report("verify", result.to_dict()) if args.json else result.render(), file=out)
    return EXIT_OK if result.passed else EXIT_FAILURE


def _rebuild(args: argparse.Namespace, found: Settings, build: builds.Build) -> mf.Check:
    """Build the recorded profile and targets again, against the recorded lock, in a
    fresh build root, and compare every artifact with the manifest."""
    import tempfile

    loaded = _loaded(args, found)
    with tempfile.TemporaryDirectory(prefix="tundravm-rebuild-") as scratch:
        root = Path(scratch)
        (root / "tundravm.lock").write_bytes(
            (build.path / mf.INPUTS / "tundravm.lock").read_bytes()
        )
        img = replace(loaded.lowered(), lock_file=root / "tundravm.lock", build_dir=root)
        reporter = TextReporter(sys.stderr)
        try:
            again = builds.build(
                img,
                root=root,
                profile=build.profile,
                targets=build.targets,
                reporter=reporter,
                ports=_service_ports(loaded, build.profile),
            )
        finally:
            reporter.close()
        want = {
            k: v
            for k, v in build.manifest["artifacts"].items()
            if "/" not in k and k not in (mf.MEASUREMENTS, mf.SBOM)
        }
        have = again.build.manifest["artifacts"]
        differ = sorted(
            k for k, v in want.items() if (have.get(k) or {}).get("sha256") != v.get("sha256")
        )
    if differ:
        return mf.Check(
            "rebuild", "failed", f"{', '.join(differ)} differ from an independent rebuild"
        )
    return mf.Check("rebuild", "ok", f"an independent rebuild matched {len(want)} artifacts")


# ── convert ──────────────────────────────────────────────────────────────


def _cmd_convert(args: argparse.Namespace, out: TextIO) -> int:
    from . import convert

    if args.source == "systemd":
        if args.allow_scripts:
            raise ValidationError("--allow-scripts applies to --from mkosi.", hint="Drop it.")
        converted = convert.from_systemd(args.path)
    else:
        converted = convert.from_mkosi(args.path, allow_scripts=args.allow_scripts)
    if args.json:
        json.dump(converted.as_json(), out, indent=2)
        out.write("\n")
        return EXIT_OK
    out.write(converted.source)
    for line in convert.render(converted):
        print(line, file=out)
    return EXIT_OK


# ── doctor ───────────────────────────────────────────────────────────────


def _rows(area: str | None, host: Host, needs: ToolchainNeeds | None) -> list[Capability]:
    rows = list(capabilities(host, backend=None, areas=AREAS, needs=needs))
    if area is None:
        return rows
    if area == "build":
        return [row for row in rows if row.area == "build"]
    if area in ("run", "tdx"):
        name = "run:simulated" if area == "run" else "run:tdx"
        return [row for row in rows if row.name == name]
    return [row for row in rows if row.name.endswith(f":{area}")]


def doctor(
    out: TextIO,
    *,
    area: str | None = None,
    runner: ProbeRunner | None = None,
    host: Host | None = None,
    as_json: bool = False,
    needs: ToolchainNeeds | None = None,
) -> int:
    """Print one row per capability (of *area*), then a ``fix:`` block with the command
    that clears each row that has one; exit 1 when a relevant row is blocked.

    *needs* is what the image builds with (:func:`_toolchain_needs`); ``None`` without one.
    """
    facts = host if host is not None else Host()
    if runner is not None:
        facts.runner = runner
    rows = _rows(area, facts, needs)
    if as_json:
        payload = {
            "rows": [
                {"name": r.name, "verdict": r.verdict, "detail": r.detail, "fix": r.fix}
                for r in rows
            ]
        }
        print(json_report("doctor", payload), file=out)
    else:
        color = _style.enabled(out)
        width = max(16, *(len(row.name) for row in rows))
        headings = {
            "build": "Build",
            "toolchains": "Build toolchains",
            "run": "Run",
            "deploy": "Deploy (optional)",
            "verify": "Verify",
        }
        last_section: str | None = None
        for row in rows:
            if color and area in (None, "build") and row.section != last_section:
                if last_section is not None:
                    print("", file=out)
                title = headings.get(row.section, row.section.title())
                print(_style.bold(title, color=True), file=out)
                last_section = row.section
            rendered = row.render(width)
            if color:
                name_part, _, rest = rendered.partition(" ")
                pad = rendered[
                    len(name_part) : len(rendered) - len(rendered[len(name_part) :].lstrip())
                ]
                body = rendered[len(name_part) + len(pad) :]
                if body.startswith(row.verdict):
                    body = _style.style_verdict(row.verdict, color=True) + body[len(row.verdict) :]
                rendered = f"{name_part}{pad}{body}"
            print(rendered, file=out)
        fixes = [row for row in rows if row.fix]
        if fixes:
            header = _style.cyan("fix:", color=color)
            print(f"\n{header}", file=out)
            for row in fixes:
                print(f"  {row.name.ljust(width)} {row.fix}", file=out)
    blocked = any(r.verdict == "blocked" for r in rows) if area else failed(rows, areas=None)
    return EXIT_FAILURE if blocked else EXIT_OK


def _cmd_doctor(args: argparse.Namespace, out: TextIO) -> int:
    found = _settings(args)
    needs = None if found.image is None else _toolchain_needs(_loaded(args, found), found)
    return doctor(out, area=args.area, runner=args.runner, as_json=args.json, needs=needs)


def _toolchain_needs(loaded: RecipeFile, found: Settings) -> ToolchainNeeds:
    """The image's Go sources, and its Cargo sources that pin a Rust toolchain.

    A Cargo source pins one when its checkout in the workspace (a local source: its
    directory) says so; one not checked out yet (or whose toolchain file the build would
    refuse) counts as needing ``rustup``.
    """
    img = _lowered(loaded, found)
    locked = _locked(found)
    pins = {} if locked is None else {f.name: f for f in locked.lockfile.fetches if f.name}
    checkouts = found.build / img.image_id / builds.WORK / SOURCES_DIRNAME
    go: list[str] = []
    rustup: list[str] = []
    dotnet: list[str] = []
    for spec in img.lock_sources().values():
        if not isinstance(spec, SourceBuild):
            continue
        if isinstance(spec.build, GoBuild):
            ours = isinstance(spec.source, LocalSource) and spec.source.path == TOOLS_LOCAL
            go.append(GO_TOOLS if ours else spec.key)
        elif isinstance(spec.build, CargoBuild) and _may_pin(spec, spec.pin_from(pins), checkouts):
            rustup.append(spec.key)
        elif isinstance(spec.build, DotnetBuild):
            dotnet.append(spec.key)
    own = [name for name in dict.fromkeys(go) if name != GO_TOOLS]
    tools = (GO_TOOLS,) if GO_TOOLS in go else ()
    return ToolchainNeeds((*own, *tools), tuple(rustup), tuple(dict.fromkeys(dotnet)))


def _may_pin(spec: SourceBuild, pin: str | None, checkouts: Path) -> bool:
    checkout = None if pin is None else checkouts / spec.pin_dir(pin)
    if isinstance(spec.source, LocalSource):
        checkout = spec.source.directory
    if checkout is None or not checkout.is_dir():
        return True
    try:
        return checkout_rust_toolchain(spec, checkout) is not None
    except SourceError:
        return True


# ── ssh ──────────────────────────────────────────────────────────────────


class _RemoteCommand(argparse.Action):
    """The words after INSTANCE: ``ssh``'s own options up to the first other word or a
    ``--``, then the remote command word for word, its own options included."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: str | Sequence[object] | None,
        option_string: str | None = None,
    ) -> None:
        words = [str(word) for word in values or ()]
        start = 0
        while start < len(words) and words[start].startswith("-") and words[start] != "--":
            found = parser._option_string_actions.get(words[start])
            start += 2 if found is not None and found.nargs is None else 1
        if start > len(words):
            parser.error(f"argument {words[-1]}: expected one argument")
        if start:
            parser.parse_args([*words[:start], namespace.instance], namespace)
        setattr(namespace, self.dest, words[start + (words[start : start + 1] == ["--"]) :])


def _cmd_ssh(args: argparse.Namespace, out: TextIO) -> int:
    instance = _select_or_open(settings(None), args.instance, "ssh")
    build = instance.build
    account = _ssh.choose(instance, _ssh.accounts(build), args.login)
    terminal = sys.stdin is not None and sys.stdin.isatty()
    argv = _ssh.argv(
        instance,
        account,
        args.remote,
        identity=args.identity or _ssh.recorded_identity(instance),
        tty=terminal and (not args.remote or not build.production),
        batch=not terminal,
    )
    if args.print_only:
        print(shlex.join(argv), file=out)
        return EXIT_OK
    out.flush()
    os.execvp(argv[0], argv)


# ── clean ────────────────────────────────────────────────────────────────


def _cmd_clean(args: argparse.Namespace, out: TextIO) -> int:
    if args.keep < 0:
        raise ValidationError(
            f"--keep must be 0 or greater, got {args.keep}.",
            hint="Pass --keep 1 (default) or --keep 0 to remove every build.",
        )
    found = settings(None)
    keep = 0 if args.clean_all else args.keep
    plan = clean.plan_clean(
        build_root=found.build,
        instances_root=found.instances,
        keep=keep,
        include_instances=True,
        include_builds=True,
        include_workspaces=args.workspaces or args.clean_all,
        include_cache=args.cache,
    )
    result = plan if args.dry_run else clean.apply_clean(plan)
    if args.json:
        print(json_report("clean", result.to_dict(dry_run=args.dry_run)), file=out)
    else:
        print(clean.render_clean(result, dry_run=args.dry_run), file=out)
    return EXIT_OK


__all__ = [
    "COMMANDS",
    "DEPLOY_ACTIONS",
    "ERROR_SCHEMA",
    "EXIT_ERROR",
    "EXIT_FAILURE",
    "EXIT_OK",
    "QUICKSTART",
    "RUN_ACTIONS",
    "build_parser",
    "doctor",
    "error_payload",
    "json_report",
    "main",
    "report_error",
    "schema",
]
