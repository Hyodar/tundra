"""Git integration for loading historical image revisions (``tundravm show --diff``)."""

from __future__ import annotations

import io
import subprocess
import tarfile
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .errors import ValidationError


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        check=False,
    )


def repo_root(path: Path) -> Path | None:
    """Return the enclosing git repository root for *path*, or ``None`` outside git."""
    start = path if path.is_dir() else path.parent
    if not start.exists():
        start = Path.cwd()
    try:
        proc = _run_git(start, "rev-parse", "--show-toplevel")
    except FileNotFoundError:
        return None
    if proc.returncode != 0:
        return None
    return Path(proc.stdout.decode("utf-8", errors="replace").strip()).resolve()


def _git_stdout(root: Path, *args: str) -> str | None:
    proc = _run_git(root, *args)
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace").strip() or None


def resolve_commit(root: Path, ref: str) -> str | None:
    """Resolve *ref* to a full commit SHA in *root*, or ``None`` if it is not a git commit."""
    if not ref or ref.startswith("-"):
        return None
    return _git_stdout(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")


def merge_base(root: Path, left: str, right: str) -> str | None:
    """Return the merge-base commit SHA of *left* and *right*, or ``None``."""
    return _git_stdout(root, "merge-base", left, right)


def split_ref_path(spec: str) -> tuple[str, str] | None:
    """Parse ``REF:path/to/image.py`` into ``(REF, path)`` when *spec* uses git object syntax."""
    if ":" not in spec:
        return None
    ref, _, rel = spec.partition(":")
    if not ref or not rel.endswith(".py"):
        return None
    return ref, rel


@contextmanager
def checkout_image(root: Path, ref: str, rel_path: Path) -> Iterator[Path]:
    """Materialize *root* at git revision *ref* in a temporary directory and yield *rel_path*.

    Uses ``git archive`` so relative imports (sibling ``components/``), ``File.copy(...)``,
    and ``Local(...)`` paths resolve against the historical revision without mutating the
    working tree or git worktree metadata.
    """
    commit = resolve_commit(root, ref)
    if commit is None:
        raise ValidationError(
            f"Git revision {ref!r} could not be resolved in {root}.",
            hint="Pass a commit SHA, branch, tag, or relative ref such as HEAD~1.",
        )
    rel_posix = rel_path.as_posix()
    exists = _run_git(root, "cat-file", "-e", f"{commit}:{rel_posix}")
    if exists.returncode != 0:
        raise ValidationError(
            f"Image file {rel_posix!r} does not exist at git revision {ref!r}.",
            hint=f"Pass `{ref}:path/to/image.py` if the image lived at another path in {ref}.",
        )
    archive = _run_git(root, "archive", "--format=tar", commit)
    if archive.returncode != 0:
        detail = archive.stderr.decode("utf-8", errors="replace").strip()
        raise ValidationError(
            f"Could not export git revision {ref!r}: {detail or 'git archive failed'}.",
            hint="Check that the repository is intact and the revision is a valid commit.",
        )
    with tempfile.TemporaryDirectory(prefix="tundravm-git-") as tmp:
        dest = Path(tmp)
        with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tf:
            tf.extractall(dest, filter="data")
        yield dest / rel_path
