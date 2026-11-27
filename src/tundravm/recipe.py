"""Load image files for the CLI and other tooling.

An image file binds a :class:`~tundravm.Image`; :func:`load_file` returns it with the
backend it bakes with and the internal recipe it lowers to, and :func:`load_image` lowers
it for the compiler. Discovery is :func:`tundravm._image._api.image_of`, the one the public
:func:`tundravm.load` uses.
"""

from __future__ import annotations

import difflib
import hashlib
import importlib
import importlib.util
import os
import re
import sys
import traceback
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Literal, cast

from ._location import _SKIPPED as _LIBRARIES
from ._reporting import display_path
from .backends.base import BuildBackend
from .declarative.model import Recipe, project_directory
from .errors import TdxError, ValidationError

if TYPE_CHECKING:
    from ._image import Image
    from .declarative._lowered import Lowered

BACKEND_NAME = "backend"
"""Module-level name of the build backend an image file bakes with; optional."""

BACKEND_ENV = "TUNDRAVM_BACKEND"
"""Names the backend kind (``local`` or ``lima``) for a file that binds none."""

BACKEND_KINDS: tuple[str, ...] = ("local", "lima")

BackendOrigin = Literal["recipe", "env", "host"]
"""Where a loaded file's backend came from: its own ``backend``, :data:`BACKEND_ENV`, or
this host (Linux x86-64 builds locally, anything else in Lima)."""


def default_backend() -> tuple[BuildBackend, BackendOrigin]:
    """The backend a file that binds none bakes with, and where the choice came from.

    :data:`BACKEND_ENV` wins; otherwise Linux x86-64 builds with the local backend and
    every other host with Lima. ``--backend`` and the project file's ``backend`` override
    both on the command line; a build never switches backend on failure.
    """
    from .capabilities import Host
    from .capabilities import default_backend as host_default
    from .declarative.lifecycle import Backend

    kind = os.environ.get(BACKEND_ENV, "").strip()
    if kind:
        if kind not in BACKEND_KINDS:
            raise ValidationError(
                f"{BACKEND_ENV}={kind!r} is not a build backend.",
                hint=f"Use one of: {', '.join(BACKEND_KINDS)}.",
            )
        return Backend(kind).build_backend(), "env"  # type: ignore[arg-type]
    return Backend(host_default(Host())).build_backend(), "host"


def load_image(
    path: str | Path,
    *,
    attribute: str | None = None,
    extra_paths: Sequence[str | Path] = (),
) -> Lowered:
    """The image file at *path*, lowered for the compiler with its ``backend``."""
    return load_file(path, attribute=attribute, extra_paths=extra_paths).lowered()


def _backend(value: object, image_path: Path) -> BuildBackend:
    if all(callable(getattr(value, method, None)) for method in _BACKEND_METHODS):
        return cast(BuildBackend, value)
    raise ValidationError(
        f"Attribute {BACKEND_NAME!r} is a {type(value).__name__}, not a build backend.",
        hint="Bind a backend instance, e.g. backend = LimaMkosiBackend().",
        context={"image": str(image_path)},
    )


_BACKEND_METHODS = ("prepare", "execute", "cleanup")


def import_recipe_module(image_path: Path, *, extra_paths: Sequence[str | Path]) -> ModuleType:
    """Run the image file at *image_path* as a private module and return it.

    The file runs with ``__name__`` set to a private module name, so an
    ``if __name__ == "__main__":`` block is not executed. The file's directory, its
    project's (the nearest directory at or above it holding a ``pyproject.toml``) and
    every entry of *extra_paths* are importable while it runs, so sibling helper modules
    and the project's own packages resolve from any working directory. A module they
    provide is the project's even when another project's image file, loaded earlier in the
    process, imported one of that name.
    """
    digest = hashlib.sha256(str(image_path).encode("utf-8")).hexdigest()[:12]
    module_name = f"_tundravm_image_{digest}"
    spec = importlib.util.spec_from_file_location(module_name, image_path)
    if spec is None or spec.loader is None:
        raise ValidationError(
            f"Cannot import image file: {image_path}",
            hint="The image file must be a .py file.",
            context={"image": str(image_path)},
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    roots = (image_path.parent, project_directory(image_path.parent))
    paths = (*map(str, roots), *(str(Path(p).resolve()) for p in extra_paths))
    with _import_paths(*paths), _own_modules(paths):
        keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
        try:
            _exec_source(image_path, module)
        except TdxError:
            sys.modules.pop(module_name, None)
            raise
        except Exception as exc:
            sys.modules.pop(module_name, None)
            raise recipe_load_error(exc, image_path) from exc
        except BaseException:
            sys.modules.pop(module_name, None)
            raise
        finally:
            sys.dont_write_bytecode = keep
    return module


def _exec_source(image_path: Path, module: ModuleType) -> None:
    """Run the image file from its current source, never from (or into) ``__pycache__``.

    A ``.pyc`` is validated by source mtime and size, so an edit within the same
    second that keeps the size would otherwise run the stale bytecode.
    """
    code = compile(image_path.read_bytes(), str(image_path), "exec", dont_inherit=True)
    exec(code, module.__dict__)


_PACKAGE_DIR = Path(__file__).resolve().parent


_IMPORT_NAME = re.compile(r"cannot import name '([^']+)' from '([^']+)'")


def _import_hint(exc: Exception) -> str | None:
    """When *exc* is a failed import from ``tundravm.*``, point to the symbol's canonical home."""
    if not isinstance(exc, ImportError):
        return None
    match = _IMPORT_NAME.search(str(exc))
    if match is None:
        return None
    symbol, origin = match.group(1), match.group(2)
    if origin != "tundravm" and not origin.startswith("tundravm."):
        return None
    from ._reference import MODULES

    homes: dict[str, str] = {}
    for module_name in MODULES:
        module = importlib.import_module(module_name)
        for exported in getattr(module, "__all__", ()):
            homes.setdefault(exported, module_name)
    if symbol in homes:
        return f"Import it from its namespace: `from {homes[symbol]} import {symbol}`."
    close = difflib.get_close_matches(symbol, list(homes), n=1)
    if close:
        suggestion = close[0]
        return f"Did you mean `from {homes[suggestion]} import {suggestion}`?"
    return None


def recipe_load_error(exc: Exception, image_path: Path) -> ValidationError:
    """*exc*, raised while running the image file, as an ``E_VALIDATION`` error.

    The context names the failing ``file:line`` (for a syntax error the offending
    line; else the innermost frame outside tundravm and the import machinery) and
    the original ``Type: message``.
    """
    location = _failure_location(exc, image_path)
    kind = "syntax error" if isinstance(exc, SyntaxError) else type(exc).__name__
    detail = exc.msg if isinstance(exc, SyntaxError) else str(exc)
    hint = _import_hint(exc) or (
        f"Run `python {display_path(image_path)}` to see the full traceback, or pass --traceback."
    )
    return ValidationError(
        f"{image_path.name} failed to load: {kind} at {location}"
        + (f": {detail}" if detail else ""),
        hint=hint,
        context={
            "image": str(image_path),
            "location": location,
            "error": f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__,
        },
    )


def _failure_location(exc: Exception, image_path: Path) -> str:
    if isinstance(exc, SyntaxError):
        filename = exc.filename or str(image_path)
        return f"{display_path(Path(filename))}:{exc.lineno or 0}"
    found: tuple[str, int] | None = None
    for frame in traceback.extract_tb(exc.__traceback__):
        filename = frame.filename
        if filename.startswith("<") or Path(filename).resolve().is_relative_to(_PACKAGE_DIR):
            continue
        found = (filename, frame.lineno or 0)
    if found is None:
        return display_path(image_path)
    return f"{display_path(Path(found[0]))}:{found[1]}"


@contextmanager
def _import_paths(*paths: str) -> Iterator[None]:
    """Temporarily prepend *paths* (first wins) to ``sys.path``."""
    added = [p for p in dict.fromkeys(paths) if p not in sys.path]
    for p in reversed(added):
        sys.path.insert(0, p)
    try:
        yield
    finally:
        for p in added:
            try:
                sys.path.remove(p)
            except ValueError:
                pass


@contextmanager
def _own_modules(paths: Sequence[str]) -> Iterator[None]:
    """While an image file runs, a module one of *paths* provides is imported from there.

    Another project's image file, loaded earlier in this process, may have imported a module
    of the same name (both examples write ``components``): that entry and its submodules are
    hidden while this file runs, then put back. Installed libraries and tundravm are never
    hidden, whatever a project names its directories.
    """
    provided = _provided(paths)
    hidden = {
        key: module
        for key, module in sys.modules.items()
        if (where := provided.get(key.partition(".")[0])) is not None and _foreign(module, where)
    }
    for key in hidden:
        del sys.modules[key]
    try:
        yield
    finally:
        names = {key.partition(".")[0] for key in hidden}
        for key in [key for key in sys.modules if key.partition(".")[0] in names]:
            del sys.modules[key]
        sys.modules.update(hidden)


def _provided(paths: Sequence[str]) -> dict[str, tuple[str, ...]]:
    """Each module name *paths* provide (a ``.py`` file or a directory), with the files or
    directories that provide it."""
    found: dict[str, tuple[str, ...]] = {}
    for path in paths:
        try:
            entries = os.listdir(path)
        except OSError:
            continue
        for entry in entries:
            name = entry.removesuffix(".py")
            location = os.path.join(os.path.abspath(path), entry)
            if name.isidentifier() and (entry.endswith(".py") or os.path.isdir(location)):
                found[name] = (*found.get(name, ()), location)
    return found


def _foreign(module: ModuleType, where: tuple[str, ...]) -> bool:
    """Whether *module* was imported from none of *where*, and not from a library."""
    spec = module.__spec__
    locations = [] if spec is None else list(spec.submodule_search_locations or ())
    origin = getattr(module, "__file__", None)
    if isinstance(origin, str):
        locations.append(origin)
    if not locations:
        return False
    for location in map(os.path.abspath, locations):
        if location.startswith(_LIBRARIES) or any(
            location == place or location.startswith(place + os.sep) for place in where
        ):
            return False
    return True


@dataclass(slots=True)
class RecipeFile:
    """A loaded image file: the ``Image`` it binds (*declared*), the internal recipe that
    image lowers to, its ``backend`` and the lowered image once built.

    *backend* is the file's own ``backend`` when it binds one, else :func:`default_backend`;
    *backend_origin* says which. *bindings* are what the file binds at its top level, by
    name: what ``show`` calls each of them.
    """

    path: Path
    declared: Image
    recipe: Recipe
    image: Lowered | None
    backend: BuildBackend | None
    backend_origin: BackendOrigin = "recipe"
    bindings: Mapping[str, object] = field(default_factory=dict)

    @property
    def variants(self) -> tuple[str, ...]:
        """Declared profile names."""
        return tuple(v.name for v in self.recipe.variants)

    def lowered(self) -> Lowered:
        """The image with every profile lowered, building with the file's backend."""
        if self.image is None:
            from .declarative.lower import lower

            self.image = replace(lower(self.recipe), backend=self.backend)
        return self.image


def load_file(
    path: str | Path,
    *,
    attribute: str | None = None,
    extra_paths: Sequence[str | Path] = (),
) -> RecipeFile:
    """Import an image file without lowering it: the ``Image`` it binds to *attribute*,
    else to ``image`` (:func:`tundravm._image._api.image_of`), with its ``backend``."""
    from tundravm._image import recipe_of
    from tundravm._image._api import image_of

    image_path = Path(path).expanduser().resolve()
    if not image_path.is_file():
        raise ValidationError(
            f"Image file not found: {image_path}",
            hint="Pass the path of a Python file that binds an Image.",
            context={"image": str(image_path)},
        )
    module = import_recipe_module(image_path, extra_paths=extra_paths)
    declared = image_of(module, image_path, attribute=attribute)
    found = recipe_of(declared)
    bindings = {name: value for name, value in vars(module).items() if not name.startswith("_")}
    raw = getattr(module, BACKEND_NAME, None)
    origin: BackendOrigin = "recipe"
    if raw is not None:
        backend = _backend(raw, image_path)
    else:
        backend, origin = default_backend()
    return RecipeFile(image_path, declared, found, None, backend, origin, bindings)


__all__ = [
    "BACKEND_ENV",
    "BACKEND_KINDS",
    "BACKEND_NAME",
    "BackendOrigin",
    "RecipeFile",
    "default_backend",
    "import_recipe_module",
    "load_file",
    "load_image",
]
