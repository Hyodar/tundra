"""A login's commands as argparse spells them, and JSON manifests for ``logincli``/``ops-exec``.

``CommandParam`` is ``add_argument``, ``Command`` a subparser whose ``runs`` is the argv
template over its params, and a ``ParamType`` says how a value is checked and spelled in
the help. :func:`manifest` renders each login's measured ``/etc/tundravm/cli/<login>.json``
consumed by both the static ``logincli`` binary and ``ops-exec`` (root commands only).
"""

from __future__ import annotations

import ast
import builtins
import json
import re
from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, overload

from tundravm.errors import ValidationError

if TYPE_CHECKING:
    from tundravm._image._component import Component, ServiceRef
    from tundravm._image._service import Service

_POSITIONAL = re.compile(r"[a-z][a-z0-9_]{0,31}")
_OPTION = re.compile(r"--[a-z][a-z0-9-]{0,31}")
_CHOICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}")
_MODE_NAME = re.compile(r"[a-z][a-z0-9]{0,23}")
_UNIT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.-]*(?:\.service)?")
_MODE_RESERVED = frozenset({"tdx", "simulated"})
_HELP_WORDS = frozenset({"help", "-h", "--help", "h"})
_RUNTIME_HELP = frozenset({"help", "-h", "--help"})
_INT_MAX = 999_999_999
_TEMPLATE = re.compile(r"\{\{([^{}]*)\}\}")
_FLAG_WORD = re.compile(r"\{\{#([^{}]*)\}\}(.*)\{\{/([^{}]*)\}\}", re.DOTALL)
_PATTERN_REFUSED = frozenset(" \t\n\\,:=\"'")
_PATTERN_BRACKET = re.compile(r"\[\]?[^]]*\]")
_GO_LITERAL = r'[0-9]+|"(?:[^"\\\x00-\x1f\x7f]|\\[^\x00-\x1f\x7f])*"'
_CHECK_CALL = re.compile(rf"(?:Int|OneOf|Match)\(value(?:, (?:{_GO_LITERAL}))*\)")
_MATCH_CALL = re.compile(rf"Match\(value, ({_GO_LITERAL})\)")
_SAFE_ESCAPES = frozenset("dws")


class ParamType(ABC):
    """The domain of a :class:`CommandParam`: how ``logincli`` and ``ops-exec`` check a
    value, what a privileged command admits, and how the help spells it.

    ``type=int`` (with ``min=`` and ``max=``), ``type=str`` (with ``choices=``) and
    ``type=bool`` pick the built-in ones; pass an instance of a subclass for another
    domain. :meth:`check` is parsed into the measured JSON manifest, so it must be one
    call of ``Int``, ``OneOf`` or ``Match`` with literal arguments (anything else is
    refused); keep :meth:`pattern` and :meth:`check` matching the same set.
    """

    __slots__ = ()

    @abstractmethod
    def usage(self) -> str:
        """The domain as the help prints it: ``1-10000``, ``production|maintenance``."""

    @abstractmethod
    def check(self) -> str:
        """A single call expression over ``value``: ``Match(value, "^[0-9a-f]{64}$")``,
        ``Int(value, low, high)``, or ``OneOf(value, "a", "b")``."""

    @abstractmethod
    def pattern(self) -> str | None:
        """The anchored regular expression a root command admits the value with
        (``^[0-9a-f]{64}$``), or ``None`` for a type privileged commands refuse."""


@dataclass(frozen=True, slots=True)
class _Int(ParamType):
    low: int
    high: int

    def usage(self) -> str:
        return f"{self.low}-{self.high}"

    def check(self) -> str:
        return f"Int(value, {self.low}, {self.high})"

    def pattern(self) -> str:
        return "^[0-9]+$"


@dataclass(frozen=True, slots=True)
class _Choices(ParamType):
    values: tuple[str, ...]

    def usage(self) -> str:
        return "|".join(self.values)

    def check(self) -> str:
        quoted = ", ".join(json.dumps(v, ensure_ascii=False) for v in self.values)
        return f"OneOf(value, {quoted})"

    def pattern(self) -> None:
        return None


@dataclass(frozen=True, slots=True)
class _Flag(ParamType):
    def usage(self) -> str:
        return ""

    def check(self) -> str:
        return ""

    def pattern(self) -> None:
        return None


def _restart_unit(target: object) -> str:
    """Resolve ``Command.restart(target)`` to its ``<name>.service`` unit name."""
    from tundravm._image._component import Component, ServiceRef
    from tundravm._image._service import Service

    if isinstance(target, Service):
        return target.unit_name
    if isinstance(target, ServiceRef):
        return target.unit
    if isinstance(target, Component):
        services = target.services()
        if len(services) == 1:
            return services[0].unit_name
        if not services:
            raise ValidationError(
                f"Command.restart: component {target.name!r} composes no services.",
                hint="Pass a Service, a component.service('name') reference, or a unit name.",
            )
        names = ", ".join(repr(s.name) for s in services)
        raise ValidationError(
            f"Command.restart: component {target.name!r} composes {len(services)} services "
            f"({names}); name which one to restart.",
            hint=f"Pass {target.name}.service({services[0].name!r}).",
        )
    if isinstance(target, str) and target and _UNIT_NAME.fullmatch(target):
        return target if target.endswith(".service") else f"{target}.service"
    raise ValidationError(
        f"Command.restart: {target!r} is not a service, single-service component, or unit name.",
        hint='Pass a Service, component, or unit name such as Command.restart("lighthouse").',
    )


def _param_hint(name: str) -> str:
    if name.startswith("-"):
        return f'CommandParam("{name}", type=int, min=1, max=1000, default=100)'
    return f'CommandParam("{name}", choices=["a", "b"])'


@dataclass(frozen=True, slots=True, init=False, repr=False)
class CommandParam:
    """A param of a :class:`Command`, as ``add_argument`` takes it:
    ``CommandParam("--lines", type=int, min=1, max=10000, default=200, help="lines from the
    end")``.

    A *name* without dashes is positional: required, typed in declaration order. ``--name``
    is an option, typed as ``--name VALUE`` or ``--name=VALUE`` anywhere after the command,
    and takes *default* when not given (required, but for a flag). ``runs`` and the help
    call it by its name without the dashes, ``-`` read as ``_`` (``{{lines}}``).
    ``type=int`` needs *min* and *max* (0 to 999999999); ``type=str`` needs *choices*, as
    there are no free strings; ``type=bool`` is a flag, an option without a value or a
    default, which ``{{#name}}word{{/name}}`` turns into a word. Any other domain is a
    :class:`ParamType` instance. *help* is its line in the command's help.
    """

    name: str
    type: ParamType
    kind: str
    default: str | None
    help: str | None
    emit: str | None = field(default=None, compare=False, repr=False)

    def __init__(
        self,
        name: str,
        type: builtins.type | ParamType = str,  # noqa: A002 - add_argument's keyword
        *,
        choices: Sequence[str] | None = None,
        min: int | None = None,  # noqa: A002 - add_argument's keyword
        max: int | None = None,  # noqa: A002 - add_argument's keyword
        default: object = None,
        help: str | None = None,  # noqa: A002 - add_argument's keyword
        emit: str | None = None,
    ) -> None:
        self._check_name(name)
        object.__setattr__(self, "name", name)
        domain, kind = self._domain(type, choices, min, max)
        object.__setattr__(self, "type", domain)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "default", self._default(default))
        if help is not None and (not isinstance(help, str) or not help.strip() or "\n" in help):
            raise ValidationError(
                f"CommandParam {name}: help={help!r} is not one line of text.",
                hint=f'CommandParam("{name}", ..., help="lines from the end").',
            )
        object.__setattr__(self, "help", help)
        if emit is not None:
            if not isinstance(domain, _Flag):
                raise ValidationError(
                    f"CommandParam {name}: emit= applies to flags (type=bool) only.",
                    hint=f'Use CommandParam.flag("{name}", {emit!r}).',
                )
            if not isinstance(emit, str) or not emit or any(c.isspace() for c in emit):
                raise ValidationError(
                    f"CommandParam {name}: emit={emit!r} must be one non-empty word.",
                    hint=f'Pass one word such as CommandParam.flag("{name}", "-f").',
                )
        object.__setattr__(self, "emit", emit)

    @classmethod
    def int(
        cls,
        name: str,
        *,
        min: int,  # noqa: A002 - matches CommandParam
        max: int,  # noqa: A002 - matches CommandParam
        default: int | None = None,
        help: str | None = None,  # noqa: A002 - matches CommandParam
    ) -> CommandParam:
        """A bounded whole-number parameter:
        ``CommandParam.int("--lines", min=1, max=10000, default=200)``."""
        return cls(name, type=int, min=min, max=max, default=default, help=help)

    @classmethod
    def choice(
        cls,
        name: str,
        choices: Sequence[str],
        *,
        default: str | None = None,
        help: str | None = None,  # noqa: A002 - matches CommandParam
    ) -> CommandParam:
        """A parameter restricted to fixed *choices*:
        ``CommandParam.choice("mode", ["production", "maintenance"])``."""
        return cls(name, type=str, choices=choices, default=default, help=help)

    @classmethod
    def flag(
        cls,
        name: str,
        emit: str | None = None,
        *,
        help: str | None = None,  # noqa: A002 - matches CommandParam
    ) -> CommandParam:
        """A boolean option: ``CommandParam.flag("--follow", "-f")`` emits ``-f`` (or *name*
        when *emit* is omitted) when placed inline in a :class:`Command`."""
        return cls(name, type=bool, help=help, emit=emit)

    def arg(self, flag: str | None = None) -> CommandParamArg:
        """Emit this value parameter with *flag* (default: its own name) inline in a
        :class:`Command` (``["--lines", "{{lines}}"]``, or one word ``"--lines={{lines}}"``
        when *flag* ends with ``=``)."""
        if self.is_flag:
            raise ValidationError(
                f"CommandParam {self.name}: .arg() is for value params, not boolean flags.",
                hint=f'Use CommandParam.flag("{self.name}", "-f") directly in Command([...]).',
            )
        chosen = self.name if flag is None else flag
        if flag is None and not self.option:
            raise ValidationError(
                f"CommandParam {self.name}: positional params have no option flag; pass the flag "
                "to .arg(), or place the param bare in Command([...]).",
                hint=f'Use .arg("--{self.name}") or place the param directly in Command([...]).',
            )
        if not isinstance(chosen, str) or not chosen or any(c.isspace() for c in chosen):
            raise ValidationError(
                f"CommandParam {self.name}: arg flag {chosen!r} must be one non-empty word.",
                hint='Pass a flag such as .arg("--lines"), .arg("-n") or .arg("--lines=").',
            )
        return CommandParamArg(self, chosen)

    @staticmethod
    def _check_name(name: object) -> None:
        if isinstance(name, str) and name.lstrip("-") in _HELP_WORDS:
            raise ValidationError(
                f"CommandParam: {name!r} is the program's own help, which every command takes.",
                hint='Give the param another name: CommandParam("--verbose", type=bool).',
            )
        if isinstance(name, str) and (_POSITIONAL.fullmatch(name) or _OPTION.fullmatch(name)):
            return
        bare = name.lstrip("-").lower() if isinstance(name, str) else "lines"
        raise ValidationError(
            f"CommandParam: {name!r} is neither a positional name nor a --option.",
            hint=f'CommandParam("{bare or "lines"}", ...) is positional, '
            f'CommandParam("--{bare or "lines"}", ...) an option: lower-case letters, digits, '
            '"_" or "-".',
        )

    def _domain(
        self, kind: object, choices: object, low: object, high: object
    ) -> tuple[ParamType, str]:
        name = self.name
        if isinstance(kind, ParamType):
            if choices is not None or low is not None or high is not None:
                raise ValidationError(
                    f"CommandParam {name}: type={kind!r} brings its own domain, so choices=, "
                    "min= and max= say nothing.",
                    hint=f'CommandParam("{name}", type={kind!r}).',
                )
            self._refuse_option_like(kind)
            return kind, repr(kind)
        if kind is int:
            if choices is not None or low is None or high is None:
                raise ValidationError(
                    f"CommandParam {name}: type=int takes min= and max=, so what a login may "
                    "pass is bounded.",
                    hint=f'CommandParam("{name}", type=int, min=1, max=1000'
                    + (", default=100)." if self.option else ")."),
                )
            bounds = (low, high)
            if any(isinstance(b, bool) or not isinstance(b, int) for b in bounds) or not (
                0 <= low <= high <= _INT_MAX  # type: ignore[operator]
            ):
                raise ValidationError(
                    f"CommandParam {name}: min={low!r}, max={high!r} are not two whole numbers "
                    f"from 0 to {_INT_MAX}, min first.",
                    hint=f'CommandParam("{name}", type=int, min=1, max=1000).',
                )
            return _Int(low, high), "int"  # type: ignore[arg-type]
        if kind is str:
            return self._choices(choices, low, high), "str"
        if kind is bool:
            if not self.option:
                raise ValidationError(
                    f"CommandParam {name}: a flag (type=bool) is an option, given or not.",
                    hint=f'CommandParam("--{name}", type=bool).',
                )
            if choices is not None or low is not None or high is not None:
                raise ValidationError(
                    f"CommandParam {name}: a flag (type=bool) takes no value, so no choices=, "
                    "min= or max=.",
                    hint=f'CommandParam("{name}", type=bool).',
                )
            return _Flag(), "bool"
        raise ValidationError(
            f"CommandParam {name}: type={kind!r} is not int, str, bool or a ParamType.",
            hint=f'CommandParam("{name}", type=int, min=1, max=1000), choices=[...] for str, '
            "type=bool for a flag, or an instance of a ParamType subclass.",
        )

    def _refuse_option_like(self, kind: ParamType) -> None:
        """Refuse a type whose ``pattern()`` or ``Match`` check may admit a value starting with
        ``-``, which the program it fills would read as an option."""
        check = kind.check()
        matched = _MATCH_CALL.fullmatch(check) if isinstance(check, str) else None
        regexes = [kind.pattern(), _go_text(matched.group(1)) if matched else None]
        for regex in (r for r in regexes if isinstance(r, str)):
            if _option_like(regex):
                raise ValidationError(
                    f"CommandParam {self.name}: type={kind!r} admits a value starting with "
                    f"'-' ({regex!r}), which the program would read as an option "
                    "(login-param-option-like).",
                    hint="Anchor the pattern so a value cannot start with -: "
                    "'^[0-9a-f][0-9a-f-]*$'.",
                    context={"rule": "login-param-option-like"},
                )

    def _choices(self, choices: object, low: object, high: object) -> _Choices:
        name = self.name
        if low is not None or high is not None:
            raise ValidationError(
                f"CommandParam {name}: min= and max= bound an int, and this one is a str.",
                hint=f'CommandParam("{name}", type=int, min=1, max=1000).',
            )
        if choices is None:
            raise ValidationError(
                f"CommandParam {name}: a str takes choices=, as a login passes no free string.",
                hint=f'CommandParam("{name}", choices=["production", "maintenance"]).',
            )
        values = tuple(choices) if isinstance(choices, (list, tuple)) else ()
        bad = [v for v in values if not isinstance(v, str) or not _CHOICE.fullmatch(v)]
        if not values or bad or len(set(values)) != len(values):
            said = (
                "offer no value"
                if not values
                else f"offer {', '.join(map(repr, bad)) or 'a value twice'}"
            )
            raise ValidationError(
                f"CommandParam {name}: choices= {said}.",
                hint=f'List distinct words, none starting with "-": CommandParam("{name}", '
                'choices=["a", "b"]).',
            )
        helped = [v for v in values if v in _RUNTIME_HELP]
        if helped:
            raise ValidationError(
                f"CommandParam {name}: choices= offer {helped[0]!r}, the program's own help, "
                "which the client could never pass as a value.",
                hint=f'Spell the choice otherwise: CommandParam("{name}", choices=["usage", ...]).',
            )
        return _Choices(values)

    def _default(self, default: object) -> str | None:
        name = self.name
        if isinstance(self.type, _Flag):
            if default is not None:
                raise ValidationError(
                    f"CommandParam {name}: a flag is given or not, so it has no default.",
                    hint=f'CommandParam("{name}", type=bool).',
                )
            return None
        if not self.option:
            if default is not None:
                raise ValidationError(
                    f"CommandParam {name}: a positional param is required, so it has no default.",
                    hint=f'Make it an option: CommandParam("--{name}", ..., default={default!r}).',
                )
            return None
        if default is None:
            raise ValidationError(
                f"CommandParam {name}: an option the client may leave out needs default=.",
                hint=f'CommandParam("{name}", type=int, min={self.type.low}, '
                f"max={self.type.high}, default={self.type.low})."
                if isinstance(self.type, _Int)
                else f'CommandParam("{name}", ..., default="...").',
            )
        if isinstance(self.type, _Int):
            if (
                isinstance(default, bool)
                or not isinstance(default, int)
                or not (self.type.low <= default <= self.type.high)
            ):
                raise ValidationError(
                    f"CommandParam {name}: default={default!r} is not a whole number from "
                    f"{self.type.low} to {self.type.high}.",
                    hint=f'CommandParam("{name}", type=int, min={self.type.low}, '
                    f"max={self.type.high}, default={self.type.low}).",
                )
            return str(default)
        if isinstance(self.type, _Choices) and default not in self.type.values:
            raise ValidationError(
                f"CommandParam {name}: default={default!r} is not one of its choices.",
                hint=f'CommandParam("{name}", choices=[...], default="{self.type.values[0]}").',
            )
        if not isinstance(default, str) or not default or any(c.isspace() for c in default):
            raise ValidationError(
                f"CommandParam {name}: default={default!r} is not one word.",
                hint=f'CommandParam("{name}", ..., default="...").',
            )
        return default

    @property
    def option(self) -> bool:
        """Whether it is an option (``--name``) rather than positional."""
        return self.name.startswith("--")

    @property
    def is_flag(self) -> bool:
        """Whether it is a flag (``type=bool``)."""
        return isinstance(self.type, _Flag)

    @property
    def dest(self) -> str:
        """Its name in ``runs`` and the program: without the dashes, ``-`` as ``_``."""
        return self.name.removeprefix("--").replace("-", "_")

    def usage(self, bracketed: bool) -> str:
        """The param as the client types it: ``<mode>``, ``--lines N``, ``[--follow]``."""
        if not self.option:
            return f"<{self.dest}>"
        if self.is_flag:
            spelled = self.name
        elif re.fullmatch(r"[0-9]+-[0-9]+", self.type.usage()):
            spelled = f"{self.name} N"
        else:
            spelled = f"{self.name} {self.dest.upper()}"
        return f"[{spelled}]" if bracketed else spelled

    def __repr__(self) -> str:
        words = [json.dumps(self.name)]
        if self.kind == "int":
            assert isinstance(self.type, _Int)
            words += ["type=int", f"min={self.type.low}", f"max={self.type.high}"]
        elif self.kind == "bool":
            words.append("type=bool")
        elif self.kind == "str":
            assert isinstance(self.type, _Choices)
            words.append(f"choices={json.dumps(list(self.type.values))}")
        else:
            words.append(f"type={self.kind}")
        if self.default is not None:
            words.append(
                f"default={self.default if self.kind == 'int' else json.dumps(self.default)}"
            )
        if self.help is not None:
            words.append(f"help={json.dumps(self.help)}")
        return f"CommandParam({', '.join(words)})"

    def payload(self) -> dict[str, object]:
        """What ``show --json`` says of it."""
        return {
            "name": self.dest,
            "option": self.name if self.option else None,
            "type": self.kind,
            "usage": self.type.usage(),
            "default": self.default,
            "help": self.help,
        }


@dataclass(frozen=True, slots=True)
class CommandParamArg:
    """An inline :class:`CommandParam` prefixed with its flag for :class:`Command`."""

    param: CommandParam
    flag: str

    def words(self) -> tuple[str, ...]:
        hole = f"{{{{{self.param.dest}}}}}"
        if self.flag.endswith("="):
            return (f"{self.flag}{hole}",)
        return (self.flag, hole)


@dataclass(frozen=True, slots=True)
class _Word:
    """A word of ``runs``: literal text and ``{{name}}`` holes, or a flag's word."""

    parts: tuple[tuple[bool, str], ...]
    """``(is a param, text)`` in order: the literal text, or the param's name."""
    flag: str | None = None
    """The flag whose ``{{#flag}}...{{/flag}}`` wraps the word, else ``None``."""

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(text for named, text in self.parts if named)

    def literal(self) -> str | None:
        """The word when it holds no param and no flag."""
        if self.flag is None and not self.names:
            return "".join(text for _, text in self.parts)
        return None

    def to_spec(self) -> str | dict[str, object]:
        """The word as a normalized JSON entry for static ``logincli`` and ``ops-exec``."""
        if self.flag is not None:
            return {"flag": self.flag, "word": self.parts[0][1]}
        if not self.names:
            return "".join(text for _, text in self.parts)
        return {
            "parts": [{"param": text} if named else {"lit": text} for named, text in self.parts]
        }

    def shown(self) -> str:
        """The word as ``runs:`` prints it: ``<name>`` for a value, ``[word]`` for a flag's."""
        if self.flag is not None:
            return f"[{self.parts[0][1]}]"
        return "".join(f"<{text}>" if named else text for named, text in self.parts)


def _parse(where: str, word: object) -> _Word:
    """*word* of ``runs=`` as its parts, or a refusal naming the spelling."""
    if not isinstance(word, str) or not word or "\0" in word:
        raise ValidationError(
            f"{where}: runs= holds {word!r}, which is not a word.",
            hint='Each word is a non-empty str: a literal, a path, "{{lines}}" or '
            '"{{#follow}}-f{{/follow}}".',
        )
    if any(c.isspace() for c in word):
        raise ValidationError(
            f"{where}: runs= word {word!r} holds a space, and a word is never split.",
            hint=f"Give each word its own string: {', '.join(map(json.dumps, word.split()))}.",
        )
    if "{{#" in word or "{{/" in word:
        found = _FLAG_WORD.fullmatch(word)
        inner = found.group(2) if found else ""
        if (
            found is None
            or found.group(1) != found.group(3)
            or not inner
            or "{{" in inner
            or "}}" in inner
        ):
            raise ValidationError(
                f"{where}: runs= word {word!r} is not one flag's word.",
                hint='Wrap a whole literal word in its flag: "{{#follow}}-f{{/follow}}".',
            )
        return _Word(((False, inner),), flag=found.group(1))
    parts: list[tuple[bool, str]] = []
    at = 0
    for found in _TEMPLATE.finditer(word):
        if found.start() > at:
            parts.append((False, word[at : found.start()]))
        parts.append((True, found.group(1)))
        at = found.end()
    if at < len(word):
        parts.append((False, word[at:]))
    rest = "".join(text for named, text in parts if not named)
    if "{{" in rest or "}}" in rest:
        raise ValidationError(
            f"{where}: runs= word {word!r} holds a brace no template closes.",
            hint='Name a param as "{{lines}}", or "--lines={{lines}}" inside a word.',
        )
    return _Word(tuple(parts))


@dataclass(frozen=True, slots=True, init=False, repr=False)
class Command:
    """A command of a :class:`Login`, as an argparse subparser:
    ``Command(params=[CommandParam("mode", choices=["a", "b"])], runs=["/usr/bin/switch",
    "{{mode}}"], sudo=True, help="switch the mode")``.

    *runs* is the argv, its first word the program's absolute path; each word is a literal,
    a path (``directory / "file"``), a word with ``{{name}}`` holes each param's value
    fills (``"--lines={{lines}}"`` stays one word), or a flag's whole word wrapped in
    ``{{#flag}}...{{/flag}}``, which exists only when the client gives the flag. A word is
    never split and nothing passes through a shell; every param is in *runs*, and every
    ``{{name}}`` names a param (``login-param-unused``, ``login-param-unknown``).
    *sudo* runs it as root through the privileged ``ops-exec`` Unix-socket daemon (never
    ``sudo``), which authenticates the caller via ``SO_PEERCRED``, checks *modes* and every
    parameter against the measured ``/etc/tundravm/cli/<name>.json`` manifest, and execs the
    exact argv directly with ``/dev/null`` stdin and streamed stdout/stderr (non-interactive).
    *modes* offers it in those ``Network(modes=)`` modes only; *dev* makes it exist in
    development builds only, the profiles whose ``production=`` is ``False``. *help* is
    its line in the listing.
    """

    params: tuple[CommandParam, ...]
    runs: tuple[str, ...]
    sudo: bool
    modes: tuple[str, ...]
    dev: bool
    help: str | None
    words: tuple[_Word, ...] = field(compare=False)

    @overload
    def __init__(
        self,
        params: Sequence[CommandParam] = (),
        runs: Sequence[str | CommandParam | CommandParamArg] | None = None,
        *,
        sudo: bool = False,
        modes: Sequence[str] = (),
        dev: bool = False,
        help: str | None = None,  # noqa: A002 - argparse's keyword
    ) -> None: ...

    @overload
    def __init__(
        self,
        params: list[str | CommandParam | CommandParamArg]
        | tuple[str | CommandParam | CommandParamArg, ...],
        /,
        *,
        sudo: bool = False,
        modes: Sequence[str] = (),
        dev: bool = False,
        help: str | None = None,  # noqa: A002 - argparse's keyword
    ) -> None: ...

    def __init__(
        self,
        params: Sequence[CommandParam]
        | list[str | CommandParam | CommandParamArg]
        | tuple[str | CommandParam | CommandParamArg, ...] = (),
        runs: Sequence[str | CommandParam | CommandParamArg] | None = None,
        *,
        sudo: bool = False,
        modes: Sequence[str] = (),
        dev: bool = False,
        help: str | None = None,  # noqa: A002 - argparse's keyword
    ) -> None:
        # Allow Command(["/usr/bin/systemctl", "reboot"], ...) as shorthand for runs=[...],
        # while still refusing loose string args like Command("/usr/bin/x", "reboot").
        if (
            runs is None
            and isinstance(params, Sequence)
            and not isinstance(params, (str, bytes, CommandParam))
            and params
            and not all(isinstance(p, CommandParam) for p in params)
        ):
            runs, params = params, ()
        self._refuse_positional(params, runs, sudo)
        if isinstance(runs, str) or not isinstance(runs, Sequence):
            raise ValidationError(
                f"Command: runs={runs!r} is not a list of words.",
                hint=f"Command(runs=[{json.dumps(runs) if isinstance(runs, str) else '...'}]).",
            )
        if isinstance(params, CommandParam) or not isinstance(params, Sequence):
            raise ValidationError(
                "Command: params= takes a list of CommandParam.",
                hint='params=[CommandParam("mode", choices=["a", "b"])].',
            )
        collected_params, expanded_runs = self._expand_inline(params, runs)
        object.__setattr__(self, "params", collected_params)
        object.__setattr__(self, "runs", expanded_runs)
        object.__setattr__(self, "sudo", sudo)
        object.__setattr__(self, "modes", modes)
        object.__setattr__(self, "dev", dev)
        object.__setattr__(self, "help", help)
        for keyword, value in (("sudo", sudo), ("dev", dev)):
            if not isinstance(value, bool):
                raise ValidationError(
                    f"Command: {keyword}= must be True or False.", hint=f"{keyword}=True."
                )
        if help is not None and (not isinstance(help, str) or not help.strip() or "\n" in help):
            raise ValidationError(
                f"Command: help={help!r} is not one line of text.",
                hint='Command(..., help="reboot the VM").',
            )
        self._check_modes()
        self._check_params()
        object.__setattr__(self, "words", tuple(_parse(self._where, w) for w in self.runs))
        self._check_words()
        if self.sudo:
            self._check_sudo()

    @classmethod
    def tail(
        cls,
        path: str,
        *,
        default: int = 200,
        max: int = 10000,  # noqa: A002 - matches CommandParam.int
        sudo: bool = False,
        modes: Sequence[str] = (),
        dev: bool = False,
        help: str | None = None,  # noqa: A002 - matches Command
    ) -> Command:
        """Stream a log file with ``--lines`` and ``--follow`` (``-f``)."""
        return cls(
            [
                "/usr/bin/tail",
                CommandParam.int(
                    "--lines", min=1, max=max, default=default, help="lines from the end"
                ).arg(),
                CommandParam.flag("--follow", "-f", help="keep printing as the file grows"),
                path,
            ],
            sudo=sudo,
            modes=modes,
            dev=dev,
            help=help,
        )

    @classmethod
    def reboot(
        cls,
        *,
        modes: Sequence[str] = (),
        dev: bool = False,
        help: str | None = "reboot the VM",  # noqa: A002 - matches Command
    ) -> Command:
        """Reboot the VM via ``systemctl reboot`` (run as root)."""
        return cls(["/usr/bin/systemctl", "reboot"], sudo=True, modes=modes, dev=dev, help=help)

    @classmethod
    def restart(
        cls,
        target: str | Service | ServiceRef | Component,
        *,
        modes: Sequence[str] = (),
        dev: bool = False,
        help: str | None = None,  # noqa: A002 - matches Command
    ) -> Command:
        """Restart a systemd service via ``systemctl restart`` (run as root).

        *target* may be a :class:`~tundravm.Service`, a :class:`~tundravm.components.ServiceRef`,
        a single-service :class:`~tundravm.components.Component`, or a unit name (``"lighthouse"``
        or ``"lighthouse.service"``).
        """
        unit = _restart_unit(target)
        stem = unit.removesuffix(".service")
        return cls(
            ["/usr/bin/systemctl", "restart", unit],
            sudo=True,
            modes=modes,
            dev=dev,
            help=f"restart {stem}" if help is None else help,
        )

    @classmethod
    def shell(
        cls,
        *,
        shell: str = "/usr/bin/bash",
        modes: Sequence[str] = (),
        dev: bool = True,
        help: str | None = "open an interactive shell",  # noqa: A002 - matches Command
    ) -> Command:
        """Open an interactive shell (development builds only by default)."""
        return cls([shell], modes=modes, dev=dev, help=help)

    @staticmethod
    def _expand_inline(
        params: Sequence[object], runs: Sequence[object]
    ) -> tuple[tuple[object, ...], tuple[object, ...]]:
        """Expand inline :class:`CommandParam` items inside *runs* into canonical ``params``
        and ``{{name}}`` / ``{{#flag}}word{{/flag}}`` template words."""
        declared: list[object] = list(params)
        seen = {p.dest: p for p in declared if isinstance(p, CommandParam)}
        words: list[object] = []
        for item in runs:
            if isinstance(item, CommandParamArg):
                param = item.param
                existing = seen.get(param.dest)
                if existing is None:
                    declared.append(param)
                    seen[param.dest] = param
                elif existing != param:
                    declared.append(param)
                words.extend(item.words())
                continue
            if not isinstance(item, CommandParam):
                words.append(item)
                continue
            existing = seen.get(item.dest)
            if existing is None:
                declared.append(item)
                seen[item.dest] = item
            elif existing != item:
                declared.append(item)  # _check_params reports the duplicate cleanly
            if item.is_flag:
                emitted = item.emit if item.emit is not None else item.name
                words.append(f"{{{{#{item.dest}}}}}{emitted}{{{{/{item.dest}}}}}")
            else:
                words.append(f"{{{{{item.dest}}}}}")
        return tuple(declared), tuple(words)

    @staticmethod
    def _refuse_positional(params: object, runs: object, sudo: object) -> None:
        """Refuse ``Command("/usr/bin/x", ...)``, the argv as positional words."""
        argv = [params] if isinstance(params, str) else None
        if argv is None and isinstance(params, (list, tuple)):
            if params and all(isinstance(p, str) for p in params):
                argv = list(params)
        if argv is None:
            if runs is None:
                raise ValidationError(
                    "Command() runs nothing: runs= is the argv.",
                    hint='Command(runs=["/usr/bin/app-status"]).',
                )
            return
        if isinstance(runs, str):
            argv.append(runs)
        words = ", ".join(json.dumps(word) for word in argv)
        raise ValidationError(
            "Command: the argv is runs=, a list of words, and params= the params it takes.",
            hint=f"Command(runs=[{words}]{', sudo=True' if sudo is True else ''}).",
        )

    @property
    def _where(self) -> str:
        first = self.runs[0] if self.runs and isinstance(self.runs[0], str) else "?"
        return f"Command {first}"

    def _check_modes(self) -> None:
        modes = self.modes
        if isinstance(modes, str) or not isinstance(modes, Sequence):
            raise ValidationError(
                f"Command: modes={modes!r} is not a list of mode names.",
                hint='modes=["maintenance"].',
            )
        object.__setattr__(self, "modes", tuple(modes))
        for mode in self.modes:
            if not isinstance(mode, str) or not _MODE_NAME.fullmatch(mode):
                raise ValidationError(
                    f"Command: modes= names {mode!r}, not a firewall mode's name.",
                    hint='Name a mode of Firewall(modes=): modes=["maintenance"].',
                )
            if mode in _MODE_RESERVED:
                raise ValidationError(
                    f"Command: modes= names {mode!r}, a word of the security mode (run mode), "
                    "not a firewall mode.",
                    hint='Name a mode of Firewall(modes=): modes=["maintenance"].',
                )
        if len(set(self.modes)) != len(self.modes):
            raise ValidationError("Command: modes= names a mode twice.", hint="Name each once.")

    def _check_params(self) -> None:
        if not all(isinstance(p, CommandParam) for p in self.params):
            raise ValidationError(
                f"{self._where}: params= takes CommandParam values.",
                hint='params=[CommandParam("--lines", type=int, min=1, max=1000, default=100)].',
            )
        names = [p.dest for p in self.params]
        twice = sorted({n for n in names if names.count(n) > 1})
        if twice:
            raise ValidationError(
                f"{self._where}: params= names {', '.join(twice)} twice.",
                hint="Give each CommandParam its own name.",
            )

    def _check_words(self) -> None:
        where = self._where
        if not self.runs:
            raise ValidationError(
                "Command: runs= is empty, so it runs nothing.",
                hint='Command(runs=["/usr/bin/app-status"]).',
            )
        first = self.words[0].literal()
        if first is None or not first.startswith("/"):
            raise ValidationError(
                f"Command: runs= starts with {self.runs[0]!r}, not the program's absolute path, "
                "and nothing is run by name.",
                hint='Start with the program\'s path: runs=["/usr/bin/...", ...].',
            )
        params = {p.dest: p for p in self.params}
        used: set[str] = set()
        for word in self.words:
            for name in (*word.names, *([word.flag] if word.flag else [])):
                param = params.get(name)
                if param is None:
                    raise ValidationError(
                        f"{where}: runs= names {{{{{name}}}}}, which no param declares "
                        "(login-param-unknown).",
                        hint=f"Declare it: params=[{_param_hint(f'--{name}')}], or name one of "
                        f"{', '.join(params) or 'its params'}.",
                        context={"rule": "login-param-unknown"},
                    )
                if param.is_flag and word.flag is None:
                    raise ValidationError(
                        f"{where}: {param.name} is a flag, so it has no value for {{{{{name}}}}}.",
                        hint="Wrap the word it adds: "
                        f'"{{{{#{name}}}}}{param.name}{{{{/{name}}}}}".',
                    )
                if not param.is_flag and word.flag is not None:
                    raise ValidationError(
                        f"{where}: {param.name} takes a value, so it is no flag to wrap a word.",
                        hint=f'Write its value: "{{{{{name}}}}}".',
                    )
                used.add(name)
        unused = [p for p in self.params if p.dest not in used]
        if unused:
            param = unused[0]
            spelled = (
                f'"{{{{#{param.dest}}}}}{param.name}{{{{/{param.dest}}}}}"'
                if param.is_flag
                else f'"{{{{{param.dest}}}}}"'
            )
            raise ValidationError(
                f"{where}: param {param.name} appears nowhere in runs=, so what the client "
                "types would be dropped (login-param-unused).",
                hint=f"Put it in the argv: runs=[..., {spelled}], or drop the param.",
                context={"rule": "login-param-unused"},
            )

    def _check_sudo(self) -> None:
        """Refuse a root command whose parameter type is unbounded."""
        where = f"{self._where} (sudo=True)"
        params = {p.dest: p for p in self.params}
        for word in self.words:
            for name in word.names:
                kind = params[name].type
                pattern = kind.pattern()
                if pattern is None and not isinstance(kind, _Choices):
                    raise ValidationError(
                        f"{where}: {params[name].name}'s type {params[name].kind} has no "
                        "pattern, so a root command refuses unbounded values.",
                        hint="Return an anchored regular expression from the type's pattern(): "
                        "'^[0-9a-f]{64}$'.",
                    )
                if pattern is not None and not _bounded_pattern(pattern):
                    raise ValidationError(
                        f"{where}: {params[name].name}'s pattern {pattern!r} is not an anchored "
                        "regular expression of one word.",
                        hint="Anchor it (^...$), match no space (no . and no [^...]) and leave out "
                        "quotes, \\ , : and =: '^[0-9a-f]{64}$'.",
                    )

    def usage(self, name: str) -> str:
        """The command as the client types it: ``logs [--lines N] [--follow]``."""
        return " ".join([name, *(p.usage(True) for p in self.params)])

    def notes(self, root: bool) -> list[str]:
        """What the listing says beside its help: ``as root``, ``maintenance only``."""
        found = ["as root"] if root and self.sudo else []
        if self.modes:
            found.append(" or ".join(self.modes) + " only")
        return found

    def shown(self) -> str:
        """The argv as the help's ``runs:`` line prints it: ``<lines>`` for a value,
        ``[-f]`` for a flag's word, ``(as root)`` after a root command's."""
        line = " ".join(word.shown() for word in self.words)
        return f"{line} (as root)" if self.sudo else line

    def __repr__(self) -> str:
        words = []
        if self.params:
            words.append(f"params=[{', '.join(map(repr, self.params))}]")
        words.append(f"runs={json.dumps(list(self.runs))}")
        if self.sudo:
            words.append("sudo=True")
        if self.modes:
            words.append(f"modes={json.dumps(list(self.modes))}")
        if self.dev:
            words.append("dev=True")
        if self.help is not None:
            words.append(f"help={json.dumps(self.help)}")
        return f"Command({', '.join(words)})"

    def payload(self, name: str, profiles: Sequence[str]) -> dict[str, object]:
        """What ``show --json`` says of it, *profiles* the ones it exists in."""
        return {
            "name": name,
            "help": self.help,
            "params": [p.payload() for p in self.params],
            "runs": list(self.runs),
            "sudo": self.sudo,
            "modes": list(self.modes),
            "profiles": list(profiles),
        }


def _go_text(literal: str) -> str:
    """The text of a Go string *literal*, ``-`` for one Python cannot read (always refused)."""
    try:
        text = ast.literal_eval(literal)
    except (SyntaxError, ValueError):
        return "-"
    return text if isinstance(text, str) else "-"


def _option_like(regex: str) -> bool:
    """Whether *regex* may match a value starting with ``-``: unless every alternative
    begins, after its ``^``, with a literal character or a class that leaves ``-`` out,
    and no quantifier lets that first atom be absent."""
    for alternative in _alternatives(regex):
        rest = alternative.lstrip("^")
        if not rest or rest == "$":
            continue
        atom, after = _first_atom(rest)
        if atom is None or _admits_dash(atom) or after.startswith(("?", "*", "{0,", "{0}")):
            return True
    return False


def _alternatives(regex: str) -> list[str]:
    """*regex* split at each ``|`` outside brackets and parentheses."""
    found, depth, start, at = [], 0, 0, 0
    while at < len(regex):
        char = regex[at]
        if char == "\\":
            at += 2
            continue
        if char == "[":
            at = _bracket_end(regex, at)
            continue
        depth += {"(": 1, ")": -1}.get(char, 0)
        if char == "|" and depth == 0:
            found.append(regex[start:at])
            start = at + 1
        at += 1
    return [*found, regex[start:]]


def _bracket_end(regex: str, at: int) -> int:
    """The index just past the class opening at *at*."""
    at += 1
    at += regex[at : at + 1] == "^"
    at += regex[at : at + 1] == "]"
    while at < len(regex) and regex[at] != "]":
        at += 2 if regex[at] == "\\" else 1
    return at + 1


def _first_atom(rest: str) -> tuple[str | None, str]:
    """The first atom of *rest* and what follows it, ``None`` for a group or ``.``."""
    if rest[0] in "(.":
        return None, ""
    end = _bracket_end(rest, 0) if rest[0] == "[" else 2 if rest[0] == "\\" else 1
    return rest[:end], rest[end:]


def _admits_dash(atom: str) -> bool:
    """Whether the atom (a character, an escape or a class) matches ``-``."""
    if atom.startswith("\\"):
        escaped = atom[1:]
        return escaped not in _SAFE_ESCAPES and (escaped.isalnum() or escaped == "-")
    if not atom.startswith("["):
        return atom == "-"
    body = atom[1:-1]
    if body.startswith("^") or "[:" in body:
        return True
    at = 0
    while at < len(body):
        low = body[at : at + 2] if body[at] == "\\" else body[at]
        at += len(low)
        if body[at : at + 1] == "-" and at + 1 < len(body):
            high = body[at + 1 : at + 3] if body[at + 1] == "\\" else body[at + 1]
            at += 1 + len(high)
            if len(low) > 1 or len(high) > 1 or ord(low) <= ord("-") <= ord(high):
                return True
            continue
        if low in ("-", "\\-"):
            return True
    return False


def _bounded_pattern(pattern: object) -> bool:
    """Whether *pattern* is anchored and matches one non-space token."""
    if not isinstance(pattern, str) or len(pattern) < 3:
        return False
    if not (pattern.startswith("^") and pattern.endswith("$")):
        return False
    core = pattern[1:-1]
    if _PATTERN_REFUSED & set(core) or "^" in core or "$" in core:
        return False
    if not all("!" <= c <= "~" for c in core) or "." in _PATTERN_BRACKET.sub("", core):
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def table(rows: Sequence[tuple[str, str]]) -> list[str]:
    """*rows* as the program prints two columns: indented two spaces, the second aligned."""
    width = max((len(left) for left, _ in rows), default=0)
    return [
        f"  {left}{' ' * (width - len(left))}  {right}" if right else f"  {left}"
        for left, right in rows
    ]


def annotated(help: str | None, notes: Sequence[str]) -> str:  # noqa: A002 - the field's name
    """*help* with *notes* in parentheses after it, as the program prints them."""
    if not notes:
        return help or ""
    return f"{help or ''} ({', '.join(notes)})".strip()


def _parse_check(param: CommandParam) -> dict[str, object]:
    """Parse a custom ``ParamType.check()`` call into structured JSON validator fields."""
    check = param.type.check()
    if not isinstance(check, str) or not _CHECK_CALL.fullmatch(check):
        raise ValidationError(
            f"CommandParam {param.name}: type={param.kind}'s check() is {check!r}, not one call "
            "of the runtime's Int, OneOf or Match on value with literal arguments.",
            hint='Return Match(value, "^[0-9a-f]{64}$"), Int(value, 1, 100) or OneOf(value, '
            '"a", "b"), each string a Go literal (json.dumps(text)).',
        )
    tree = ast.parse(check, mode="eval").body
    assert isinstance(tree, ast.Call) and isinstance(tree.func, ast.Name)
    fn = tree.func.id
    args = [ast.literal_eval(arg) for arg in tree.args[1:]]
    if fn == "Int":
        if len(args) != 2 or not all(isinstance(v, int) and not isinstance(v, bool) for v in args):
            raise ValidationError(
                f"CommandParam {param.name}: Int() takes two integer bounds, got {check!r}.",
                hint="Return Int(value, 1, 100).",
            )
        return {"kind": "int", "min": args[0], "max": args[1]}
    if fn == "OneOf":
        if not args or not all(isinstance(v, str) for v in args):
            raise ValidationError(
                f"CommandParam {param.name}: OneOf() takes string choices, got {check!r}.",
                hint='Return OneOf(value, "a", "b").',
            )
        return {"kind": "choices", "choices": list(args)}
    if fn == "Match":
        if len(args) != 1 or not isinstance(args[0], str):
            raise ValidationError(
                f"CommandParam {param.name}: Match() takes one regex string, got {check!r}.",
                hint='Return Match(value, "^[0-9a-f]{64}$").',
            )
        return {"kind": "pattern", "pattern": args[0]}
    raise ValidationError(
        f"CommandParam {param.name}: unsupported check {check!r}.",
        hint='Return Match(value, "..."), Int(value, lo, hi) or OneOf(value, ...).',
    )


def _param_spec(param: CommandParam) -> dict[str, object]:
    """One :class:`CommandParam` as a structured JSON object for ``logincli`` / ``ops-exec``."""
    spec: dict[str, object] = {"name": param.dest}
    if param.option:
        spec["option"] = param.name
    if param.is_flag:
        spec["kind"] = "flag"
    elif isinstance(param.type, _Int):
        spec["kind"] = "int"
        spec["min"] = param.type.low
        spec["max"] = param.type.high
    elif isinstance(param.type, _Choices):
        spec["kind"] = "choices"
        spec["choices"] = list(param.type.values)
    else:
        spec.update(_parse_check(param))
        if param.type.usage():
            spec["usage"] = param.type.usage()
    if param.default is not None:
        spec["default"] = param.default
    if param.help is not None:
        spec["help"] = param.help
    return spec


def command_spec(name: str, command: Command) -> dict[str, object]:
    """One :class:`Command` as a structured JSON object for ``logincli`` / ``ops-exec``."""
    spec: dict[str, object] = {"name": name}
    if command.help is not None:
        spec["help"] = command.help
    if command.sudo:
        spec["root"] = True
    if command.modes:
        spec["modes"] = list(command.modes)
    if command.params:
        spec["params"] = [_param_spec(p) for p in command.params]
    spec["runs"] = [w.to_spec() for w in command.words]
    return spec


def manifest(
    login: str,
    help: str | None,  # noqa: A002
    entries: Sequence[tuple[str, Command]],
    *,
    ops_socket: str | None = None,
) -> str:
    """Measured ``/etc/tundravm/cli/<login>.json`` consumed by ``logincli`` and ``ops-exec``."""
    payload: dict[str, object] = {"login": login}
    if help is not None:
        payload["help"] = help
    if ops_socket is not None:
        payload["ops_socket"] = ops_socket
    payload["commands"] = [command_spec(name, cmd) for name, cmd in entries]
    return json.dumps(payload, indent=2) + "\n"
