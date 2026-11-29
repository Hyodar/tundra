"""The public surface: one frozen ``__all__`` per namespace, and one home per name."""

from __future__ import annotations

import contextlib
import importlib
import inspect
import pkgutil
import re
from pathlib import Path

import pytest

import tundravm
from tundravm import _reference, check, declarative

# Changing one of these lists changes the public API: update it deliberately, in review.
ROOT = [
    "AptRepository",
    "Debian",
    "DebianConfig",
    "File",
    "Group",
    "Image",
    "Kernel",
    "KernelFragment",
    "KernelPatch",
    "Mkosi",
    "Package",
    "Profile",
    "RootFS",
    "Service",
    "Tree",
    "User",
    "__version__",
    "build",
    "compile",
    "doctor",
    "load",
    "lower",
]
PORTS = ["TCP", "TLS", "UDP", "AttestedTLS"]
SYSTEMD = [
    "Calendar",
    "DropIn",
    "Every",
    "Hardening",
    "HttpProbe",
    "Listen",
    "Notify",
    "Resources",
    "Shutdown",
    "TcpProbe",
]
COMPONENTS = [
    "Component",
    "ComponentReady",
    "Diagnostic",
    "Endpoint",
    "Resolved",
    "Rule",
    "ServiceReady",
    "ServiceRef",
]
ACCESS = ["Command", "CommandParam", "DevAccess", "Login", "ParamType", "SshAccess"]
NETWORK = ["Egress", "Host", "Mode", "Network", "Open", "StaticAddress"]
TEE = ["EVIDENCE", "Tdxs", "TeeBase"]
CONTAINER = ["Bind", "Container", "ContainerSsh"]
OBSERVABILITY = [
    "HostMetrics",
    "JournalExport",
    "Logrotate",
    "Observability",
    "PrometheusRemoteWrite",
    "Proxy",
    "RecordingRule",
    "Selector",
    "SigV4",
    "UnitMetrics",
    "VolumeMetrics",
]
STORAGE = ["Volume", "VolumeDirectory"]
SECRETS = [
    "AttestedPull",
    "AwsSecretsManager",
    "AzureKeyVault",
    "Credential",
    "GcpSecretManager",
    "GeneratedKey",
    "InstanceKey",
    "OperatorPush",
    "Secret",
    "SecretBinding",
    "TpmSeal",
    "Vault",
]
SOURCES = [
    "Build",
    "Cargo",
    "CargoBinary",
    "Dotnet",
    "Git",
    "Go",
    "GoBinary",
    "Http",
    "Install",
    "Local",
]
ERRORS = [
    "ArtifactError",
    "AttestationError",
    "BackendExecutionError",
    "DeploymentError",
    "ErrorCode",
    "LintError",
    "LockfileError",
    "MeasurementError",
    "PolicyError",
    "ReproducibilityError",
    "SourceError",
    "StateError",
    "TdxError",
    "ValidationError",
]

TESTING = [
    "UPDATE_GOLDEN_ENV",
    "BootResult",
    "BootUnavailable",
    "ConsoleScan",
    "FakeCall",
    "FakeEndpoint",
    "FakeFetch",
    "FakeMkosi",
    "FakeSources",
    "HttpResponse",
    "PROBE_DONE",
    "ProbeReport",
    "ImageFile",
    "InitStep",
    "Lintable",
    "PlannedImage",
    "Profiles",
    "UnitView",
    "assert_clean",
    "assert_diagnostic",
    "assert_probe",
    "assert_tree",
    "boot",
    "boot_unavailable",
    "build_unavailable",
    "image_file",
    "plan",
    "read_lock",
    "read_probe",
    "run_cli",
    "scan_console",
]

NAMESPACES = {
    "tundravm": ROOT,
    "tundravm.ports": PORTS,
    "tundravm.systemd": SYSTEMD,
    "tundravm.components": COMPONENTS,
    "tundravm.components.tee": TEE,
    "tundravm.components.network": NETWORK,
    "tundravm.components.access": ACCESS,
    "tundravm.components.container": CONTAINER,
    "tundravm.components.observability": OBSERVABILITY,
    "tundravm.storage": STORAGE,
    "tundravm.secrets": SECRETS,
    "tundravm.sources": SOURCES,
    "tundravm.errors": ERRORS,
    "tundravm.testing": TESTING,
}
"""Every public namespace and its names."""

REUSED_FROM_DECLARATIVE = [
    "Build",
    "Calendar",
    "Cargo",
    "CargoBinary",
    "Diagnostic",
    "Dotnet",
    "DropIn",
    "Every",
    "Git",
    "Go",
    "GoBinary",
    "Group",
    "Hardening",
    "Http",
    "Install",
    "Listen",
    "Local",
    "Login",
    "Resolved",
    "StaticAddress",
    "User",
]
"""Names the public surface keeps rather than re-spells: the internal model's own objects.

Everything else an image file writes is a value of the private ``tundravm._image``; the
internal ``Recipe``, ``Variant``, ``Fragment`` and the 43-field ``Service`` are not exported.
"""


def _home(name: str) -> object:
    (module,) = [module for module, names in NAMESPACES.items() if name in names]
    return getattr(importlib.import_module(module), name)


def test_the_reference_covers_every_namespace() -> None:
    assert _reference.MODULES == tuple(NAMESPACES)


def test_root_all_is_frozen() -> None:
    assert sorted(tundravm.__all__) == sorted(ROOT)
    assert len(tundravm.__all__) == len(set(tundravm.__all__))


def test_ports_all_is_frozen() -> None:
    assert sorted(importlib.import_module("tundravm.ports").__all__) == sorted(PORTS)


def test_systemd_all_is_frozen() -> None:
    assert sorted(importlib.import_module("tundravm.systemd").__all__) == sorted(SYSTEMD)


@pytest.mark.parametrize("module", [name for name in NAMESPACES if "components" in name])
def test_components_all_is_frozen(module: str) -> None:
    assert sorted(importlib.import_module(module).__all__) == sorted(NAMESPACES[module])


def test_storage_all_is_frozen() -> None:
    assert sorted(importlib.import_module("tundravm.storage").__all__) == sorted(STORAGE)


def test_secrets_all_is_frozen() -> None:
    assert sorted(importlib.import_module("tundravm.secrets").__all__) == sorted(SECRETS)


def test_sources_all_is_frozen() -> None:
    assert sorted(importlib.import_module("tundravm.sources").__all__) == sorted(SOURCES)


def test_errors_all_is_frozen() -> None:
    assert sorted(importlib.import_module("tundravm.errors").__all__) == sorted(ERRORS)


def test_testing_all_is_frozen() -> None:
    assert sorted(importlib.import_module("tundravm.testing").__all__) == sorted(TESTING)


@pytest.mark.parametrize(
    "module",
    [*NAMESPACES, "tundravm.declarative", "tundravm.declarative.utils"],
)
def test_every_exported_name_imports(module: str) -> None:
    imported = importlib.import_module(module)
    exported = imported.__all__
    assert exported, module
    assert len(exported) == len(set(exported)), module
    missing = [name for name in exported if not hasattr(imported, name)]
    assert missing == [], f"{module}.__all__ names it does not define: {missing}"
    namespace: dict[str, object] = {}
    exec(f"from {module} import *", namespace)
    assert set(exported) <= set(namespace), module


def test_every_public_object_has_one_home() -> None:
    homes: dict[int, list[str]] = {}
    for module in _reference.MODULES:
        imported = importlib.import_module(module)
        for name in imported.__all__:
            value = getattr(imported, name)
            if isinstance(value, type) or callable(value):
                homes.setdefault(id(value), []).append(f"{module}.{name}")
    assert [paths for paths in homes.values() if len(paths) > 1] == []


def test_root_reexports_everyday_symbols_without_leaking_errors_or_testing() -> None:
    for module, names in NAMESPACES.items():
        if module == "tundravm":
            continue
        imported = importlib.import_module(module)
        if module in ("tundravm.errors", "tundravm.testing"):
            for name in names:
                assert not hasattr(tundravm, name), f"tundravm.{name} should stay in {module}"
        else:
            for name in names:
                assert getattr(tundravm, name) is getattr(imported, name), (
                    f"tundravm.{name} does not match {module}.{name}"
                )


def test_no_private_module_looks_like_a_namespace() -> None:
    public = {name.removeprefix("tundravm.") for name in _reference.MODULES}
    # The internal modules a reader could take for a namespace of the SDK are private.
    package = Path(tundravm.__file__ or "").parent
    for gone in ("image", "observability", "platforms"):
        assert gone not in public
        # A stale ``__pycache__`` directory would import as a namespace package, so the
        # check is for source files, not for the import failing.
        assert not (package / f"{gone}.py").exists(), gone
        assert not list((package / gone).glob("*.py")), gone
    components = importlib.import_module("tundravm.components")
    submodules = [m.name for m in pkgutil.iter_modules(components.__path__)]
    shipped = [name for name in submodules if not name.startswith("_")]
    assert sorted(shipped) == sorted(check.SHIPPED_MODULES), submodules
    assert {f"tundravm.components.{name}" for name in shipped} <= set(_reference.MODULES)


def test_reused_names_are_the_declarative_objects() -> None:
    for name in REUSED_FROM_DECLARATIVE:
        value = _home(name)
        assert value is getattr(declarative, name, None) or value is getattr(
            declarative.utils, name
        ), name


def test_the_component_library_is_components() -> None:
    components = importlib.import_module("tundravm.components")
    shipped = [
        "DevAccess",
        "Network",
        "Observability",
        "SshAccess",
        "Tdxs",
        "TeeBase",
    ]
    for name in shipped:
        value = _home(name)
        assert isinstance(value, type), name
        assert issubclass(value, components.Component), name
        assert value.__module__.startswith("tundravm.components._"), name
    # Application components are the image author's: an example carries the ones it needs.
    for name in ("Nethermind", "Lighthouse", "TaikoClient", "Raiko"):
        assert not hasattr(components, name), name


def test_the_internal_model_is_not_exported() -> None:
    gone = ["Recipe", "Variant", "Fragment", "Task", "Unit", "Disk", "Key", "Secrets"]
    exported = {name for names in NAMESPACES.values() for name in names}
    for name in gone:
        assert name not in exported, name
        assert not hasattr(tundravm, name), name
        assert hasattr(declarative, name), f"{name} must stay importable from the internals"
    # tundravm.load is the one loader, of Image files; the internal model has none.
    assert not hasattr(declarative, "load")
    assert not hasattr(importlib.import_module("tundravm.recipe"), "load_recipe")


def test_the_public_surface_says_profile() -> None:
    """No public signature or docstring, nor what compile and build return, says variant."""
    lifecycle = declarative.lifecycle
    values = [
        getattr(importlib.import_module(module), name)
        for module in _reference.MODULES
        for name in importlib.import_module(module).__all__
    ]
    found = []
    for value in [*values, lifecycle.Tree, lifecycle.Artifact]:
        members = [value, *vars(value).values()] if isinstance(value, type) else [value]
        for member in filter(callable, members):
            text = inspect.getdoc(member) or ""
            with contextlib.suppress(TypeError, ValueError):
                text += str(inspect.signature(member))
            if re.search(r"(?<!in)variant", text, re.IGNORECASE):
                found.append(getattr(member, "__qualname__", repr(member)))
    assert found == []


def test_the_api_reference_names_no_internal_model() -> None:
    """The reference speaks the public model: no recipe, fragment or variant. A kernel config
    fragment is Kconfig's word, not the internal model's."""
    kernel = r"KernelFragment|\*?fragments\*?[:=]?|`\.config` fragment"
    text = re.sub(kernel, "", _reference.api_markdown())
    found = re.findall(r".{0,30}\b(?:[Rr]ecipes?|[Ff]ragments?|[Vv]ariants?)\b.{0,30}", text)
    assert found == []


@pytest.mark.parametrize(
    ("shown", "not_shown"),
    [
        ("mode: int = 0o644", "mode: int = 420"),
        ("mode: int = 0o750", "mode: int = 488"),
        ("mode: int | None = 0o755", "mode: int | None = 493"),
    ],
)
def test_the_api_reference_prints_a_file_mode_in_octal(shown: str, not_shown: str) -> None:
    text = _reference.api_markdown()
    assert shown in text and not_shown not in text
