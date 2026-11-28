"""tundravm: confidential VM images declared as one :class:`Image`.

An :class:`Image` names what it runs (:class:`Service` values, components, :class:`Profile`
variations), what it contains (:class:`Package`, :class:`File`, :class:`Tree`,
:class:`User`, :class:`Group`) and its foundation (:class:`Debian` with its
:class:`AptRepository` archives, :class:`Kernel` with the :class:`DebianConfig`,
:class:`KernelFragment` and :class:`KernelPatch` a built one takes, :class:`RootFS`, the
:class:`Mkosi` escape), and nothing about how it is built. Everything
a confidential image needs and no one wants to repeat is implied: Debian trixie from the
locked snapshot, a measured UKI, NTS time, a volatile journal, a firewall that opens only
what a service exposed, one hardened system user per service, and the evidence service the
attestation reads. ``Image``'s docstring lists each implied item with its one escape hatch.

``load`` reads an image file, ``lower`` hands it to the compiler, ``compile`` writes the
mkosi tree, ``build`` builds the artifacts and ``doctor`` checks the host. Every other public
name has one home: :mod:`tundravm.ports`, :mod:`tundravm.systemd`,
:mod:`tundravm.components`, :mod:`tundravm.storage`, :mod:`tundravm.secrets`,
:mod:`tundravm.sources`, :mod:`tundravm.errors` and :mod:`tundravm.testing`.
:mod:`tundravm.declarative` is the internal model those lower onto; it is not the API.
"""

from ._image import (
    AptRepository,
    Debian,
    DebianConfig,
    File,
    Group,
    Image,
    Kernel,
    KernelFragment,
    KernelPatch,
    Mkosi,
    Package,
    Profile,
    RootFS,
    Service,
    Tree,
    User,
    build,
    compile,
    load,
    lower,
)
from ._version import version as __version__
from .components import (
    EVIDENCE as EVIDENCE,
)
from .components import (
    Bind as Bind,
)
from .components import (
    Command as Command,
)
from .components import (
    CommandParam as CommandParam,
)
from .components import (
    Component as Component,
)
from .components import (
    ComponentReady as ComponentReady,
)
from .components import (
    Container as Container,
)
from .components import (
    ContainerSsh as ContainerSsh,
)
from .components import (
    DevAccess as DevAccess,
)
from .components import (
    Diagnostic as Diagnostic,
)
from .components import (
    Egress as Egress,
)
from .components import (
    Endpoint as Endpoint,
)
from .components import (
    Host as Host,
)
from .components import (
    HostMetrics as HostMetrics,
)
from .components import (
    JournalExport as JournalExport,
)
from .components import (
    Login as Login,
)
from .components import (
    Mode as Mode,
)
from .components import (
    Network as Network,
)
from .components import (
    Observability as Observability,
)
from .components import (
    Open as Open,
)
from .components import (
    ParamType as ParamType,
)
from .components import (
    PrometheusRemoteWrite as PrometheusRemoteWrite,
)
from .components import (
    Proxy as Proxy,
)
from .components import (
    RecordingRule as RecordingRule,
)
from .components import (
    Resolved as Resolved,
)
from .components import (
    Rule as Rule,
)
from .components import (
    Selector as Selector,
)
from .components import (
    ServiceReady as ServiceReady,
)
from .components import (
    ServiceRef as ServiceRef,
)
from .components import (
    SigV4 as SigV4,
)
from .components import (
    SshAccess as SshAccess,
)
from .components import (
    StaticAddress as StaticAddress,
)
from .components import (
    Tdxs as Tdxs,
)
from .components import (
    TeeBase as TeeBase,
)
from .components import (
    UnitMetrics as UnitMetrics,
)
from .components import (
    VolumeMetrics as VolumeMetrics,
)
from .declarative.lifecycle import doctor
from .ports import (
    TCP as TCP,
)
from .ports import (
    TLS as TLS,
)
from .ports import (
    UDP as UDP,
)
from .ports import (
    AttestedTLS as AttestedTLS,
)
from .secrets import (
    AttestedPull as AttestedPull,
)
from .secrets import (
    AwsSecretsManager as AwsSecretsManager,
)
from .secrets import (
    AzureKeyVault as AzureKeyVault,
)
from .secrets import (
    Credential as Credential,
)
from .secrets import (
    GcpSecretManager as GcpSecretManager,
)
from .secrets import (
    GeneratedKey as GeneratedKey,
)
from .secrets import (
    InstanceKey as InstanceKey,
)
from .secrets import (
    OperatorPush as OperatorPush,
)
from .secrets import (
    Secret as Secret,
)
from .secrets import (
    SecretBinding as SecretBinding,
)
from .secrets import (
    Vault as Vault,
)
from .sources import (
    Build as Build,
)
from .sources import (
    Cargo as Cargo,
)
from .sources import (
    CargoBinary as CargoBinary,
)
from .sources import (
    Dotnet as Dotnet,
)
from .sources import (
    Git as Git,
)
from .sources import (
    Go as Go,
)
from .sources import (
    GoBinary as GoBinary,
)
from .sources import (
    Http as Http,
)
from .sources import (
    Install as Install,
)
from .sources import (
    Local as Local,
)
from .storage import (
    OperatorKey as OperatorKey,
)
from .storage import (
    TpmSeal as TpmSeal,
)
from .storage import (
    Volume as Volume,
)
from .storage import (
    VolumeDirectory as VolumeDirectory,
)
from .systemd import (
    Calendar as Calendar,
)
from .systemd import (
    DropIn as DropIn,
)
from .systemd import (
    Every as Every,
)
from .systemd import (
    Hardening as Hardening,
)
from .systemd import (
    HttpProbe as HttpProbe,
)
from .systemd import (
    Listen as Listen,
)
from .systemd import (
    Notify as Notify,
)
from .systemd import (
    Resources as Resources,
)
from .systemd import (
    Shutdown as Shutdown,
)
from .systemd import (
    TcpProbe as TcpProbe,
)

__all__ = [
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


def _public_symbol_homes() -> dict[str, str]:
    """Map every public symbol outside ``tundravm`` to its canonical namespace."""
    import importlib

    from ._reference import MODULES

    homes: dict[str, str] = {}
    for module_name in MODULES:
        if module_name == "tundravm":
            continue
        module = importlib.import_module(module_name)
        for symbol in getattr(module, "__all__", ()):
            homes.setdefault(symbol, module_name)
    return homes


def __getattr__(name: str) -> object:
    homes = _public_symbol_homes()
    if name in homes:
        raise AttributeError(
            f"module 'tundravm' has no attribute {name!r}; "
            f"import it with `from {homes[name]} import {name}`"
        )
    raise AttributeError(f"module 'tundravm' has no attribute {name!r}")
