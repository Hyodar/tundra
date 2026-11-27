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
from .declarative.lifecycle import doctor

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
