"""Components: the API for writing one. The shipped library lives in the submodules.

A :class:`Component` subclass is a frozen, keyword-only dataclass: its fields are
configuration, ``compose()`` yields what it stands for, its properties export an
:class:`Endpoint`, a :class:`ServiceRef` or a readiness (:class:`ServiceReady`,
:class:`ComponentReady`), and ``check(resolved: Resolved)`` returns :class:`Diagnostic`
findings, a lint rule ``tundravm check`` runs, of the codes the class declares as
:class:`Rule` values in ``rules``.

The shipped components, one submodule each:

- :mod:`tundravm.components.tee`: ``TeeBase``, ``Tdxs`` and its readiness ``EVIDENCE``.
- :mod:`tundravm.components.network`: ``Network``, ``StaticAddress``, ``Egress``,
  ``Host``, ``Mode``, ``Open``.
- :mod:`tundravm.components.access`: ``SshAccess``, ``Login``, ``Command``,
  ``CommandParam``, ``ParamType``, ``DevAccess``.
- :mod:`tundravm.components.container`: ``Container``, ``ContainerSsh``, ``Bind``.
- :mod:`tundravm.components.observability`: ``Observability``, ``JournalExport``,
  ``Logrotate``, ``PrometheusRemoteWrite``, ``Proxy``, ``RecordingRule``, ``SigV4``.

The tee and network components are the baseline every image implies; passing one in
``components=`` replaces that default. Application components are the project's own,
written against this module: the example's Nethermind and Lighthouse live in
``examples/attested-node/components/``.
"""

from __future__ import annotations

from tundravm._image._component import (
    Component,
    ComponentReady,
    Endpoint,
    ServiceReady,
    ServiceRef,
)
from tundravm.declarative.model import Diagnostic, Resolved
from tundravm.diagnostics import Rule

# Convenience re-exports of the shipped component library (canonical homes remain the
# submodules listed in __all__ of each submodule, so the generated API reference stays
# single-home while image files may import platform components from tundravm.components).
from .access import (
    Command as Command,
)
from .access import (
    CommandParam as CommandParam,
)
from .access import (
    DevAccess as DevAccess,
)
from .access import (
    Login as Login,
)
from .access import (
    ParamType as ParamType,
)
from .access import (
    SshAccess as SshAccess,
)
from .container import (
    Bind as Bind,
)
from .container import (
    Container as Container,
)
from .container import (
    ContainerSsh as ContainerSsh,
)
from .network import (
    Egress as Egress,
)
from .network import (
    Host as Host,
)
from .network import (
    Mode as Mode,
)
from .network import (
    Network as Network,
)
from .network import (
    Open as Open,
)
from .network import (
    StaticAddress as StaticAddress,
)
from .observability import (
    HostMetrics as HostMetrics,
)
from .observability import (
    JournalExport as JournalExport,
)
from .observability import (
    Logrotate as Logrotate,
)
from .observability import (
    Observability as Observability,
)
from .observability import (
    PrometheusRemoteWrite as PrometheusRemoteWrite,
)
from .observability import (
    Proxy as Proxy,
)
from .observability import (
    RecordingRule as RecordingRule,
)
from .observability import (
    Selector as Selector,
)
from .observability import (
    SigV4 as SigV4,
)
from .observability import (
    UnitMetrics as UnitMetrics,
)
from .observability import (
    VolumeMetrics as VolumeMetrics,
)
from .tee import (
    EVIDENCE as EVIDENCE,
)
from .tee import (
    Tdxs as Tdxs,
)
from .tee import (
    TeeBase as TeeBase,
)

__all__ = [
    "Component",
    "ComponentReady",
    "Diagnostic",
    "Endpoint",
    "Resolved",
    "Rule",
    "ServiceReady",
    "ServiceRef",
]
