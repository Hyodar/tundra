"""The network and firewall baseline every image implies: :class:`Network` (also
``image.network``, configured with :class:`StaticAddress`, :class:`Egress` whose peers a
:class:`Host` pins, :class:`Open` for unfiltered egress, and switchable :class:`Mode`
entries). Passing one in ``network=`` or ``components=`` replaces the default."""

from __future__ import annotations

from tundravm._image._values import Egress, Host, Mode, Open, StaticAddress

from ._network import Network

__all__ = ["Egress", "Host", "Mode", "Network", "Open", "StaticAddress"]
