"""Persistent storage: encrypted volumes, the directories services keep on them, and how
each volume unlocks.

``Volume("data", unlock=OperatorKey())`` is a LUKS2 volume at ``/persistent/data`` an operator
unlocks after attesting the instance (``tundravm secrets unlock INSTANCE data``);
:class:`TpmSeal` and :class:`~tundravm.secrets.AttestedPull` are the unattended alternatives.
``volume.directory("app")`` is a :class:`VolumeDirectory` a service binds as its state.
"""

from __future__ import annotations

from tundravm._image._storage import OperatorKey, TpmSeal, Volume, VolumeDirectory

__all__ = ["OperatorKey", "TpmSeal", "Volume", "VolumeDirectory"]
