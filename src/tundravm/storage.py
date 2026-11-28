"""Persistent storage: encrypted or unencrypted volumes and the directories services keep on them.

``Volume.encrypted("data", key=Secret("data-key"))`` is a LUKS2 volume at
``/persistent/data`` whose encryption key follows the normal :class:`~tundravm.secrets.Secret`
lifecycle (operator push via ``tundravm secrets deliver``, :class:`~tundravm.secrets.AttestedPull`,
:class:`~tundravm.secrets.Vault`, cloud secret managers, or :class:`~tundravm.secrets.TpmSeal`);
``Volume.unencrypted("cache")`` is a plain ext4 volume. ``volume.directory("app")`` is a
:class:`VolumeDirectory` a service binds as its state.
"""

from __future__ import annotations

from tundravm._image._storage import Volume, VolumeDirectory

__all__ = ["Volume", "VolumeDirectory"]
