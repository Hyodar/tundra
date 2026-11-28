"""Secrets: values an image needs at run time and never contains.

``Secret("jwt")`` is delivered after attestation (``tundravm secrets deliver INSTANCE
jwt=@jwt.txt``) and read as a systemd credential: ``Service(credentials=[jwt])``.
:class:`Credential` is a credential loaded from a file in the image, and
``GeneratedKey("jwt")`` (or ``.hex``, ``.base64``, ``.raw``, ``.ed25519``, ``.ecdsa``,
``.rsa``) a key or secret the image generates fresh on tmpfs at boot;
:class:`InstanceKey` is this boot's secp256k1 key, which every image generates.
"""

from __future__ import annotations

from tundravm._image._secrets import GeneratedKey, InstanceKey, Secret
from tundravm._image._values import Credential

__all__ = ["Credential", "GeneratedKey", "InstanceKey", "Secret"]
