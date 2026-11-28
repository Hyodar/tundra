"""Secrets: values an image needs at run time and never contains.

``Secret("jwt")`` is delivered after attestation (by default pushed via
``tundravm secrets deliver INSTANCE jwt=@jwt.txt``, :class:`OperatorPush`, or pulled via
:class:`AttestedPull`, :class:`Vault`, :class:`GcpSecretManager`, :class:`AzureKeyVault`
or :class:`AwsSecretsManager`, or generated and persisted in vTPM NV storage via
:class:`TpmSeal`) and read as a systemd credential (``Service(credentials=[jwt])``) or
as a LUKS2 volume encryption key (``Volume.encrypted("data", key=...)``).
:class:`Credential` is a credential loaded from a file in the image, and
``GeneratedKey.hex("jwt", bytes=32)`` (or ``.base64``, ``.raw``, ``.ed25519``,
``.ecdsa``, ``.rsa``) a key or secret the image generates fresh on tmpfs at boot;
:class:`InstanceKey` is this boot's secp256k1 key, which every image generates.
"""

from __future__ import annotations

from tundravm._image._secrets import (
    AttestedPull,
    AwsSecretsManager,
    AzureKeyVault,
    GcpSecretManager,
    GeneratedKey,
    InstanceKey,
    OperatorPush,
    Secret,
    SecretBinding,
    TpmSeal,
    Vault,
)
from tundravm._image._values import Credential

__all__ = [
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
