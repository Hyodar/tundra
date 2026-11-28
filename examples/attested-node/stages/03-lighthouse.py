"""attested-node: Lighthouse, stage 3 of the guide.

Adds Lighthouse, the consensus client that drives Nethermind to the chain's head over
the Engine API with the same generated secret. It syncs from a checkpoint and keeps its
database beside Nethermind's (components/lighthouse.py).
"""

from components.lighthouse import Lighthouse
from components.nethermind import Nethermind

from tundravm import Debian, Image, RootFS
from tundravm.components.access import DevAccess
from tundravm.secrets import GeneratedKey, Secret
from tundravm.storage import Volume

data = Volume.encrypted("data", key=Secret("data-key"))
jwt = GeneratedKey.hex("jwt", bytes=32)
nethermind = Nethermind(jwt=jwt, config="hoodi", state=data.directory("nethermind"))
lighthouse = Lighthouse(
    execution=nethermind.engine_api,
    jwt=jwt,
    checkpoint_sync_url="https://checkpoint-sync.hoodi.ethpandaops.io",
    state=data.directory("lighthouse"),
)

image = Image(
    "attested-node",
    base=Debian("trixie", snapshot="20261018T082309Z"),
    packages=["ca-certificates"],
    components=[nethermind, lighthouse],
    rootfs=RootFS.verity(),
    dev=DevAccess(password="tdx"),
)
