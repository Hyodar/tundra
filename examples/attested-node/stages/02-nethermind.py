"""attested-node: Nethermind, stage 2 of the guide.

Adds Nethermind on Hoodi, a component this example writes (components/nethermind.py).
Its database lives on a LUKS2 volume an operator unlocks after attesting the instance,
its Engine API secret is generated at boot, and its build is large, so the root is a
read-only dm-verity disk.
"""

from components.nethermind import Nethermind

from tundravm import Debian, Image, RootFS
from tundravm.components.access import DevAccess
from tundravm.secrets import GeneratedKey, Secret
from tundravm.storage import Volume

data = Volume.encrypted("data", key=Secret("data-key"))
jwt = GeneratedKey.hex("jwt", bytes=32)
nethermind = Nethermind(jwt=jwt, config="hoodi", state=data.directory("nethermind"))

image = Image(
    "attested-node",
    base=Debian("trixie", snapshot="20261018T082309Z"),
    packages=["ca-certificates"],
    components=[nethermind],
    rootfs=RootFS.verity(),
    dev=DevAccess(password="tdx"),
)
