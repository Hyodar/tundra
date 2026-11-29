"""Volumes, secrets, ingress, the root layout and the kernel command line: each slot lowers
onto today's stack.

The prover shape throughout: a volume an operator unlocks, a service keeping its state
on it and reading a delivered secret, and an attested TLS ingress in front of it.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from tundravm import File, Image, Kernel, Profile, RootFS, Service
from tundravm._image import lower, recipe_of
from tundravm._image._values import MANAGEMENT_PORT
from tundravm.components import Endpoint
from tundravm.components.access import DevAccess
from tundravm.components.container import Container, ContainerSsh
from tundravm.components.network import Egress, Network
from tundravm.components.observability import Observability, PrometheusRemoteWrite, Proxy, SigV4
from tundravm.declarative import Disk, Key, Secrets
from tundravm.errors import ValidationError
from tundravm.ports import TCP, TLS, AttestedTLS
from tundravm.secrets import (
    AttestedPull,
    AwsSecretsManager,
    AzureKeyVault,
    GcpSecretManager,
    GeneratedKey,
    OperatorPush,
    Secret,
    SecretBinding,
    TpmSeal,
    Vault,
)
from tundravm.sources import Git
from tundravm.storage import Volume
from tundravm.systemd import TcpProbe
from tundravm.testing import PlannedImage, assert_clean, assert_diagnostic, plan

pytestmark = pytest.mark.usefixtures("isolated_cwd")

data_key = Secret("data-key")
data = Volume.encrypted("data", key=data_key, mount="/persistent")
token = Secret("api-token")
flags = Secret("flags", required=False)
URL = "https://metrics.example/api/v1/write"


def app(**changes: object) -> Service:
    """The loopback service an ingress fronts: state on *data*, reading *token*."""
    fields: dict[str, object] = {
        "readiness": TcpProbe(8080),
        "state": data.directory("app"),
        "credentials": [token],
    }
    fields.update(changes)
    return Service(
        "app",
        ["/usr/bin/app", "--listen", "127.0.0.1:8080", "--token", token.path],
        **fields,  # type: ignore[arg-type]
    )


def upstream(service: Service | None = None) -> Endpoint:
    return (service or app()).endpoint(8080)


def prover(**changes: object) -> Image:
    fields: dict[str, object] = {
        "services": [app()],
        "ingress": [AttestedTLS(443, upstream=upstream())],
        "network": Network(egress=Egress()),
    }
    fields.update(changes)
    return Image("prover", **fields)  # type: ignore[arg-type]


@pytest.fixture(scope="module")
def planned() -> PlannedImage:
    return plan(prover(), "production")


def _after(planned: PlannedImage, unit: str) -> list[str]:
    return " ".join(planned.unit(unit).values("Unit", "After")).split()


# ── Volumes ─────────────────────────────────────────────────────────────


def test_an_operator_key_volume_is_a_luks_disk_keyed_by_a_secret(planned: PlannedImage) -> None:
    assert not [item for item in planned.resolved.items if isinstance(item, Key)]
    (disk,) = [item for item in planned.resolved.items if isinstance(item, Disk)]
    assert (disk.device, disk.mount, disk.format, disk.owner, disk.waits) == (
        "/dev/disk/by-id/*-tundravm-data",
        "/persistent",
        "on_initialize",
        True,
        True,
    )
    assert "/etc/tdx/key-gen.yaml" not in planned.files
    disks = planned.file("/etc/tdx/disk-setup.yaml").text
    assert 'pattern: "/dev/disk/by-id/*-tundravm-data"' in disks
    assert 'encryption_key_path: "/run/tundravm/credentials/data-key"' in disks
    secrets_cfg = planned.file("/etc/tdx/secrets.yaml").text
    assert 'owners:\n  - "/run/tundravm/owner/data"' in secrets_cfg
    assert planned.packages["cryptsetup"] == "runtime"
    builds = lower(prover()).source_builds()
    assert {"disk-encryption", "attested-endpoint", "tdxs"} <= set(builds)
    assert "key-generation" not in builds


def test_the_volume_directory_is_made_for_its_service_once_the_volume_opens(
    planned: PlannedImage,
) -> None:
    (step,) = [step for step in planned.init_steps if step.name == "volume-data"]
    assert "install -d -o app -g app -m 0750 /persistent/app" in step.script
    unit = planned.service("app")
    assert "runtime-init-volume-data.service" in _after(planned, "app.service")
    assert unit.get("Service", "WorkingDirectory") == "/persistent/app"
    assert unit.values("Service", "ReadWritePaths") == ("-/persistent/app",)
    assert unit.values("Service", "Environment") == ("STATE_DIRECTORY=/persistent/app",)
    assert not unit.values("Service", "StateDirectory")


def test_a_shared_directory_needs_a_group_and_is_owned_by_it() -> None:
    shared = data.directory("chain", group="eth")
    with pytest.raises(ValidationError, match="says nothing about sharing it"):
        Image(
            "x",
            services=[
                Service("a", ["/usr/bin/a"], state=data.directory("chain")),
                Service("b", ["/usr/bin/b"], state=data.directory("chain")),
            ],
        )
    image = Image(
        "x",
        services=[
            Service("a", ["/usr/bin/a"], state=shared),
            Service("b", ["/usr/bin/b"], state=shared),
        ],
    )
    planned = plan(image, "production")
    (step,) = [step for step in planned.init_steps if step.name == "volume-data"]
    assert "install -d -o root -g eth -m 2750 /persistent/chain" in step.script
    assert planned.service("a").values("Service", "SupplementaryGroups") == ("eth",)
    assert "eth" in planned.groups


@pytest.mark.parametrize(
    ("keywords", "made"),
    [
        ({}, "-o app -g app -m 0750"),
        ({"group": "eth"}, "-o app -g eth -m 2750"),
        ({"group": "eth", "mode": 0o770}, "-o app -g eth -m 2770"),
        ({"mode": 0o700}, "-o app -g app -m 0700"),
    ],
)
def test_a_group_directory_is_setgid_so_its_files_are_the_groups(
    keywords: dict[str, object], made: str
) -> None:
    state = data.directory("app", **keywords)  # type: ignore[arg-type]
    image = Image("x", services=[Service("app", ["/usr/bin/app"], state=state)])
    (step,) = [s for s in plan(image, "production").init_steps if s.name == "volume-data"]
    assert f"/usr/bin/install -d {made} /persistent/app" in step.script.splitlines()


def test_a_profile_service_keeps_its_state_on_the_volume_too() -> None:
    from tundravm import Profile

    debug = Service("debug", ["/usr/bin/debug"], state=data.directory("debug"))
    image = prover(profiles={"debug": Profile(add=[debug], production=False)})
    (step,) = [s for s in plan(image, "debug").init_steps if s.name == "volume-data"]
    assert "/persistent/debug" in step.script
    assert "runtime-init-volume-data.service" in _after(plan(image, "debug"), "debug.service")


@pytest.mark.parametrize(
    ("vault", "held", "held_steps"),
    [
        (
            Volume.encrypted("vault", key=Secret("vault-key")),
            True,
            (
                "runtime-init-disks.service",
                "runtime-init-secrets.service",
                "runtime-init-volume-vault.service",
            ),
        ),
        (
            Volume.encrypted(
                "vault",
                key=Secret(
                    "vault-key", source=AttestedPull("https://broker.example", audience="x")
                ),
            ),
            True,
            ("runtime-init-disks.service", "runtime-init-volume-vault.service"),
        ),
        (
            Volume.encrypted(
                "vault",
                key=Secret(
                    "vault-key", source=TpmSeal(platform="azure", pcrs=[7], recovery="none")
                ),
            ),
            False,
            (
                "runtime-init-keys.service",
                "runtime-init-disks.service",
                "runtime-init-volume-vault.service",
            ),
        ),
        (
            Volume.unencrypted("vault"),
            False,
            ("runtime-init-disks.service", "runtime-init-volume-vault.service"),
        ),
    ],
    ids=["operator", "attested-pull", "tpm", "unencrypted"],
)
def test_a_volume_waiting_for_its_key_never_holds_the_boot_target(
    vault: Volume, held: bool, held_steps: tuple[str, ...]
) -> None:
    image = Image(
        "x",
        services=[Service("ledger", ["/usr/bin/ledger"], state=vault.directory("ledger"))],
        targets=("azure",),
    )
    planned = plan(image, "production")
    required = " ".join(planned.unit("runtime-init.service").values("Unit", "Requires")).split()
    assert all((step not in required) is held for step in held_steps)
    ledger = planned.unit("ledger.service")
    assert (ledger.get("Install", "WantedBy") == "tundravm-held.target") is held
    if vault.key is not None:
        wait = planned.unit(vault.key.ready.unit)
        assert (wait.get("Install", "WantedBy") == "tundravm-held.target") is held
    if held:
        target = planned.unit("tundravm-held.target")
        assert target.get("Unit", "DefaultDependencies") == "no"
        assert target.values("Unit", "Wants") == (" ".join(held_steps),)
        assert target.get("Install", "WantedBy") == "minimal.target"


def test_a_tpm_sealed_volume_is_a_vtpm_key_and_no_operator_bootstrap() -> None:
    seal = TpmSeal(platform="azure", pcrs=[7], recovery="none")
    key_secret = Secret("cache-key", source=seal)
    cache = Volume.encrypted("cache", key=key_secret, mount="/var/cache/app")
    image = Image(
        "x",
        services=[Service("a", ["/usr/bin/a"], state=cache.directory("a"))],
        targets=("azure",),
    )
    planned = plan(image, "production")
    (key,) = [item for item in planned.resolved.items if isinstance(item, Key)]
    assert (key.name, key.strategy, key.persist_in_tpm, key.output) == (
        "cache-key",
        "random",
        True,
        "/run/tundravm/credentials/cache-key",
    )
    assert planned.packages["tpm2-tools"] == "runtime"
    assert not [item for item in planned.resolved.items if isinstance(item, Secrets)]
    manifest = json.loads(planned.file("/etc/tundravm/runtime.json").text)
    assert manifest["volumes"][0] == {
        "name": "cache",
        "mount": "/var/cache/app",
        "filesystem": "ext4",
        "serial": "tundravm-cache",
        "device": "/dev/disk/by-id/*-tundravm-cache",
        "directories": ["/var/cache/app/a"],
        "encrypted": True,
        "key": "cache-key",
        "owner": False,
        "lun": 0,
    }
    assert manifest["secrets"][0]["sources"] == [
        {
            "kind": "tpm-seal",
            "platforms": ["azure"],
            "pcrs": [7],
            "recovery": "none",
        }
    ]
    assert manifest["control_plane"] is None


def test_a_tpm_sealed_secret_works_for_any_service() -> None:
    seal = TpmSeal(platform="azure", pcrs=[7], recovery="none")
    signing = Secret("signing-key", source=seal)
    image = Image(
        "x",
        services=[Service("signer", ["/usr/bin/signer", "--key", signing])],
        targets=("azure",),
    )
    planned = plan(image, "production")
    (key,) = [item for item in planned.resolved.items if isinstance(item, Key)]
    assert (key.name, key.strategy, key.persist_in_tpm, key.output) == (
        "signing-key",
        "random",
        True,
        "/run/tundravm/credentials/signing-key",
    )
    assert planned.packages["tpm2-tools"] == "runtime"
    assert "key-generation" in lower(image).source_builds()
    assert not [item for item in planned.resolved.items if isinstance(item, Secrets)]
    assert "credential-signing-key.service" in _after(planned, "signer.service")
    assert planned.service("signer").values("Service", "LoadCredential") == (
        "signing-key:/run/tundravm/credentials/signing-key",
    )


def test_an_unencrypted_volume_mounts_plain_ext4_and_warns_in_production() -> None:
    scratch = Volume.unencrypted("scratch", mount="/var/cache/scratch")
    image = Image(
        "x",
        services=[Service("a", ["/usr/bin/a"], state=scratch.directory("a"))],
        dev=DevAccess(password="tdx"),
    )
    planned = plan(image, "production")
    (disk,) = [item for item in planned.resolved.items if isinstance(item, Disk)]
    assert (disk.key, disk.owner, disk.waits) == (None, False, False)
    disks_yaml = planned.file("/etc/tdx/disk-setup.yaml").text
    assert "encryption_key_path" not in disks_yaml
    assert "cryptsetup" not in planned.packages
    builds = lower(image).source_builds()
    assert "key-generation" not in builds
    assert "attested-endpoint" not in builds
    manifest = json.loads(planned.file("/etc/tundravm/runtime.json").text)
    assert manifest["volumes"] == [
        {
            "name": "scratch",
            "mount": "/var/cache/scratch",
            "filesystem": "ext4",
            "serial": "tundravm-scratch",
            "device": "/dev/disk/by-id/*-tundravm-scratch",
            "directories": ["/var/cache/scratch/a"],
            "encrypted": False,
        }
    ]
    prod_codes = {(d.code, d.severity) for d in planned.lint()}
    assert ("volume-unencrypted", "warning") in prod_codes
    dev_codes = {d.code for d in plan(image, "dev").lint()}
    assert "volume-unencrypted" not in dev_codes


def test_mixed_pull_and_push_volume_key_does_not_pin_owner() -> None:
    broker = AttestedPull("https://broker.example", audience="x")
    key = Secret("data-key", source=[broker, OperatorPush()])
    vol = Volume.encrypted("data", key=key)
    assert vol.is_encrypted and not vol.pins_owner
    planned = plan(
        Image("x", services=[Service("a", ["/usr/bin/a"], state=vol.directory("a"))]), "production"
    )
    (disk,) = [item for item in planned.resolved.items if isinstance(item, Disk)]
    assert disk.owner is False
    assert "owners: []\n" in planned.file("/etc/tdx/secrets.yaml").text


AZURE_VOLUME_RULES = """\
# tundravm: each volume is the Azure data disk at its LUN (deploy azure attaches it
# there); azure-vm-utils' 80-azure-disk.rules names that disk by-lun.
ACTION!="add|change", GOTO="tundravm_azure_volumes_end"
SUBSYSTEM!="block", GOTO="tundravm_azure_volumes_end"
ENV{DEVTYPE}!="disk", GOTO="tundravm_azure_volumes_end"
SYMLINK=="disk/azure/data/by-lun/0", SYMLINK+="disk/by-id/azure-tundravm-data"
SYMLINK=="disk/azure/data/by-lun/1", SYMLINK+="disk/by-id/azure-tundravm-logs"
LABEL="tundravm_azure_volumes_end"
"""


@pytest.mark.parametrize("targets", [("qemu", "azure"), ("qemu", "gcp")])
def test_on_azure_each_volume_is_the_data_disk_at_its_position(targets: tuple[str, ...]) -> None:
    logs = Volume.encrypted("logs", key=Secret("logs-key"), mount="/var/log/b")
    image = Image(
        "x",
        services=[
            Service("a", ["/usr/bin/a"], state=data.directory("a")),
            Service("b", ["/usr/bin/b"], state=logs.directory("b")),
        ],
        targets=targets,  # type: ignore[arg-type]
    )
    planned = plan(image, "production")
    volumes = json.loads(planned.file("/etc/tundravm/runtime.json").text)["volumes"]
    rules = "/usr/lib/udev/rules.d/81-tundravm-azure-volumes.rules"
    if "azure" in targets:
        assert planned.file(rules).text == AZURE_VOLUME_RULES
        assert [(v["name"], v["lun"]) for v in volumes] == [("data", 0), ("logs", 1)]
        assert planned.packages["azure-vm-utils"] == "runtime"
    else:
        assert rules not in planned.files and all("lun" not in v for v in volumes)


@pytest.mark.parametrize(
    ("platform", "targets", "message"),
    [
        ("azure", ("qemu", "azure"), "qemu boots with swtpm"),
        ("azure", ("gcp",), "gcp boots with gcp"),
        ("gcp", ("qemu", "gcp", "azure"), "azure boots with azure"),
        ("swtpm", ("azure",), "azure boots with azure"),
    ],
)
def test_tpm_seal_is_refused_where_that_vtpm_does_not_boot(
    platform: str, targets: Sequence[str], message: str
) -> None:
    seal = TpmSeal(platform=platform, pcrs=[7], recovery="none")  # type: ignore[arg-type]
    state = Volume.encrypted("v", key=Secret("v-key", source=seal), mount="/v").directory("a")
    with pytest.raises(ValidationError, match=message) as caught:
        Image("x", services=[Service("a", ["/a"], state=state)], targets=tuple(targets))  # type: ignore[arg-type]
    assert "cannot be TPM-sealed" in str(caught.value)


def test_tpm_seal_states_its_platform_policy_and_recovery() -> None:
    assert TpmSeal().platform is None and TpmSeal().platforms == ()
    with pytest.raises(ValidationError, match="not a vTPM"):
        TpmSeal(platform="aws", pcrs=[7], recovery="none")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="index in 0..23"):
        TpmSeal(platform="azure", pcrs=[24], recovery="none")
    with pytest.raises(ValidationError, match="not offered"):
        TpmSeal(platform="azure", pcrs=[7], recovery="operator-key")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="sole source"):
        Secret("k", source=[TpmSeal(platform="azure", pcrs=[7]), OperatorPush()])
    with pytest.raises(ValidationError, match="refresh="):
        Secret("k", source=TpmSeal(platform="azure", pcrs=[7]), refresh="5m")


def test_tpm_seal_without_a_platform_seals_to_whatever_the_targets_boot_with() -> None:
    seal = TpmSeal()
    assert seal.refusal(("qemu", "azure", "gcp")) is None
    assert seal.vtpms(("azure", "gcp")) == ("azure", "gcp")
    assert seal.vtpms(("qemu",)) == ("swtpm",)
    assert seal.manifest()["platforms"] is None
    state = Volume.encrypted("v", key=Secret("v-key", source=seal), mount="/v").directory("a")

    def codes(targets: tuple[str, ...], profile: str = "production") -> set[str]:
        image = Image(
            "x",
            services=[Service("a", ["/a"], state=state)],
            targets=targets,  # type: ignore[arg-type]
            dev=DevAccess(password="x"),
        )
        return {d.code for d in plan(image, profile).lint()}

    assert {"secret-tpm-on-cloud"} <= codes(("azure", "gcp"))
    assert "secret-tpm-on-swtpm" not in codes(("azure", "gcp"))
    assert "secret-tpm-on-swtpm" in codes(("qemu",))
    assert "secret-tpm-on-swtpm" in codes(("qemu", "gcp"))
    assert "secret-tpm-on-swtpm" not in codes(("qemu",), "dev")


def test_tpm_seal_may_name_every_vtpm_the_image_boots_on() -> None:
    seal = TpmSeal(platform=["azure", "gcp"], pcrs=[7])
    assert seal.platforms == ("azure", "gcp") and seal.platform == ("azure", "gcp")
    assert TpmSeal(platform="gcp").platforms == ("gcp",)
    assert seal.refusal(("azure", "gcp")) is None
    assert "qemu boots with swtpm" in str(seal.refusal(("qemu", "azure", "gcp")))
    assert seal.manifest()["platforms"] == ["azure", "gcp"]
    with pytest.raises(ValidationError, match="names a vTPM twice"):
        TpmSeal(platform=["gcp", "gcp"])
    with pytest.raises(ValidationError, match="names no vTPM"):
        TpmSeal(platform=[])
    with pytest.raises(ValidationError, match="not a vTPM"):
        TpmSeal(platform=["gcp", "aws"])  # type: ignore[list-item]
    state = Volume.encrypted("v", key=Secret("v-key", source=seal), mount="/v").directory("a")
    image = Image("x", services=[Service("a", ["/a"], state=state)], targets=("azure", "gcp"))
    assert "secret-tpm-on-cloud" in {d.code for d in plan(image, "production").lint()}


def test_a_volume_mounts_at_its_name_under_persistent_unless_told() -> None:
    assert (
        Volume.encrypted("db", key=Secret("db-key")).directory("app").path == "/persistent/db/app"
    )
    assert Volume.encrypted("db", key=Secret("db-key"), mount="/srv/db/").mount == "/srv/db"


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("output.log", "/persistent/db/app/output.log"),
        ("logs/output.log", "/persistent/db/app/logs/output.log"),
        ("/etc/passwd", "not a path inside it"),
        ("../db.key", "leaves the directory"),
    ],
)
def test_a_path_inside_a_volume_directory_is_its_file(name: str, found: str) -> None:
    app = Volume.encrypted("db", key=Secret("db-key")).directory("app")
    if found.startswith("/"):
        assert app.file(name) == found
        return
    with pytest.raises(ValidationError, match=f"/persistent/db/app: .* {found}"):
        app.file(name)


@pytest.mark.parametrize(
    ("make", "message"),
    [
        (lambda: Volume.encrypted("Data", key=Secret("k"), mount="/d"), "not a volume name"),
        (lambda: Volume.encrypted("much-too-long", key=Secret("k"), mount="/d"), "1 to 11"),
        (lambda: Volume.encrypted("d", key=Secret("k"), mount="/usr/d"), "measured system"),
        (lambda: Volume("d", mount="/d", key="key"), "must be a Secret"),  # type: ignore[arg-type]
        (lambda: Volume.encrypted("d", key=Secret("k", required=False)), "must be required"),
        (
            lambda: Volume.encrypted(
                "d",
                key=Secret("k", source=GcpSecretManager("proj"), refresh="5m"),
            ),
            "cannot use refresh=",
        ),
        (lambda: Volume.encrypted("d", key=Secret("k"), mount="/d", filesystem="xfs"), "ext4"),  # type: ignore[arg-type]
        (lambda: data.directory("../etc"), "leaves the volume"),
    ],
)
def test_volume_values_are_checked(make: object, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        make()  # type: ignore[operator]


def test_the_image_collects_the_volumes_and_secrets_its_services_bind() -> None:
    cert = Secret("tls")
    image = prover(ingress=[TLS(443, upstream=upstream(), certificate=cert)])
    assert (image.volumes, image.secrets) == ((data,), (data_key, token, cert))
    with pytest.raises(ValidationError, match="takes no keyword volumes="):
        Image("x", volumes=[data])  # type: ignore[call-arg]


# ── Secrets ─────────────────────────────────────────────────────────────


def _flashbox(url: str | None) -> Image:
    """flashbox's shape: a container's sshd keys, a remote-write credential, a service's
    secret, ``dev=``, a development profile, one adding a reader and one removing one."""
    feed = Secret("feed")
    reader = Service("reader", ["/usr/bin/reader", feed])
    keys = ContainerSsh(port=10022, keys=Secret("keys"))
    searcher = Container("searcher", packages=["socat"], ssh=keys)
    metrics = PrometheusRemoteWrite(
        url=url, credential=SigV4("us-east-2", Secret("metrics-aws")), export="health"
    )
    return Image(
        "flashbox",
        components=[searcher],
        services=[reader],
        observability=Observability(metrics=metrics),
        dev=DevAccess(password="tdx"),
        profiles={
            "bench": Profile(production=False),
            "staging": Profile(add=[Service("api", ["/usr/bin/api", token])]),
            "lean": Profile(changes=[reader.ref.remove()]),
        },
    )


@pytest.mark.parametrize(
    ("profile", "url", "reads"),
    [
        ("production", URL, ["feed", "metrics-aws", "keys"]),
        ("dev", URL, ["feed", "keys"]),
        ("bench", URL, ["feed", "keys"]),
        ("staging", URL, ["feed", "metrics-aws", "api-token", "keys"]),
        ("lean", URL, ["metrics-aws", "keys"]),
        ("production", None, ["feed", "keys"]),
    ],
    ids=["production", "dev", "development", "adds", "removes", "unread"],
)
def test_a_profile_waits_only_for_the_secrets_its_units_read(
    profile: str, url: str | None, reads: list[str]
) -> None:
    planned = plan(_flashbox(url), profile)
    manifest = json.loads(planned.file("/etc/tundravm/runtime.json").text)
    delivery = json.loads(planned.file("/etc/tdx/secrets.json").text)
    waits = sorted(
        path.removeprefix("/usr/lib/systemd/system/credential-").removesuffix(".service")
        for path in planned.files
        if path.startswith("/usr/lib/systemd/system/credential-")
    )
    assert [s["name"] for s in manifest["secrets"]] == reads
    assert [s["name"] for s in delivery["secrets"]] == sorted(reads)
    assert waits == sorted(reads)


def test_a_secret_is_a_credential_the_service_waits_for(planned: PlannedImage) -> None:
    unit = planned.service("app")
    assert unit.values("Service", "LoadCredential") == (
        "api-token:/run/tundravm/credentials/api-token",
    )
    assert "${CREDENTIALS_DIRECTORY}/api-token" in (unit.exec_start or "")
    assert "credential-api-token.service" in _after(planned, "app.service")
    wait = planned.unit("credential-api-token.service")
    assert wait.get("Service", "Type") == "oneshot"
    assert "/run/tundravm/credentials/api-token" in (wait.get("Service", "ExecStart") or "")
    assert not wait.values("Service", "TimeoutStartSec")  # an operator may take a while


def test_nothing_of_a_secret_is_written_into_the_image(planned: PlannedImage) -> None:
    assert not [path for path in planned.files if path.startswith("/run/")]
    assert "/usr/lib/tmpfiles.d/50-tundravm-runtime.conf" not in planned.files
    expected = json.loads(planned.file("/etc/tdx/secrets.json").text)
    assert [s["name"] for s in expected["secrets"]] == ["api-token", "data-key"]
    (target,) = expected["secrets"][0]["targets"]
    assert target == {
        "kind": "file",
        "location": "/run/tundravm/credentials/api-token",
        "mode": "0600",
    }


def test_an_optional_secret_starts_the_service_without_it() -> None:
    service = app(credentials=[token, flags])
    image = prover(services=[service])
    planned = plan(image, "production")
    unit = planned.service("app")
    assert unit.values("Service", "SetCredential") == ("flags:\\n",)
    assert "credential-flags.service" not in _after(planned, "app.service")
    manifest = json.loads(planned.file("/etc/tundravm/runtime.json").text)
    entries = {entry["name"]: entry for entry in manifest["secrets"]}
    assert not entries["flags"]["required"] and "rotation" not in entries["flags"]
    assert entries["api-token"]["units"] == ["app.service"]
    # no wait unit holds the boot target until it arrives: only a required secret has one
    paths = set(planned.files)
    assert "/usr/lib/systemd/system/credential-api-token.service" in paths
    assert "/usr/lib/systemd/system/credential-flags.service" not in paths
    with pytest.raises(ValidationError, match="optional"):
        flags.ready  # noqa: B018


@pytest.mark.parametrize(
    ("argv", "environment", "expected"),
    [
        (["--token", token], {}, ("ExecStart", "--token ${CREDENTIALS_DIRECTORY}/api-token")),
        ([], {"TOKEN_FILE": token}, ("Environment", "TOKEN_FILE=%d/api-token")),
        ([token.path], {}, "Pass the Secret itself as the argument"),
        ([token], {"TOKEN": Secret("api-token", required=False)}, "two different credentials"),
    ],
)
def test_a_secret_named_in_argv_or_environment_binds_itself(
    argv: list[object], environment: dict[str, object], expected: tuple[str, str] | str
) -> None:
    def make() -> Service:
        return Service("x", ["/usr/bin/x", *argv], environment=environment)  # type: ignore[list-item, arg-type]

    if isinstance(expected, str):
        with pytest.raises(ValidationError) as caught:
            make()
        assert expected in str(caught.value)
        return
    planned = plan(Image("x", services=[make()]), "production")
    unit = planned.service("x")
    key, text = expected
    assert text in " ".join(unit.values("Service", key))
    assert unit.values("Service", "LoadCredential") == (
        "api-token:/run/tundravm/credentials/api-token",
    )
    assert "credential-api-token.service" in _after(planned, "x.service")


def test_secret_values_are_checked() -> None:
    with pytest.raises(ValidationError, match="rotation"):
        Secret("x", rotation="restart")  # type: ignore[call-arg]
    with pytest.raises(ValidationError, match="https://"):
        AttestedPull("http://kbs", audience="x")
    with pytest.raises(ValidationError, match="protocol"):
        AttestedPull("https://kbs.example", audience="x", protocol="raw")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="role"):
        Vault("https://vault.example:8200", auth="gcp")
    with pytest.raises(ValidationError, match="auth"):
        Vault("https://vault.example:8200", auth="kerberos")  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="version"):
        GcpSecretManager(version="0")
    with pytest.raises(ValidationError, match="https://"):
        AzureKeyVault("http://vault.azure.net")
    with pytest.raises(ValidationError, match="region"):
        AwsSecretsManager(region="NOT A REGION")
    with pytest.raises(ValidationError, match="empty"):
        Secret("x", source=[])
    with pytest.raises(ValidationError, match="more than once"):
        Secret("x", source=[OperatorPush(), OperatorPush()])
    with pytest.raises(ValidationError, match="twice"):
        gcp = GcpSecretManager()
        Secret("x", source=[gcp, gcp])
    with pytest.raises(ValidationError, match="single word"):
        GcpSecretManager().secret("bad name")


def test_a_generated_secret_is_written_at_boot_for_the_services_that_share_it() -> None:
    shared = GeneratedKey.hex("jwt", bytes=32)
    services = [Service(name, [f"/usr/bin/{name}", "--jwt", shared]) for name in ("el", "cl")]
    image = Image("pair", services=services)
    assert not image.secrets  # nothing to deliver, so no control plane
    planned = plan(image, "production")
    for name in ("el", "cl"):
        unit = planned.service(name)
        assert unit.values("Service", "LoadCredential") == ("jwt:/run/tundravm/secrets/jwt",)
        assert "tundravm-generated-jwt.service" in _after(planned, f"{name}.service")
    writer = planned.unit("tundravm-generated-jwt.service")
    assert writer.get("Service", "User") is None  # root, without capabilities
    assert writer.get("Service", "RestrictAddressFamilies") == "none"
    assert "-N32 -tx1 /dev/urandom" in (writer.get("Service", "ExecStart") or "")
    twin = Service("cl", ["/usr/bin/cl", "--jwt", GeneratedKey.hex("jwt", bytes=64)])
    with pytest.raises(ValidationError, match="two different generated keys"):
        plan(Image("pair", services=[services[0], twin]), "production")
    with pytest.raises(ValidationError, match="16..4096"):
        GeneratedKey.hex("jwt", bytes=8)


def test_attested_pull_is_recorded_and_waited_for() -> None:
    broker = AttestedPull("https://kbs.example", audience="prover", protocol="kbs")
    released = Secret("api-token", source=broker)
    volume_key = Secret("data-key", source=broker)
    fleet = Volume.encrypted("data", key=volume_key, mount="/persistent")
    service = Service(
        "app",
        ["/usr/bin/app", "--token", released.path],
        state=fleet.directory("app"),
        credentials=[released],
    )
    image = Image("fleet", services=[service])
    planned = plan(image, "production")
    manifest = json.loads(planned.file("/etc/tundravm/runtime.json").text)
    source = {
        "kind": "attested-pull",
        "url": "https://kbs.example",
        "audience": "prover",
        "protocol": "kbs",
    }
    assert {s["name"]: s["sources"] for s in manifest["secrets"]} == {
        "api-token": [source],
        "data-key": [source],
    }
    assert manifest["volumes"][0] == {
        "name": "data",
        "mount": "/persistent",
        "filesystem": "ext4",
        "serial": "tundravm-data",
        "device": "/dev/disk/by-id/*-tundravm-data",
        "directories": ["/persistent/app"],
        "encrypted": True,
        "key": "data-key",
        "owner": False,
    }
    # Pull-only image omits the operator push endpoint (:8745) altogether.
    assert manifest["control_plane"] is None
    assert "/etc/tdx/secrets.yaml" not in planned.files
    assert "credential-api-token.service" in _after(planned, "app.service")
    pull_cfg = json.loads(planned.file("/etc/tundravm/secrets-pull.json").text)
    assert pull_cfg == {
        "schema": 1,
        "secrets": [
            {
                "name": "data-key",
                "required": True,
                "location": "/run/tundravm/credentials/data-key",
                "allows_push": False,
                "key_files": [],
                "sources": [source],
            },
            {
                "name": "api-token",
                "required": True,
                "location": "/run/tundravm/credentials/api-token",
                "allows_push": False,
                "key_files": [],
                "sources": [source],
            },
        ],
    }
    nft = planned.file("/etc/nftables.conf").text
    assert 'meta skuid "secret-fetch" ip daddr @host4_kbs.example tcp dport 443 accept' in nft
    assert "169.254.169.254 accept" not in nft.split("secret-fetch")[1]
    fetcher = planned.unit("tundravm-secret-fetch.service")
    assert fetcher.get("Service", "User") == "secret-fetch"
    assert fetcher.get("Service", "SupplementaryGroups") == "tdx"
    assert fetcher.get("Service", "Type") == "notify"
    assert fetcher.get("Service", "ExecStart") == (
        "/usr/bin/secret-fetch --config /etc/tundravm/secrets-pull.json"
    )
    assert "tdxs.socket" in " ".join(fetcher.values("Unit", "After"))
    assert "egress-resolve.service" in " ".join(fetcher.values("Unit", "After"))
    assert "secret-fetch" in planned.builds


def test_multi_source_secret_covers_clouds_and_scopes_egress_and_proxy() -> None:
    proxy = Proxy.passthrough("10.88.0.101", 443)
    broker = AttestedPull("https://kbs.example", audience="node", proxy=proxy)
    vault = Vault("https://vault.example:8200", auth="tdx")
    gcp = GcpSecretManager("my-proj")
    azure = AzureKeyVault("https://my-kv.vault.azure.net")
    aws = AwsSecretsManager(region="us-east-1")
    binding = gcp.secret("prod-db-url", field="url")
    assert isinstance(binding, SecretBinding)

    db_url = Secret(
        "db-url",
        source=[
            broker.secret("default/db/url"),
            vault.secret("prod/db", field="url"),
            binding,
            azure.secret("db-url"),
            aws.secret("prod/db-url", field="url"),
            OperatorPush(),
        ],
    )
    assert db_url.allows_push is True
    assert len(db_url.pull_sources) == 5

    box = Container(
        "box",
        argv=["/bin/busybox", "sleep", "infinity"],
        packages=["busybox"],
        egress=Egress(ports=[TCP(443)]),
    )
    app = Service("app", ["/usr/bin/app", "--db", db_url])
    image = Image("multi", services=[app], components=[box], targets=("qemu", "gcp", "azure"))
    planned = plan(image, "production")

    # Hybrid secret accepts operator push AND writes secrets-pull.json.
    assert "db-url" in planned.file("/etc/tdx/secrets.yaml").text
    pull_cfg = json.loads(planned.file("/etc/tundravm/secrets-pull.json").text)
    kinds = [s["kind"] for s in pull_cfg["secrets"][0]["sources"]]
    assert kinds == [
        "attested-pull",
        "vault",
        "gcp-secret-manager",
        "azure-key-vault",
        "aws-secrets-manager",
    ]
    assert pull_cfg["secrets"][0]["allows_push"] is True
    assert pull_cfg["secrets"][0]["sources"][0]["remote"] == "default/db/url"
    assert pull_cfg["secrets"][0]["sources"][2]["remote"] == "prod-db-url"
    assert pull_cfg["secrets"][0]["sources"][2]["field"] == "url"

    # Firewall scopes pull egress + IMDS to secret-fetch and protects the proxy IP from boxes.
    nft = planned.file("/etc/nftables.conf").text
    assert (
        'meta skuid "secret-fetch" ip daddr 169.254.169.254 accept '
        'comment "tundravm-secret-fetch.service"' in nft
    )
    assert 'meta skuid "secret-fetch" ip daddr 10.88.0.101 tcp dport 443 accept' in nft
    assert 'meta skuid "secret-fetch" ip daddr @host4_vault.example tcp dport 8200 accept' in nft
    gcp_rule = (
        'meta skuid "secret-fetch" ip daddr @host4_secretmanager.googleapis.com '
        "tcp dport 443 accept"
    )
    assert gcp_rule in nft
    azure_rule = (
        'meta skuid "secret-fetch" ip daddr @host4_my-kv.vault.azure.net tcp dport 443 accept'
    )
    assert azure_rule in nft
    aws_rule = (
        'meta skuid "secret-fetch" ip daddr @host4_secretsmanager.us-east-1.amazonaws.com '
        "tcp dport 443 accept"
    )
    assert aws_rule in nft
    box_reject = 'ip daddr 10.88.0.101 meta l4proto tcp reject with tcp reset comment "box:'
    assert box_reject in nft
    assert "10.88.0.101 kbs.example" in planned.file("/etc/hosts").text

    # IMDS trust is info; no target gap since OperatorPush/TDX cover every target.
    assert_diagnostic(planned, "secret-imds-trust", severity="info", subject="db-url")
    codes = {d.code for d in planned.lint()}
    assert "secret-source-target-gap" not in codes


def test_pull_only_cloud_secret_omits_control_plane_and_warns_on_target_gap() -> None:
    secret = Secret("api-key", source=GcpSecretManager())
    image = Image(
        "cloud-only",
        services=[Service("app", ["/usr/bin/app", secret.arg("--key=")])],
        targets=("qemu", "gcp", "azure"),
    )
    planned = plan(image, "production")
    # Pull-only with no volumes/modes/AttestedTLS omits :8745 but still waits for the secret.
    manifest = json.loads(planned.file("/etc/tundravm/runtime.json").text)
    assert manifest["control_plane"] is None
    assert "credential-api-key.service" in _after(planned, "app.service")
    assert "8745" not in planned.file("/etc/nftables.conf").text
    fetcher = planned.unit("tundravm-secret-fetch.service")
    assert fetcher.get("Service", "User") == "secret-fetch"
    assert fetcher.get("Service", "SupplementaryGroups") is None
    assert "tdxs.socket" not in " ".join(fetcher.values("Unit", "After"))
    assert_diagnostic(planned, "secret-source-target-gap", severity="warning", subject="api-key")
    assert_diagnostic(planned, "secret-imds-trust", severity="info", subject="api-key")

    # Covering all declared targets clears the warning without needing OperatorPush().
    covered = Image(
        "gcp-azure",
        services=[
            Service(
                "app",
                [
                    "/usr/bin/app",
                    Secret(
                        "api-key",
                        source=[GcpSecretManager(), AzureKeyVault("https://kv.vault.azure.net")],
                    ).arg("--key="),
                ],
            )
        ],
        targets=("gcp", "azure"),
    )
    covered_plan = plan(covered, "production")
    assert "secret-source-target-gap" not in {d.code for d in covered_plan.lint()}
    assert_diagnostic(covered_plan, "secret-imds-trust", severity="info", subject="api-key")


def test_open_egress_image_still_allows_secret_fetch_imds_only() -> None:
    from tundravm.components.network import Open

    secret = Secret("db", source=Vault("https://vault.example:8200", auth="gcp", role="app"))
    image = Image(
        "open-imds",
        network=Network(egress=Egress()),
        services=[Service("app", ["/usr/bin/app", secret])],
        targets=("gcp",),
    )
    open_image = Image(
        "open-imds",
        network=Network(egress=Open()),
        services=[Service("app", ["/usr/bin/app", secret])],
        targets=("gcp",),
    )
    meta_accept = (
        'meta skuid "secret-fetch" ip daddr 169.254.169.254 accept '
        'comment "tundravm-secret-fetch.service"'
    )
    meta_drop = 'drop comment "cloud metadata"'
    for img in (image, open_image):
        nft = plan(img, "production").file("/etc/nftables.conf").text
        assert meta_accept in nft
        assert nft.index(meta_accept) < nft.index(meta_drop)


def test_secret_refresh_emits_unprivileged_path_applier() -> None:
    vault = Vault("https://vault.example:8200", auth="tdx")
    with pytest.raises(ValidationError, match="30s"):
        Secret("tok", source=vault, refresh="10s")
    with pytest.raises(ValidationError, match="pull source"):
        Secret("tok", refresh="5m")
    with pytest.raises(ValidationError, match="requires refresh="):
        Secret("tok", source=vault, on_change="restart")
    with pytest.raises(ValidationError, match="on_change"):
        Secret("tok", source=vault, refresh="5m", on_change="reboot")  # type: ignore[arg-type]

    rotating = Secret("api-token", source=vault, refresh="15m", on_change="restart")
    passive = Secret("watch-only", source=vault, refresh="5m")
    image = Image(
        "rotator",
        services=[Service("app", ["/usr/bin/app", "--tok", rotating, "--watch", passive])],
    )
    planned = plan(image, "production")

    pull_cfg = json.loads(planned.file("/etc/tundravm/secrets-pull.json").text)
    by_name = {entry["name"]: entry for entry in pull_cfg["secrets"]}
    assert by_name["api-token"]["refresh_seconds"] == 900
    assert by_name["api-token"]["on_change"] == "restart"
    assert by_name["api-token"]["units"] == ["app.service"]
    assert by_name["watch-only"]["refresh_seconds"] == 300
    assert by_name["watch-only"]["on_change"] == "none"

    manifest = json.loads(planned.file("/etc/tundravm/runtime.json").text)
    m_by_name = {entry["name"]: entry for entry in manifest["secrets"]}
    assert m_by_name["api-token"]["refresh"] == "15m"
    assert m_by_name["api-token"]["on_change"] == "restart"

    path_unit = planned.unit("tundravm-secret-apply-api-token.path")
    assert path_unit.enabled is True
    assert path_unit.get("Path", "PathChanged") == "/run/tundravm/credentials/.changed-api-token"
    assert path_unit.get("Path", "Unit") == "tundravm-secret-apply-api-token.service"

    applier = planned.unit("tundravm-secret-apply-api-token.service")
    assert applier.enabled is False
    assert applier.get("Service", "Type") == "oneshot"
    assert (
        applier.get("Service", "ExecStart") == "/usr/bin/systemctl --no-block restart app.service"
    )
    assert applier.get("Service", "RestrictAddressFamilies") == "AF_UNIX"

    # Passive refresh (on_change="none") emits no root applier unit.
    with pytest.raises(KeyError):
        planned.unit("tundravm-secret-apply-watch-only.path")

    # Fetcher itself stays unprivileged.
    fetcher = planned.unit("tundravm-secret-fetch.service")
    assert fetcher.get("Service", "User") == "secret-fetch"
    assert fetcher.get("Service", "NoNewPrivileges") == "yes"


# ── The control plane and the ingress ───────────────────────────────────


def test_the_control_plane_bootstrap_listens_on_the_management_port(
    planned: PlannedImage,
) -> None:
    config = planned.file("/etc/tdx/secrets.yaml").text
    assert f'listen: "0.0.0.0:{MANAGEMENT_PORT}"' in config
    assert "store_at" not in config  # the bootstrap never waits for the volume
    dropbear = planned.file("/usr/lib/systemd/system/dropbear.service").text
    assert "-s -g" in dropbear and "NoNewPrivileges=yes\n" in dropbear
    assert "ssh-host-keys.service" in dropbear
    assert "runtime-init-secrets.service" not in dropbear  # the key lands whenever
    # The evidence service waits for nothing an operator delivers.
    assert not [unit for unit in _after(planned, "tdxs.service") if "runtime-init" in unit]


def test_attested_tls_is_the_only_way_in(planned: PlannedImage) -> None:
    rules = planned.file("/etc/nftables.conf").text.split("chain output")[0]
    accepted = sorted(
        int(line.split("tcp dport ")[1].split()[0])
        for line in rules.splitlines()
        if "tcp dport" in line
    )
    assert accepted == [22, 443, MANAGEMENT_PORT]  # control plane, ingress, management
    relay = planned.unit("attested-tls-443.service")
    command = relay.get("Service", "ExecStart") or ""
    assert command.startswith("/usr/bin/socat OPENSSL-LISTEN:443,")
    assert "cert=${CREDENTIALS_DIRECTORY}/cert,key=${CREDENTIALS_DIRECTORY}/key" in command
    assert command.endswith(" TCP:127.0.0.1:8080")
    assert relay.values("Service", "LoadCredential") == (
        "cert:/run/tundravm/attested-tls/443/cert.pem",
        "key:/run/tundravm/attested-tls/443/key.pem",
    )
    assert relay.get("Service", "AmbientCapabilities") == "CAP_NET_BIND_SERVICE"
    assert relay.get("Service", "User") == "attested-tls-443"
    assert {"socat", "openssl"} <= set(planned.packages)
    # The key pair is made each boot by a root oneshot the relay and the endpoint follow.
    key = planned.unit("attested-tls-443-key.service")
    assert key.get("Service", "ExecStart") == "/bin/sh /usr/lib/tundravm/attested-tls-key 443"
    assert key.get("Service", "User") is None and key.get("Service", "Type") == "oneshot"
    assert "attested-tls-443-key.service" in _after(planned, "attested-tls-443.service")
    assert "attested-tls-443-key.service" in _after(planned, "tundravm-endpoint.service")
    # The relay starts once the upstream's readiness holds, never before it serves.
    assert "app-ready.service" in _after(planned, "attested-tls-443.service")
    assert "app-ready.service" in " ".join(relay.values("Unit", "Requires")).split()
    config = planned.file("/etc/tdx/secrets.yaml").text
    assert "attested_tls:\n  - port: 443\n" in config
    assert 'certificate: "/run/tundravm/attested-tls/443/cert.pem"' in config
    manifest = json.loads(planned.file("/etc/tundravm/runtime.json").text)
    assert manifest["ingress"][0]["kind"] == "attested-tls"
    assert manifest["ingress"][0]["upstream"] == "http://127.0.0.1:8080/"


@pytest.mark.parametrize(
    ("make", "message"),
    [
        (
            lambda: AttestedTLS(443, upstream=Endpoint("0.0.0.0", 8080)),
            "not be the only path",
        ),
        (lambda: AttestedTLS(443, upstream=Endpoint("127.0.0.1", 8080, scheme="https")), "HTTP"),
        (lambda: prover(services=[app(expose=[TCP(8080)])]), "not the only path"),
        (lambda: prover(services=[app(expose=[TCP(443)])]), "also exposed"),
        (
            lambda: prover(ingress=[AttestedTLS(MANAGEMENT_PORT, upstream=upstream())]),
            "where the attested endpoint listens",
        ),
    ],
)
def test_an_ingress_that_would_not_be_the_only_path_is_refused(make: object, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        make()  # type: ignore[operator]


def test_tls_reads_its_certificate_as_a_credential() -> None:
    cert = Secret("tls")
    image = prover(ingress=[TLS(8443, upstream=upstream(), certificate=cert)])
    planned = plan(image, "production")
    relay = planned.unit("tls-8443.service")
    assert relay.values("Service", "LoadCredential") == ("tls:/run/tundravm/credentials/tls",)
    assert "cert=${CREDENTIALS_DIRECTORY}/tls" in (relay.get("Service", "ExecStart") or "")
    assert "credential-tls.service" in _after(planned, "tls-8443.service")
    assert not relay.values("Service", "AmbientCapabilities")  # 8443 needs no capability


def test_the_prover_shape_lints_clean(planned: PlannedImage) -> None:
    shipped = File.text("/usr/bin/app", "#!/bin/sh\n", mode=0o755)
    assert_clean(prover(files=[shipped]))


# ── The root layout ─────────────────────────────────────────────────────


def test_the_root_layout_is_chosen_explicitly() -> None:
    assert recipe_of(prover()).mkosi.root == "initramfs"
    verity = recipe_of(prover(rootfs=RootFS.verity()))
    assert verity.mkosi.root == "verity"
    with pytest.raises(ValidationError, match="erofs"):
        RootFS.verity(filesystem="ext4")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("layout", "size", "refused"),
    [
        ("initramfs", "4G", None),
        ("initramfs", "50%", None),
        ("initramfs", "4GB", "not a tmpfs size"),
        ("verity", "4G", "volatile overlay"),
    ],
)
def test_the_initramfs_root_tmpfs_cap(layout: str, size: str, refused: str | None) -> None:
    """Lowered to /etc/fstab, which systemd-remount-fs applies; in the digest and the
    manifest's options; refused where the root is not a tmpfs."""
    filesystem = "erofs" if layout == "verity" else None
    if refused is not None:
        with pytest.raises(ValidationError, match=refused):
            RootFS(layout, filesystem, size)  # type: ignore[arg-type]
        return
    image = prover(rootfs=RootFS.initramfs(max_size=size))
    assert f"rootfs / tmpfs size={size} 0 0\n" in plan(image, "production").file("/etc/fstab").text
    assert lower(image).mkosi.root_size == size
    assert lower(image).digest() != lower(prover()).digest()


@pytest.mark.parametrize(
    ("layout", "size", "refused"),
    [
        ("initramfs", "384M", None),
        ("initramfs", "50%", "not a size"),
        ("verity", "384M", "fixed ESP"),
    ],
)
def test_the_initramfs_uki_ceiling(layout: str, size: str, refused: str | None) -> None:
    """Lowered to the recipe's ``Mkosi(uki_max_size=)``, which sizes the ESP; refused where
    the UKI carries no OS."""
    filesystem = "erofs" if layout == "verity" else None
    if refused is not None:
        with pytest.raises(ValidationError, match=refused):
            RootFS(layout, filesystem, uki_max_size=size)  # type: ignore[arg-type]
        return
    assert recipe_of(prover(rootfs=RootFS.initramfs(uki_max_size=size))).mkosi.uki_max_size == size


# ── The kernel command line ─────────────────────────────────────────────


def test_kernel_parameters_follow_the_images_own_and_enter_its_digest() -> None:
    kernel = Kernel.default(cmdline=["quiet", "transparent_hugepage=madvise"])
    image = prover(rootfs=RootFS.verity(), kernel=kernel)
    (line,) = plan(image, "production").settings("Content")["KernelCommandLine"]
    assert line.split()[0] == "root=/dev/mapper/root"
    assert line.split()[-5:] == [
        "systemd.volatile=overlay",
        "mitigations=auto,nosmt",
        "spec_store_bypass_disable=on",
        "quiet",
        "transparent_hugepage=madvise",
    ]
    digest = lower(image).digest()
    assert digest != lower(prover(rootfs=RootFS.verity())).digest()
    assert digest == lower(prover(rootfs=RootFS.verity(), kernel=kernel)).digest()


@pytest.mark.parametrize(
    ("cmdline", "message"),
    [
        ("quiet", "a list of kernel parameters"),
        (["a b"], "not one kernel parameter"),
        ([""], "not one kernel parameter"),
        (["root=/dev/sda1"], "rootfs="),
        (["roothash=ab"], "rootfs=RootFS.verity"),
        (["rd.systemd.verity=0"], "rootfs=RootFS.verity"),
        (["systemd.volatile=yes"], "rootfs=RootFS.verity"),
        (["init=/bin/sh"], "boots systemd"),
        (["systemd.unit=rescue.target"], "minimal.target"),
        (["console=tty0"], "console=ttyS0 at boot"),
        (["mitigations=off"], "overrides TeeBase's mitigations=auto,nosmt"),
        (["mitigations=auto"], "overrides TeeBase's mitigations=auto,nosmt"),
        (["spec_store_bypass_disable=prctl"], "overrides TeeBase's spec_store_bypass_disable"),
        (["nospectre_v2"], "turns a CPU mitigation off"),
        (["mds=off"], "turns a CPU mitigation off"),
    ],
)
def test_a_kernel_parameter_tundravm_sets_is_refused(cmdline: object, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        Kernel.default(cmdline=cmdline)  # type: ignore[arg-type]


def test_a_built_kernel_refuses_modules_it_would_drop() -> None:
    source = Git("https://github.com/gregkh/linux", "v6.12.1")
    with pytest.raises(ValidationError, match="a built kernel has every driver built in"):
        Kernel("6.12.1", source, config=Path("kernel.config"), modules=["tdx_guest"])


@pytest.mark.parametrize(
    ("platform", "target", "reported"),
    [("azure", "azure", True), ("gcp", "gcp", True), ("swtpm", "qemu", False)],
)
def test_secret_tpm_on_cloud_points_a_cloud_sealed_secret_at_an_attested_release(
    platform: str, target: str, reported: bool
) -> None:
    seal = TpmSeal(platform=platform, pcrs=[7], recovery="none")  # type: ignore[arg-type]
    volume = Volume.encrypted("cache", key=Secret("cache-key", source=seal), mount="/cache")
    service = Service("a", ["/usr/bin/a"], state=volume.directory("a"))
    image = Image("x", services=[service], targets=(target,))  # type: ignore[arg-type]
    found = {d.code for d in plan(image, "production").lint()}
    assert ("secret-tpm-on-cloud" in found) is reported
    # Also fires for a standalone TpmSeal service secret (no volume).
    direct = Image(
        "y",
        services=[Service("b", ["/usr/bin/b", Secret("b-key", source=seal)])],
        targets=(target,),  # type: ignore[arg-type]
    )
    assert (
        "secret-tpm-on-cloud" in {d.code for d in plan(direct, "production").lint()}
    ) is reported
