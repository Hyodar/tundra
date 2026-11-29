"""Keys, disks and secrets lower to the ``tools/`` builds, configs and runtime-init steps."""

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from tests.helpers import conf_list
from tundravm._modules.disk_encryption import disk_label
from tundravm._source import GitSource
from tundravm.declarative import (
    BootStep,
    Declaration,
    Disk,
    Git,
    Key,
    Ready,
    Recipe,
    RuntimeTools,
    Schema,
    Secret,
    SecretEnv,
    SecretFile,
    Secrets,
    Service,
    compile,
    lock,
    lower,
)
from tundravm.errors import ValidationError
from tundravm.testing._model import CompiledTree

KEY_CONFIG = "mkosi.extra/etc/tdx/key-gen.yaml"
DISK_CONFIG = "mkosi.extra/etc/tdx/disk-setup.yaml"
SECRET_CONFIG = "mkosi.extra/etc/tdx/secrets.yaml"
SECRET_MANIFEST = "mkosi.extra/etc/tdx/secrets.json"
PERSISTENT_KEY = Path("/persistent/key")


def _recipe(*items: Declaration) -> Recipe:
    return Recipe("runtime", items=items)


def _compile(tmp_path: Path, *items: Declaration) -> CompiledTree:
    """The tree with every source build pinned, so its hook copies the fetched checkout."""
    recipe = _recipe(*items)
    tree = compile(recipe, lock=lock(recipe, resolver=lambda source: "a" * 40))
    tree.write(tmp_path / "tree")
    return CompiledTree(tmp_path / "tree", tree.profiles, default_profile=tree.profiles[0])


def _builds(tree: CompiledTree) -> list[str]:
    """The build script's source-build lines, one per build."""
    return [line for line in tree.script("build").splitlines() if "tundravm-sources/" in line]


def _source(*items: Declaration, name: str) -> object:
    return lower(_recipe(*items)).source_builds()[name].source


def _probes(step: Ready) -> tuple[BootStep, BootStep]:
    """Boot steps that run just before and just after *step*."""
    return (
        BootStep("probe-early", "echo probe-early", before=(step,)),
        BootStep("probe-late", "echo probe-late", after=(step,)),
    )


def _step(tree: CompiledTree, step: str) -> str:
    """The script of runtime-init step *step*."""
    return tree.read(f"mkosi.extra/usr/lib/runtime-init/{step}")


def _deps(tree: CompiledTree, step: str, directive: str = "Requires") -> list[str]:
    """The units in the *directive* lines of runtime-init step *step*'s unit."""
    text = tree.unit(f"runtime-init-{step}.service")
    prefix = f"{directive}="
    return [
        u
        for line in text.splitlines()
        if line.startswith(prefix)
        for u in line[len(prefix) :].split()
    ]


def _assert_runs_between_probes(tree: CompiledTree, step: str) -> None:
    """*step*'s unit follows ``probe-early`` and ``probe-late``'s unit follows *step*."""
    for directive in ("After", "Requires"):
        assert "runtime-init-probe-early.service" in _deps(tree, step, directive)
        assert f"runtime-init-{step}.service" in _deps(tree, "probe-late", directive)


# ── Keys ─────────────────────────────────────────────────────────────


def test_key_generation_registers_init_script(tmp_path: Path) -> None:
    key = Key("key_persistent", output="/persistent/key")
    tree = _compile(tmp_path, key, *_probes(key.ready))

    script = _step(tree, "keys")
    assert script.count("/usr/bin/key-gen setup /etc/tdx/key-gen.yaml") == 1
    _assert_runs_between_probes(tree, "keys")

    # output_path is in the config file, not the init script
    config = tree.read(KEY_CONFIG)
    assert 'output_path: "/persistent/key"' in config
    assert 'strategy: "random"' in config
    assert "tpm: true" in config
    assert "/persistent/key" not in script


def test_key_generation_allows_output_for_non_tpm_keys(tmp_path: Path) -> None:
    tree = _compile(tmp_path, Key("key_persistent", output="/tmp/key", persist_in_tpm=False))

    config = tree.read(KEY_CONFIG)
    assert 'output_path: "/tmp/key"' in config
    assert "tpm: false" in config
    assert "tpm2-tools" not in conf_list(tree.conf(), "Packages")


def test_key_generation_pipe_strategy_renders_pipe_config(tmp_path: Path) -> None:
    key = Key("rootfs_key", strategy="pipe", pipe="/run/tdx/passphrase", persist_in_tpm=True)
    tree = _compile(tmp_path, key)

    content = tree.read(KEY_CONFIG)
    assert "rootfs_key:" in content
    assert 'strategy: "pipe"' in content
    assert 'pipe_path: "/run/tdx/passphrase"' in content
    assert "tpm: true" in content
    assert "tpm2-tools" in conf_list(tree.conf(), "Packages")


@pytest.mark.parametrize(
    ("item", "url", "ref", "build"),
    [
        (Key("key_persistent"), "https://github.com/custom/fork", "v2.0", "key-generation"),
        (
            Disk("disk_persistent", "/persistent"),
            "https://github.com/custom/disk",
            "v3",
            "disk-encryption",
        ),
    ],
    ids=["key-custom-repo-and-branch", "disk-custom-repo"],
)
def test_runtime_tools_override_the_tool_sources(
    tmp_path: Path, item: Declaration, url: str, ref: str, build: str
) -> None:
    tools = RuntimeTools(Git(url, ref))
    tree = _compile(tmp_path, item, tools)

    assert len(_builds(tree)) == 1
    assert _source(item, tools, name=build) == GitSource(url, ref)


def test_key_generation_supports_multiple_keys(tmp_path: Path) -> None:
    tree = _compile(
        tmp_path,
        Key("root", output="/persistent/root.key"),
        Key(
            "data",
            strategy="pipe",
            pipe="/run/keys/data.pipe",
            persist_in_tpm=True,
            output="/persistent/data.key",
        ),
    )

    config = tree.read(KEY_CONFIG)
    assert "root:" in config
    assert "data:" in config
    assert 'pipe_path: "/run/keys/data.pipe"' in config
    assert 'output_path: "/persistent/root.key"' in config
    assert 'output_path: "/persistent/data.key"' in config

    assert len(_builds(tree)) == 1
    script = _step(tree, "keys")
    assert script.count("/usr/bin/key-gen setup /etc/tdx/key-gen.yaml") == 1


@pytest.mark.parametrize(
    ("declare", "match"),
    [
        (lambda: Key("bad", strategy="pipe"), "the pipe strategy requires pipe="),
        (lambda: Key("bad", pipe="/run/keys/x.pipe"), "pipe= is only valid"),
        (
            lambda: Disk("disk_persistent", "/persistent", mapper="plain"),
            "a plain disk cannot set mapper=",
        ),
    ],
    ids=["pipe-strategy-without-pipe", "pipe-without-pipe-strategy", "plain-disk-mapper"],
)
def test_keys_and_disks_refuse_inconsistent_arguments(
    declare: Callable[[], Declaration], match: str
) -> None:
    with pytest.raises(ValidationError, match=match):
        declare()


def test_key_generation_rejects_duplicate_and_shared_outputs(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match=r"key 'a' is declared twice"):
        _compile(tmp_path, Key("a"), Key("a", output="/k"))
    with pytest.raises(ValidationError, match="written to one path"):
        _compile(tmp_path, Key("a", output="/k"), Key("b", output="/k"))
    with pytest.raises(ValidationError, match="invalid key name"):
        Key("bad name")


# ── Disks ────────────────────────────────────────────────────────────


def test_disk_encryption_registers_init_script(tmp_path: Path) -> None:
    disk = Disk(
        "disk_persistent", "/data", device="/dev/vdb", key=PERSISTENT_KEY, mapper="cryptdata"
    )
    tree = _compile(tmp_path, disk, *_probes(disk.ready))

    script = _step(tree, "disks")
    assert script.count("/usr/bin/disk-setup setup /etc/tdx/disk-setup.yaml") == 1
    assert "cryptsetup rename crypt_disk_disk_persistent cryptdata" in script
    _assert_runs_between_probes(tree, "disks")

    # key_path and mount_at are in the config file
    config = tree.read(DISK_CONFIG)
    assert 'encryption_key_path: "/persistent/key"' in config
    assert 'mount_at: "/data"' in config
    assert 'pattern: "/dev/vdb"' in config
    assert "label:" not in config  # an ext4 label cannot hold "disk_persistent"


def test_the_disk_label_is_short_enough_for_ext4_or_absent() -> None:
    assert disk_label("data") == "tvm-data"
    assert disk_label("a-very-long1") == "tvm-a-very-long1"  # 16 bytes, the ext4 limit
    assert disk_label("a-very-long12") is None
    assert disk_label("disk_persistent") is None
    assert disk_label("Data") is None


def test_a_disk_is_labelled_for_disk_setup_to_find_it_by(tmp_path: Path) -> None:
    disk = Disk("data", "/persistent/data", device="/dev/disk/by-id/*-tundravm-data")
    tree = _compile(tmp_path, disk, *_probes(disk.ready))
    config = tree.read(DISK_CONFIG)
    assert config.index('label: "tvm-data"') < config.index('strategy: "pathglob"')


def test_disk_encryption_renders_custom_disk_config(tmp_path: Path) -> None:
    key = Key("rootfs_key")
    disk = Disk(
        "scratch",
        "/mnt/scratch",
        key=key,
        format="on_initialize",
        directories=("data", "cache"),
    )
    tree = _compile(tmp_path, key, disk)

    content = tree.read(DISK_CONFIG)
    assert "scratch:" in content
    assert 'strategy: "largest"' in content
    assert 'format: "on_initialize"' in content
    assert 'encryption_key: "rootfs_key"' in content
    assert 'mount_at: "/mnt/scratch"' in content
    assert 'dirs: ["data", "cache"]' in content


def test_disk_encryption_supports_multiple_disks(tmp_path: Path) -> None:
    data_key = Key("data_key")
    logs_key = Key("logs_key", output="/persistent/logs.key")
    tree = _compile(
        tmp_path,
        data_key,
        logs_key,
        Disk("data", "/data", device="/dev/vdb", key=data_key),
        Disk(
            "logs",
            "/var/log/app",
            device="/dev/vdc",
            key=logs_key,
            mapper="cryptlogs",
            directories=("logs", "archive"),
        ),
        Disk("scratch", "/scratch", format="on_initialize", directories=("cache",)),
    )

    config = tree.read(DISK_CONFIG)
    assert "data:" in config
    assert "logs:" in config
    assert "scratch:" in config
    assert 'encryption_key: "data_key"' in config
    assert 'encryption_key_path: "/persistent/logs.key"' in config
    assert 'mount_at: "/scratch"' in config
    assert 'dirs: ["logs", "archive"]' in config
    assert 'dirs: ["cache"]' in config

    script = _step(tree, "disks")
    assert script.count("/usr/bin/disk-setup setup /etc/tdx/disk-setup.yaml") == 1
    assert "cryptsetup rename crypt_disk_logs cryptlogs" in script


def test_disk_encryption_rejects_conflicting_disks(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match=r"Volume\('a'\) is declared twice"):
        _compile(tmp_path, Disk("a", "/a"), Disk("a", "/b"))
    with pytest.raises(ValidationError, match="mount at one path"):
        _compile(tmp_path, Disk("a", "/persistent"), Disk("b", "/persistent"))
    with pytest.raises(ValidationError, match="share a device mapper name"):
        _compile(
            tmp_path,
            Disk("a", "/a", key=Path("/k/a"), mapper="m"),
            Disk("b", "/b", key=Path("/k/b"), mapper="m"),
        )


# ── Secrets ──────────────────────────────────────────────────────────


def test_secret_delivery_runs_the_endpoint_and_waits_for_required_files(tmp_path: Path) -> None:
    secrets = Secrets(
        port=9090,
        entries=(
            Secret("jwt", targets=(SecretFile("/run/tundravm/credentials/jwt"),)),
            Secret("opt", targets=(SecretFile("/run/tundravm/credentials/opt"),), required=False),
        ),
    )
    tree = _compile(tmp_path, secrets, *_probes(secrets.ready))

    script = _step(tree, "secrets")
    assert "until [ -e /run/tundravm/credentials/jwt ]; do sleep 1; done" in script
    assert "opt" not in script
    _assert_runs_between_probes(tree, "secrets")
    config = tree.read(SECRET_CONFIG)
    assert 'listen: "0.0.0.0:9090"' in config and 'name: "opt"' in config
    unit = tree.read("mkosi.extra/usr/lib/systemd/system/tundravm-endpoint.service")
    assert "ExecStart=/usr/bin/attested-endpoint --config /etc/tdx/secrets.yaml" in unit
    assert "runtime-init" not in unit


def test_secret_delivery_writes_config_from_declared_secrets(tmp_path: Path) -> None:
    store = Disk("data-disk", "/data")
    secrets = Secrets(
        entries=(
            Secret(
                "jwt_secret",
                targets=(
                    SecretFile("/run/secrets/jwt.hex", owner="app", mode=0o440),
                    SecretEnv("JWT_SECRET"),
                ),
                required=True,
                schema=Schema(kind="string", min_length=64, max_length=64),
            ),
            Secret("api_key", targets=(SecretFile("/run/secrets/api-key"),), required=False),
        ),
        store=store,
        host="127.0.0.1",
        port=9090,
        ssh_directory="/var/lib/app/.ssh",
        ssh_key_path="/run/keys/root.pub",
    )
    tree = _compile(tmp_path, store, secrets)

    yaml_content = tree.read(SECRET_CONFIG)
    assert 'listen: "127.0.0.1:9090"' in yaml_content
    assert 'dir: "/var/lib/app/.ssh"' in yaml_content
    assert 'key_path: "/run/keys/root.pub"' in yaml_content
    assert '    path: "/run/secrets/jwt.hex"\n    mode: "0440"\n    owner: "app"' in yaml_content

    config = json.loads(tree.read(SECRET_MANIFEST))
    assert config["method"] == "http_post"
    assert config["host"] == "127.0.0.1"
    assert config["port"] == 9090
    assert len(config["secrets"]) == 2

    api_key = config["secrets"][0]
    assert api_key["name"] == "api_key"
    assert api_key["required"] is False
    assert api_key["targets"] == [
        {"kind": "file", "location": "/run/secrets/api-key", "mode": "0400"},
    ]

    jwt = config["secrets"][1]
    assert jwt["name"] == "jwt_secret"
    assert jwt["required"] is True
    assert jwt["schema"] == {"kind": "string", "min_length": 64, "max_length": 64}
    assert len(jwt["targets"]) == 2
    assert jwt["targets"][0] == {
        "kind": "file",
        "location": "/run/secrets/jwt.hex",
        "mode": "0440",
        "owner": "app",
    }
    assert jwt["targets"][1] == {"kind": "env", "location": "JWT_SECRET", "scope": "global"}


def _service_secrets(*extra: Declaration, service: str = "app") -> tuple[Declaration, ...]:
    secrets = Secrets(
        entries=(
            Secret("token", targets=(SecretEnv("API_TOKEN", service=service),)),
            Secret("flags", targets=(SecretEnv("FLAGS", service="worker"),), required=False),
        ),
    )
    units = (Service("app", "/usr/bin/app"), Service("worker", "/usr/bin/worker"))
    return (*units, secrets, *extra)


def test_secret_env_keeps_its_service_in_the_manifest(tmp_path: Path) -> None:
    tree = _compile(tmp_path, *_service_secrets())
    manifest = json.loads(tree.read(SECRET_MANIFEST))
    targets = {s["name"]: s["targets"] for s in manifest["secrets"]}
    assert targets["token"] == [
        {
            "env_file": "/run/secrets/app.env",
            "kind": "env",
            "location": "API_TOKEN",
            "scope": "service",
            "service": "app.service",
        }
    ]
    assert targets["flags"][0]["service"] == "worker.service"
    assert targets["flags"][0]["env_file"] == "/run/secrets/worker.env"


def test_secret_env_service_reads_its_environment_file(tmp_path: Path) -> None:
    tree = _compile(tmp_path, *_service_secrets(service="app.service"))
    dropin = "mkosi.extra/usr/lib/systemd/system/{}.service.d/tundravm-secrets.conf"
    assert tree.read(dropin.format("app")) == ("[Service]\nEnvironmentFile=/run/secrets/app.env\n")
    assert tree.read(dropin.format("worker")) == (
        "[Service]\nEnvironmentFile=-/run/secrets/worker.env\n"
    )


def test_several_deliveries_keep_their_service_files_apart(tmp_path: Path) -> None:
    first = Secrets("api", entries=(Secret("a", targets=(SecretEnv("A", "app"),)),))
    second = Secrets("ops", entries=(Secret("b", targets=(SecretEnv("B", "app"),)),))
    tree = _compile(tmp_path, Service("app", "/usr/bin/app"), first, second)
    base = "mkosi.extra/usr/lib/systemd/system/app.service.d"
    assert tree.read(f"{base}/tundravm-api.conf").endswith("=/run/secrets/app-api.env\n")
    assert tree.read(f"{base}/tundravm-ops.conf").endswith("=/run/secrets/app-ops.env\n")


def test_global_secret_env_writes_no_dropin(tmp_path: Path) -> None:
    secrets = Secrets(entries=(Secret("t", targets=(SecretEnv("T"),)),))
    tree = _compile(tmp_path, secrets)
    assert not [path for path in tree.files() if ".service.d/" in path]


@pytest.mark.parametrize("service", ["app.socket", "bad name"])
def test_secret_env_rejects_a_service_that_is_not_one(service: str) -> None:
    with pytest.raises(ValidationError):
        SecretEnv("TOKEN", service=service)


# ── Composition through runtime-init ─────────────────────────────────


def _runtime_items() -> tuple[Declaration, ...]:
    key = Key("key_persistent", output="/persistent/key")
    disk = Disk("disk_persistent", "/persistent", device="/dev/vda3", key=key)
    return (key, disk, Secrets(store=disk))


def test_builtin_steps_depend_on_each_other(tmp_path: Path) -> None:
    key, disk, secrets = _runtime_items()
    tree = _compile(tmp_path, secrets, disk, key)

    assert _deps(tree, "keys") == []
    assert _deps(tree, "disks") == ["runtime-init-keys.service"]
    assert _deps(tree, "secrets") == ["runtime-init-disks.service"]
