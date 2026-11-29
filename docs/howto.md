# Cookbook

Copy-paste recipes for everyday tasks. Inside a project directory, prefix commands with `uv run` (omitted here for brevity). See the [CLI reference](reference/cli.md) for every flag.

## Project & builds

### Start a project with CI

```console
$ tundravm new demo --ci && cd demo
$ uv sync
$ tundravm lock
$ tundravm build --tree-only mkosi
$ uv run pytest
```

`--ci` adds a [GitHub Actions pipeline](release.md#the-image-pipeline-new-writes). Commit `uv.lock`, `build/tundravm.lock`, and `mkosi/` together so tests and reviewers can diff the generated OS tree.

### Update a locked input

```console
$ tundravm lock --update tdxs
$ tundravm build --tree-only mkosi
$ tundravm check --tree mkosi
```

`--update NAME` re-resolves one input (`--update` alone refreshes all of them). Always regenerate `mkosi/` afterward so `check --tree` stays clean.

### Add a profile

Add a `Profile` to `Image(profiles=...)` (see [stage 6](guide.md#6-operating-it)) and build it with `tundravm build --profile staging`:

- `add=[...]` appends packages, files, services, or components.
- `changes=[...]` edits or removes existing declarations (`svc.edit(...)`, `svc.remove()`).
- `production=False` marks builds as development builds.

### Build a hardened custom kernel

<!-- fragment -->
```python
kernel = Kernel.build(
    base=DebianConfig("6.12.113-1"),
    fragments=[KernelFragment({"CONFIG_XFS_FS": "y"}, reason="data disk uses XFS")],
)
```

Pass `kernel=kernel` to `Image(...)`. First compilation takes ~30 minutes; tundravm's hardening merges first, and your fragments override it. See [The kernel](manual.md#the-kernel).

### Build from a private repo

<!-- fragment -->
```python
app = GoBinary(Git("https://github.com/acme/app", "v1.4.0", auth="GITHUB_TOKEN"))
```

`auth=` names a host environment variable holding the token. `lock` and `build` pass it as an HTTP header and never write it to disk or into the image. See [Sources and toolchains](manual.md#sources-and-toolchains) for non-GitHub hosts.

### Build, reproduce, and sign for production

```console
$ tundravm build --target gcp --reproduce --sign ~/.ssh/release-key
$ tundravm verify latest --require-signature --allowed-signers allowed_signers
```

- `--reproduce` runs a second build in a fresh workspace and verifies byte-for-byte equality.
- `--sign` signs `manifest.json` with an SSH key; `verify` checks it offline anywhere.

### Convert an existing mkosi tree or systemd units

```console
$ tundravm convert ./old-tree --from mkosi
$ tundravm convert ./units --from systemd > image.py
```

Emits a starter `image.py` plus a line-by-line report showing what was `kept`, `mapped`, `defaulted`, or `refused`.

### Clean disk space

```console
$ tundravm clean --dry-run
$ tundravm clean --workspaces
```

Removes stopped local instances and older builds while keeping the latest production and development builds. Running QEMU instances are never removed.

## Services, networking & containers

### Run an isolated container

<!-- fragment -->
```python
from tundravm.components import Container
from tundravm.ports import TCP

web = Container(
    "web",
    ["/usr/bin/busybox", "httpd", "-f", "-p", "8081"],
    packages=["busybox"],
    expose=[TCP(8081)],
)
```

Add `web` to `components=[...]`. Its read-only Debian root is built from the same pinned snapshot and shipped inside the measured payload. Outbound traffic stays denied unless `egress=` allows it.

### Open a timed maintenance window

```python
from tundravm.components import Mode, Network
from tundravm.ports import TCP

network = Network(
    modes={"production": Mode(), "maintenance": Mode(ingress=[TCP(22)], lasts="30m")}
)
```

Pass `network=network` to `Image(...)`. After attesting, switch modes on demand:

```console
$ tundravm run switch demo-1 maintenance
$ tundravm ssh demo-1 --login root
$ tundravm run switch demo-1 production
```

On clouds, use `deploy switch`. Every switch is extended into RTMR3 (requires [Linux 6.16+](trust.md#platform-limits) on TDX) and reverts automatically after `lasts=`.

## Secrets, SSH & observability

### Add a restricted SSH login CLI

<!-- fragment -->
```python
from tundravm import Command, Login

operator = Login(
    "tenant",
    owner=True,
    commands={
        "logs": Command.tail("/var/log/app.log", help="stream app logs"),
        "reboot": Command.reboot(),
        "shell": Command.shell(),
    },
)
```

Pass `ssh=operator` to `Image(...)`, then invoke commands over SSH:

```console
$ tundravm ssh attested-node-1 logs --lines 500 --follow
```

tundravm runs Dropbear (`dropbear-bin`) with the shared static `logincli` binary as the login's forced command over a measured JSON manifest—no shell in production, privileged commands executed via `ops-exec` over `/run/tundravm/ops.sock` (no `sudo`), and `dev=True` commands excluded from production manifests.

### Export only boolean health metrics

<!-- fragment -->
```python
from tundravm.components import HostMetrics, PrometheusRemoteWrite, RecordingRule
from tundravm.secrets import Secret

metrics = PrometheusRemoteWrite(
    url="https://metrics.example/api/v1/write",
    credential=Secret("metrics-token"),
    rules=[
        RecordingRule("box:disk_free_over_10_percent", data.metrics.used_ratio.under(0.9)),
        RecordingRule("box:disk_free_over_128gb", data.metrics.available.over("128Gi")),
        RecordingRule("box:network_is_up", HostMetrics.network_up()),
        RecordingRule("box:container_alive", f"max({box.metrics.active})"),
    ],
)
```

Rules evaluate inside the guest; only the recorded series and `tundravm_image_digest` leave. Mark helper rules `export=False` to keep them internal.

### Rotate log files

```python
from tundravm import Image, Logrotate

image = Image(
    "demo",
    components=[Logrotate("app-logs", "/var/log/app/*.log", maxsize="100M", rotate=5)],
)
```

`Logrotate` ships `logrotate`, `/etc/tundravm/<name>.conf`, and a hardened timer unit with scoped `ReadWritePaths=`.

## Running, deploying & operations

### Run and inspect locally

```console
$ tundravm run --mode simulated --dev --probe
$ tundravm run list
$ tundravm run status
$ tundravm run stop
```

`run` boots a snapshot of `qemu.raw` with ports forwarded to `127.0.0.1`. When only one local instance is active, `status`, `logs`, `stop`, `ssh`, and `attest` select it automatically.

### Deploy to GCP or Azure

```console
$ tundravm deploy gcp --build build/attested-node/production/<id> --volume data=create:100GiB
$ tundravm deploy list
$ tundravm deploy status
```

Use `--plan` to dry-run cloud API calls. Each declared `Volume` needs a `--volume` flag. See [Recovery](trust.md#recovery) for upgrades and rollbacks.

### Attest an instance

```console
$ tundravm attest attested-node-1 --policy policies/attested-node-gcp.json
```

Verifies a fresh quote against the policy (your approved copy of `measurements.json`), pins the guest's SSH host keys in `known_hosts`, and uploads your operator SSH key. Add `--tls PORT` to verify an `AttestedTLS` certificate.

### Deliver secrets and volume keys

```console
$ tundravm secrets deliver attested-node-1 --policy policies/attested-node-gcp.json data-key=@data-key logs-client=@logs-client.pem
```

Each `secrets deliver` establishes a fresh attested TLS session and writes secrets only to tmpfs (including LUKS2 volume key secrets, which open the volume once delivered). Omit `--policy` after `attest` to reuse the policy from the last passing attestation. Production TDX instances release secrets only on a `trusted` verdict.

### Rotate the operator key

```console
$ tundravm secrets rotate attested-node-1 --identity ~/.ssh/new-operator
```

With an operator-pushed encrypted volume (`Volume.encrypted(..., key=Secret(...))`), the first signed write pins the owner's SSH key in the volume header. `rotate` transfers ownership to a new key signed by the current owner.
