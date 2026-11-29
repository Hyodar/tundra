# Manual

Reference guide for tundravm's image model, build pipeline, and runtime contracts. For step-by-step walkthroughs see the [Guide](guide.md); for copy-paste snippets see the [Cookbook](howto.md); for every CLI flag, Python signature, and lint code see [CLI](reference/cli.md), [API](reference/api.md), and [Lint](reference/lint.md).

**Contents:** [Support status](#support-status) · [Project layout](#project-layout) · [The image](#the-image) · [Services](#services) · [Components, logins & containers](#components) · [Profiles](#profiles) · [Volumes, secrets & ingress](#volumes-secrets-and-ingress) · [Networking & observability](#network-and-observability) · [Sources & lockfile](#sources-and-toolchains) · [Builds & mkosi tree](#build) · [Run & boot probe](#run) · [Deploy & attest](#deploy-and-attest) · [When something fails](#when-something-fails)

## Support status

| Area | Current status |
|---|---|
| Reproducible mkosi tree, UKI (`payload.efi`), `qemu.raw`, `azure.vhd`, `gcp.tar.gz` | Tested in CI (initramfs and dm-verity roots; byte-reproducible builds) |
| Local simulation (`run --mode simulated --probe`, `dev`) | Tested in CI (boot probe, HTTP serving, fail-closed production boot) |
| Custom kernel (`Kernel.build`) | Built and booted in weekly CI |
| Attested endpoint, secret delivery, volume unlock | Push (`attested-endpoint`) and pull (`secret-fetch` for TDX/KBS/Vault/GCP/Azure/AWS) tested offline |
| Live Intel TDX hardware quotes, Azure OpenHCL + vTPM verification & raw-disk measurement verification | Implemented; not yet exercised against live TDX or Azure hardware in CI |
| Cloud deploys (`deploy gcp`, `deploy azure`) | Tested against fake `gcloud`/`az` CLIs |

## Project layout

`tundravm new NAME` creates a minimal project (`-` becomes `_` in Python filenames):

- `NAME.py` — the `Image` file.
- `tests/test_NAME.py` — offline lint, compile, and committed-tree tests.
- `pyproject.toml` — tundravm dependency and `[tool.tundravm]` defaults.
- `.gitignore` — ignores `/.tundravm/` and `/build/*`, keeping `build/tundravm.lock`.
- `.github/workflows/image.yml` (with `--ci`) — build, verify, and release workflow ([details](release.md#the-image-pipeline-new-writes)).

### Configuration & backends

Settings resolve in order: **CLI flag → environment variable → `[tool.tundravm]` in nearest `pyproject.toml` → default**.

| Key | Env var | Default |
|---|---|---|
| `image` | `TUNDRAVM_IMAGE` | none (pass `IMAGE` or set in `pyproject.toml`) |
| `build` | `TUNDRAVM_BUILD` | `build` |
| `backend` | `TUNDRAVM_BACKEND` | `local` on Linux x86-64, `lima` on macOS / non-x86-64 |

The `local` backend runs pinned mkosi 27.1 in-process using Debian's archive keyring (`debian-archive-keyring`) and unprivileged user namespaces (or `sudo`). `lima` runs the same x86-64 Debian mkosi guest under Lima. Run `tundravm doctor --for build` to check prerequisites.

## The image

An `Image` is a frozen dataclass with typed slots. Everything confidential VMs always need is implied by default.

### What is implied

| Built in by default | Override / escape hatch |
|---|---|
| Pinned Debian trixie snapshot | `base=Debian("trixie", snapshot="...")` |
| Measured UKI with curated boot/cloud modules | `kernel=Kernel.default(modules=[...])` or `Kernel.build(...)` |
| `TeeBase`: NTS time, volatile journal, sysctl hardening, strict DoT DNS, CPU mitigations, masked timers/getty | Pass `TeeBase(...)` in `components=`, or edit via `Profile` |
| `Network`: DHCP on `en*`/`eth*`, Cloudflare DoT resolvers | `network=Network(dhcp=False, static=StaticAddress(...))` |
| `Firewall`: default-deny inbound (except `expose=`, ingress, control plane) and default-deny outbound (except declared egress) | `expose=`, `Network(egress=Egress(...))`, or `Network(egress=Open())` |
| Dedicated system user, `static` sandbox, `Restart=on-failure` per service | `Service(user=, hardening=, unit=DropIn(...))` |
| `Tdxs` evidence service on `/var/tdxs.sock` | `components=[Tdxs(source=Git(...))]` |
| `tdx-evidence.service` gate: production fails closed without TDX; dev falls back to simulated | Non-production profiles (`dev=`, `Profile(production=False)`) |
| Cloud provisioning glue for every target in `targets=`, ACPI orderly poweroff, `qemu.raw` output | `targets=("qemu", "azure", "gcp")` |

### Image slots

| Slot | Accepts |
|---|---|
| `base` | `Debian(release, snapshot=, efi_stub=, repositories=[AptRepository(...)])` |
| `packages` | Package names or `Package(name, backports=True)` (runtime only) |
| `files` | `File.text(...)`, `File.copy(...)`, `Tree(...)`, or a `Build` (paths relative to the image file) |
| `sysctl` | `{"vm.max_map_count": 2097152}` (refuses keys owned by `TeeBase`) |
| `services` | `Service` declarations |
| `components` | `Component` instances (replaces implied baseline components of the same type) |
| `ingress` | `AttestedTLS` or `TLS` |
| `network` | `Network(dhcp=, static=, egress=, modes=, interfaces=, dns=)` |
| `users`, `groups` | Extra accounts/groups shared across services |
| `kernel` | `Kernel.default(...)` or `Kernel.build(...)` |
| `rootfs` | `RootFS.initramfs()` (default, 256 MiB UKI cap) or `RootFS.verity()` (erofs + dm-verity, 128 MiB UKI cap) |
| `observability` | `Observability(logs=JournalExport(...), metrics=PrometheusRemoteWrite(...), proxy=...)` |
| `targets` | Subset of `("qemu", "azure", "gcp")`; `qemu` is always built |
| `dev` | `DevAccess(ssh_keys=, password=)` — creates the non-production `dev` profile |
| `profiles` | `{"staging": Profile(...)}` |
| `mkosi` | `Mkosi(settings={...}, scripts=[...])` escape hatch (refuses settings owned by typed slots) |

Extra apt repos (`AptRepository`) require a keyring and are dated by snapshot (for `snapshot.debian.org`) or pinned by `InRelease` `sha256` in the lockfile.

### The kernel

`Kernel.default()` uses Debian's `linux-image-amd64` with a minimal curated module set. Both `Kernel.default` and `Kernel.build` accept `cmdline=[...]` (appended after `TeeBase`'s `mitigations=auto,nosmt spec_store_bypass_disable=on`; disabling mitigations or overriding `root=`/`console=` is refused).

`Kernel.build(base=DebianConfig("6.12.113-1"))` compiles a monolithic kernel with every target driver built in. Config merges in order:

1. Tundra hardening (disables `io_uring`, `userfaultfd`, `kexec`, KSM, unprivileged BPF, 32-bit syscalls, debug info; enables lockdown, zeroed memory, stack canaries).
2. Your `fragments=` (`KernelFragment` / `.config` files).
3. Each component's `kernel()` fragments.
4. `RootFS.verity()`, `Container` (`loop` + `erofs`), and GCP ACPI patches.

The build verifies every requested option survives `olddefconfig`. Setting `hardening=False` is an error in production (`kernel-unhardened`).

## Services

`Service(name, argv, ...)` runs one program under a dedicated system user with `Type=exec`, `Restart=on-failure`, and the `static` sandbox. `argv` is always a word list (never parsed by a shell): strings, ints, `Endpoint`s, `Secret`/`GeneratedKey`/`InstanceKey` (or `.arg("--flag=")`), `state.file("file")`, `port.address`, or a leading `GoBinary`/`CargoBinary`.

Key options:

- `requires=[other.ready]` — `Requires=` + `After=` on a proven readiness unit (an `Endpoint` in `argv` or `environment=` implies this automatically; `task.output(path)` adds `ConditionPathExists=`).
- `readiness=` — `Notify()`, `TcpProbe(port, timeout=)`, or `HttpProbe(url, timeout=)` (installs `curl`).
- `expose=[TCP(8080)]` — opens the port in the firewall (prefer `ingress=` with loopback `app.endpoint(8080)` for TLS).
- `egress=Egress(...)` — per-service outbound rules matched by its user (`meta skuid`).
- `state=` / `logs=` — persistent `volume.directory("app")` or volatile systemd directory name.
- `credentials=` / `environment=` — binds `Secret`, `GeneratedKey`, or `InstanceKey()` via `LoadCredential=` (prefer passing secrets or `secret.arg("--flag=")` directly in `argv` to auto-bind).
- `hardening=` — sandbox preset (`"static"`, `"jit"`, `"node"`, `"python"`, `"dotnet"`, `"relaxed"`) or `Hardening.preset("static", capabilities=[...], devices=[...])`.
- `timer=` / `socket=` — `Every("15m")` / `Calendar("daily")` oneshot schedule, or `Listen(8080)` socket activation.
- `quotes=True` — joins group `tdx` and requires `EVIDENCE` (refused as `root` or `endpoint`).
- `resources=` / `shutdown=` / `unit=DropIn(...)` — cgroup caps, stop signals/timeouts, or raw systemd drop-in escape hatch.

`Service.packaged("name")` wraps a unit shipped by a Debian package under your chosen `hardening=` preset.

## Components

A `Component` subclass is a frozen keyword-only dataclass that yields declarations from `compose()`, exports typed handles (`Endpoint`, `ServiceReady`, `ServiceRef`, `@cached_property`), declares its own `outbound()` egress, `kernel()` fragments, and `check(resolved)` lint rules (`rules`).

Import everything for everyday image authoring from top-level `tundravm`, or from the topic namespaces (`tundravm.components`, `tundravm.ports`, `tundravm.storage`, `tundravm.secrets`, `tundravm.sources`, `tundravm.systemd`):

| Component | Purpose |
|---|---|
| `TeeBase`, `Tdxs` | Implied TEE baseline and `tdxs` evidence service (`Tdxs.from_policy(...)` validates peers) |
| `Network` | Implied networking, inbound `allow=`, default-deny `egress=`, and switchable `modes=` (`network.commands.status`/`.switch`) |
| `SshAccess`, `DevAccess` | Key-only SSH / restricted `Login` CLIs (`Image(ssh=Login(...))`), and `dev` profile debug access (`DevAccess`) |
| `Container` | Isolated sub-root Debian container with optional veth, binds, credentials, and `ContainerSsh` |
| `Observability` | Authenticated `JournalExport` and `PrometheusRemoteWrite` (with keep-list / recording rules) |

### Restricted SSH logins

`Image(..., ssh=Login("tenant", owner=True, commands={...}))` runs Dropbear (`dropbear-bin`, `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`) and creates a non-root account with no shell, no forwarding, and the shared static Go dispatcher (`/usr/libexec/tundravm/logincli`) reading the login's measured manifest (`/etc/tundravm/cli/<name>.json`):

- `Command.tail(path)`, `Command.reboot()`, and `Command.shell()` cover common operations; custom commands take `Command(["/usr/bin/app", CommandParam.int("--n", ...).arg(), ...])` (or `params=` + `{{name}}` templates).
- `sudo=True` runs the command as root via `tundravm-ops.service` (`ops-exec`) over `/run/tundravm/ops.sock` (`SO_PEERCRED`, bounded binary wire protocol) reading the same measured `/etc/tundravm/cli/<name>.json` manifests at startup — eliminating setuid `sudo` and `/etc/sudoers.d` completely (root commands run non-interactively with `/dev/null` stdin and streamed stdout/stderr).
- `modes=["maintenance"]` restricts a command to specific firewall modes (enforced on the privileged `ops-exec` side for root commands too); `dev=True` includes it only in development builds' manifests.
- `shell="/usr/bin/bash"` is the escape hatch (warns `ssh-login-shell` in production, never gets privileged commands).

### Containers

`Container("web", argv, packages=[...], ...)` builds an immutable Debian subimage from the same snapshot and runs it in isolated PID, user, and network namespaces (`ve-<name>` veth when networked):

- `expose=` forwards host ports; `egress=` and `modes=` filter container outbound traffic.
- `requires=[nethermind.rpc]` relays host loopback endpoints into the container at the same address.
- `serves=` + `probe=TcpProbe(...)` exports container ports to the host via `container.endpoint(port)`.
- `binds=[Bind(data.directory("in"), writable=True), logs_dir]` mounts host/volume paths (bare `VolumeDirectory` binds read-only; refuses `/run/tundravm`, `/proc`, `/sys`, `/dev`, `/boot`, and whole system roots).
- `credentials=[...]` binds `Secret`/`GeneratedKey` credentials; `ssh=ContainerSsh(port=10022, owner=True)` runs a per-container sshd whose host key is bound in the TDX quote.

## Profiles

The image itself is the `production` profile. `dev=DevAccess(...)` adds a non-production `dev` profile; `profiles={"staging": Profile(extends=..., add=[...], changes=[...], production=...)}` defines additional profiles.

- Edit or remove declarations by reference: `motd.edit(content=...)`, `component.service("x").remove()`.
- Shared items emit once in `payload/`; per-profile differences emit in `payload/mkosi.profiles/<name>/`.
- `build --profile staging` selects a profile (`--dev` selects `dev`).

## Volumes, secrets and ingress

Volumes and secrets are discovered automatically from whatever references them—no separate top-level slot.

### Volumes

`Volume.encrypted("data", key=Secret("data-key"))` creates a LUKS2 + ext4 volume mounted at `/persistent/<name>`, found by its own label `tvm-<name>` once formatted, else by its attachment `/dev/disk/by-id/*-tundravm-<name>` (on Azure the data disk at the LUN the lockfile pins). It formats only uninitialized disks so a bad key never wipes data. Its `key=` is a normal `Secret` (required, no `refresh=`), so volume keys share the entire secret lifecycle:

- `Volume.encrypted("data", key=Secret("data-key"))` (default `OperatorPush()`) — delivered per boot via `tundravm secrets deliver`; the first signed write pins the owner's SSH key in the volume header.
- `Volume.encrypted("data", key=Secret("data-key", source=TpmSeal(platform=..., pcrs=...)))` — random key generated and sealed to the platform vTPM (`azure`, `gcp`, `swtpm`; PCR policy enforcement is pending).
- `Volume.encrypted("data", key=Secret("data-key", source=AttestedPull(...)))` (or `Vault`, `GcpSecretManager`, `AzureKeyVault`, `AwsSecretsManager`, or a priority list) — pulls the LUKS2 key via `secret-fetch`.
- `Volume.unencrypted("scratch")` — explicit plain ext4 disk without LUKS2 encryption (emits a `volume-unencrypted` warning in production profiles; clean in `dev`).

Bind directories with `data.directory("app")` (or `group=login` / `group=container` / `group="name"` for setgid sharing; `state.file("output.log")` joins paths inside it).

### Secrets

| Type | Source | Guest path |
|---|---|---|
| `Secret("name", source=...)` | Defaults to `OperatorPush()` (`secrets deliver`); also supports `AttestedPull`, `Vault`, `GcpSecretManager`, `AzureKeyVault`, `AwsSecretsManager`, `TpmSeal(platform=..., pcrs=...)` (generated and sealed in vTPM NV, usable by services or encrypted volumes), priority lists (`source=[...]`), and optional `refresh="1h", on_change="reload"\|"restart"` | `/run/tundravm/credentials/<name>` (tmpfs `0600`) |
| `GeneratedKey.<method>("name", ...)` | Generated fresh each boot inside the guest (`.hex`/`.base64`/`.raw` with `bytes=`, `.ed25519`, `.ecdsa(curve=)`, `.rsa(bits=)`) | `/run/tundravm/secrets/<name>` (tmpfs `0600`) |
| `InstanceKey()` | Fresh secp256k1 key pair generated each boot, public key bound in quote | `/run/tundravm/instance-key.pem` (tmpfs `0600`) |

Pass a secret or `secret.arg("--flag=")` directly in `Service` `argv` (or `environment=`, or `credentials=[]`) to render `LoadCredential=` automatically.

### Ingress

- `AttestedTLS(8546, signer.endpoint(8547))` — generates an ephemeral TLS cert at boot whose public key is bound in the TDX quote (`attest --tls 8546` verifies it) and proxies to the loopback upstream.
- `TLS(443, app.endpoint(8080), certificate=Secret("tls-cert"))` — standard HTTPS using a delivered certificate.

### The control plane

Enabled automatically whenever an image has operator-pushed secrets (including operator-pushed volume keys), firewall modes, or `AttestedTLS`: runs `attested-endpoint` on `:8745` (quote-bound TLS) and `sshd` on `:22`. On TDX, SSH keys are accepted only from the confirmed volume owner after the encrypted volume opens.

## Network and observability

### Egress & firewall modes

Outbound traffic is **default-deny** in every image:

- Baseline (`TeeBase` NTS time, `Network` DoT resolvers) and each component's `outbound()` are allowed for their owning users only (`meta skuid`).
- `Service(egress=Egress(...))` opens destinations for that service's user only; `Egress(metadata=True)` is required to reach cloud metadata servers.
- `Network(egress=Egress(...))` opens whole-image rules; `Network(egress=Open())` disables outbound filtering (`egress-unfiltered` warning in production).
- Named hosts (`"logs.example:443"`) resolve periodically over DNS-over-TLS (`egress-resolve`); `Host("api.example", "203.0.113.7", port=443)` pins static IPs into `/etc/hosts` and nftables; `Egress(deny=[...])` drops ahead of accepts; `a | b` combines egress sets.
- `Network(modes={"production": Mode(), "maintenance": Mode(ingress=[TCP(22)], lasts="30m")})` enables runtime firewall mode switches extended into RTMR3 (`network.commands.status` and `.switch`). On TDX, RTMR3 extension requires Linux 6.16+.

### Observability

`Observability(logs=JournalExport(...), metrics=PrometheusRemoteWrite(...), proxy=...)` (or a bare `PrometheusRemoteWrite`/`JournalExport` on `Image(observability=...)`) ships logs and Prometheus metrics over authenticated TLS (falling back to in-guest loopback sinks in development profiles or when `url=` is omitted).

- **Keep-list**: only `export=` presets/series, `RecordingRule` outputs (with `export=True`), and `tundravm_*` image identity series leave the guest. With `rules=`, Prometheus runs in server mode with its local `:9090` API locked behind an uncrackable random basic-auth hash.
- **Selectors**: write rules using `service.metrics`, `container.metrics`, `volume.metrics` (`.over("128Gi")`, `.under(0.9)`, `.avg_over(...)`, `.and_(...)`), `rule.selector`, and `HostMetrics` (`HostMetrics.cpus`, `HostMetrics.network_up()`). Rules are checked with `promtool` at build time.
- **Proxies & AWS**: `proxy="IP:PORT"`, `Proxy.tls(addr, port, name=...)`, `Proxy.passthrough(addr, port)`, and `credential=SigV4("us-east-2", Secret("metrics-aws"))`.

## Sources and toolchains

`GoBinary`, `CargoBinary`, and `Build` (`tundravm.sources`) compile from `Local("dir")`, `Git(url, ref, auth=...)`, or `Http(url, sha256=, auth=...)`. All checkouts and dependency prefetches happen on the host inside `build/<image>/.work/` so the mkosi build runs completely offline.

- **Go**: reads `go.mod`, builds with `-trimpath -buildvcs=false CGO_ENABLED=0`; fetches the exact Go toolchain verified against `sum.golang.org` if host `go` (< 1.21) is absent.
- **Cargo**: reads `rust-toolchain.toml` via `rustup`, builds with `cargo auditable build --frozen` for SBOM crate extraction.
- **Dotnet**: resolves `global.json` SDK and pins its tarball sha512 in the lockfile.
- **Private auth**: `auth="GITHUB_TOKEN"` (GitHub), `"GITLAB_TOKEN"` (GitLab), or `("ENV_VAR", "basic:USER")` / `"TOKEN"` (bearer).

### The lock

`tundravm lock` writes `build/tundravm.lock` pinning image digests, source commits/hashes, apt repo `InRelease` hashes, and toolchain versions. Commit it.

- Production builds refuse missing (`lock-missing`) or stale locks; dev builds auto-update `Local` pins.
- `tundravm lock --check` verifies offline without network access; `tundravm lock --update [NAME]` refreshes pins.
- An `azure` image's lock also pins each volume's LUN (`volumes`): a new volume takes the lowest free one, an existing one keeps its disk's slot however the image reorders them, and `lock --check` reports a volume the lock does not place.

## Testing a project

`tundravm.testing` compiles profiles in memory in milliseconds without running mkosi:

```python
from tundravm import Image
from tundravm.testing import assert_clean, plan

image = Image("node")


def test_lints_clean() -> None:
    assert_clean(plan(image))


def test_egress_is_filtered() -> None:
    nftables = plan(image).file("/etc/nftables.conf").content.decode()
    assert "hook output priority filter; policy drop" in nftables
```

## Build

`tundravm build` compiles an immutable, read-only directory under `build/<image>/{production,development}/<id>/` (`latest-production` and `latest-development` symlinks point to the newest builds):

- Artifacts: `payload.efi` (UKI), `qemu.raw`, optional `azure.vhd` / `gcp.tar.gz` / verity partitions.
- Provenance: `manifest.json` (canonical JSON; `<id>` is its digest), optional `manifest.sig` (`--sign`), `measurements.json`, `sbom.spdx.json`, `packages.json`, `inputs/`, `tree/`, `observations.json`.
- `tundravm build --tree-only mkosi` exports the standalone mkosi 27.1 project without compiling images.
- `tundravm verify BUILD` checks every file against `manifest.json` offline (`--rebuild` verifies reproducibility; `--require-signature --allowed-signers FILE` checks SSH signatures).
- `tundravm clean [--dry-run] [--workspaces] [--cache]` reclaims disk space from stopped instances, older builds, and caches.

See [What `build` prints](trust.md#what-build-prints) for reading build reports and measurement tables.

## Run

- `tundravm dev` — incremental `build --dev` + `run --mode simulated --probe` + live console (Ctrl-C stops QEMU).
- `tundravm run --mode simulated|tdx` — boots a snapshot of `qemu.raw` with ports forwarded to `127.0.0.1` and tracks the instance under `.tundravm/instances/<image>-<n>/`. Production builds fail closed under `simulated`.
- `tundravm run list|status|logs|stop|mode|switch|probe` — manage local instances (`status`, `logs`, `stop`, `mode`, `probe`, `ssh`, and `attest` auto-select when one instance is active).

### The boot probe

Development builds run `tundravm-probe.service` at boot (`tundravm dev` / `run --probe`) checking `mode`, `cmdline`, `root`/`rootfs:`, `time:nts`, `dns`, `service:`/`socket:`/`timer:`, `port:`, `volume:`, `egress:`, `observability:`, `hardening:`, `kernel:`, `host-keys`, `login:`/`menu:`/`ssh:root`, `container:`/`container-ssh:`, `mode:firewall`, `key:instance`, `owner:`, `endpoint:`, and `attested-tls:`. Rows blocked on locked volumes re-run automatically after `secrets deliver` delivers the volume key.

## Deploy and attest

`tundravm deploy gcp|azure --build BUILD [--volume NAME=create:SIZE|existing:ID] [--plan]` publishes the disk and starts a TDX VM using `[tool.tundravm.gcp]` or `[tool.tundravm.azure]` settings (see [CLI reference](reference/cli.md#tundravm-deploy)). Manage with `deploy list|status|logs|mode|switch|upgrade|rollback`.

`tundravm attest [INSTANCE] --policy FILE [--validator ENDPOINT] [--tls PORT]` verifies a fresh nonce-bound quote covering the TLS session key, SSH host keys, instance public key, and `AttestedTLS` keys:

| Verdict | Meaning |
|---|---|
| `trusted` | `--validator` verified the TDX quote signature, nonce binding, `DEBUG=0`, and MRTD + RTMR0–2 |
| `partial` | Nothing mismatched, but at least one register had no approved value |
| `measurements-match` | Registers matched policy; quote signature not checked (no `--validator`) |
| `measurements-mismatch` | Register or nonce mismatch |
| `simulated` | Dev simulator issuer (published key; never accepted for production) |
| `untrusted` | Validator rejected quote, validated registers mismatched, or production TD has `DEBUG` enabled |

### Delivering secrets

`secrets deliver` re-attests on a fresh TLS session before writing values (both service credentials and LUKS2 volume keys) once per boot:

| Instance | Releases on |
|---|---|
| Production build on TDX | `trusted` only (`DEBUG=0`, non-simulated) |
| Development build on TDX | `trusted` or `measurements-match` |
| Development build, simulated | `simulated` only (never send real secrets) |
| Production build, simulated | Refused (production fails closed without TDX) |

## When something fails

Exit codes: `0` success, `1` failed check (`check`, `lock --check`, `verify`, `attest`, blocked `doctor`), `2` error (`--json` emits one `tundravm.error/1` JSON line; `--traceback` shows Python tracebacks), `130` Ctrl-C, `141` closed pipe.

| Code | Common cause | Next step |
|---|---|---|
| `E_VALIDATION` | Malformed declaration, bad import, unknown profile | Fix the reported line or run `tundravm check` |
| `E_LINT` | `build` blocked on error-level lint findings | Run `tundravm check` and `--explain CODE` |
| `E_LOCKFILE` | Missing (`lock-missing`) or stale lockfile | Run `tundravm lock --check`, then `tundravm lock` |
| `E_SOURCE` | Unreachable source or dirty checkout | Check network/auth or run `tundravm build --clean-cache` |
| `E_POLICY` | `--offline` build needs unfetched source or build network | Build once online, then retry `--offline` |
| `E_BACKEND_EXECUTION` | `mkosi` failed | Inspect the reported log, run `build -v`, check `doctor --for build` |
| `E_STATE` | Missing build, instance, or host tool | Follow the `fix:` hint (`run list`, `build`, `doctor`) |
| `E_ARTIFACT_CHANGED` | Build artifact hash changed on disk | Run `tundravm verify BUILD` to see which file changed |
| `E_REPRODUCIBILITY` | `--reproduce` build bytes differed | Compare `observations.json` and inputs |
| `E_MEASUREMENT` | Artifact cannot be measured as UKI/disk | Rebuild with `tundravm build` |
| `E_ATTESTATION` | Quote, binding, or validator check failed | Check `run logs`, `journalctl -u tundravm-endpoint -u tdxs` |
| `E_DEPLOYMENT` | Missing CLI tool, no TDX host, or refused upgrade | Follow `fix:` hint or run `tundravm doctor` |
