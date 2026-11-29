# Trust, limits and recovery

What a tundravm image defends against, where those guarantees stop, and how to recover when a VM fails.

> **Current TDX status:** No live Intel TDX hardware quote runs in CI yet. Offline measurement replay, simulated attestation, dm-verity boot, and fail-closed production boot are proven in CI; live TDX quote verification is implemented and unit-tested, awaiting hardware CI.

## Threat model

The adversary is the host operator or cloud provider, controlling the hypervisor, host kernel, disks, and network. Intel TDX isolates guest memory and CPU state; every other layer ensures you only release secrets to an approved image and limits blast radius if a service is compromised.

| Mechanism | Protects against | Does not protect against | Status |
|---|---|---|---|
| **Intel TDX** | Host reading or modifying guest memory/registers | Side channels beyond `mitigations=auto,nosmt`, DoS, broken TDX module/firmware | Implemented (`run --mode tdx`, cloud TDX) |
| **Measured UKI** | Host tampering with kernel, initrd, or cmdline (measured into RTMR1–2) | Approving the wrong policy | Implemented (offline replay) |
| **dm-verity root** | Root partition tampering at rest (root hash on measured cmdline) | Runtime writes (volatile overlay) or persistent volume data | Proven in CI |
| **Firewall** | Unexposed inbound traffic; outbound traffic outside declared per-user rules | Traffic allowed by whole-image/mode `egress=` or `Open()`, plaintext exposed ports | Implemented (rules asserted) |
| **Service sandboxes** | Compromised service accessing other services or host resources | Kernel exploits; the service's own data and secrets | Implemented (presets asserted) |
| **LUKS2 volumes** | Host reading persistent data at rest | Disk rollback, deletion, or releasing a key to the wrong TD | Implemented (attested unlock) |
| **Systemd credentials** | Secrets leaking into images, trees, manifests, logs, or argv | A compromised service reading its own secret | Implemented |
| **Metrics keep-list** | Exfiltrating unapproved Prometheus series (local `:9090` API locked) | Journal contents (shipped whole when `JournalExport` is enabled) | Implemented (probed in CI) |
| **NTS + DoT** | Host skewing the clock or forging DNS lookups | Host blocking time/DNS traffic (exporters wait for `time-sync.target`) | Implemented |
| **Fail-closed gate** | Production services starting without TDX hardware | A host running an unapproved TD (caught by the verifier) | Proven in CI |

### Fail-closed execution gate

Every image includes `tdx-evidence.service`, which checks for the `tdx_guest` CPU flag and `/dev/tdx_guest` (or configfs-tsm) and writes `/run/tundravm/mode`. Every declared `Service` and `tdxs.service` requires it:

- **Production profiles** fail closed without TDX (`tdx-evidence: refused: no TDX quote path`) and start no gated services. Only the real quote issuer is shipped.
- **Development profiles** (`dev=`, `Profile(production=False)`) fall back to `simulated` mode and start services using the simulator issuer, plus the in-guest [boot probe](manual.md#the-boot-probe) (never included in production).

### What the quote covers

`tundravm build` writes `measurements.json` with predicted registers and a `tundravm.policy/2` template per target and boot path (`uki` vs `disk`):

| Target | Predicted at build time | Approved by operator |
|---|---|---|
| `qemu` | RTMR1, RTMR2 (including GPT event on `disk`) | MRTD, RTMR0 (host TDVF / ACPI / memory layout via `platform_approval`) |
| `gcp` | MRTD, RTMR0 (from Google's published firmware table), RTMR1, RTMR2 | Nothing |
| `azure` | vTPM PCR4, PCR9, PCR11 (UKI measured into vTPM) | MRTD, RTMR0 (Azure OpenHCL paravisor via `platform_approval`) |

RTMR3 records firewall mode switches (`tundravm:mode:<name>:<seconds>`). Keep predictions (`measurements.json`), observations (`attest --output`), and approved policies (`policies/`) as separate files.

### What `build` prints

| Output | Meaning | Source |
|---|---|---|
| Artifact sizes/sha256s, source pins, toolchains, UKI Authenticode SHA-384 | Reproducible build facts (`verify` recomputes them) | `manifest.json` |
| Checkout/deps status, phase timings | Host build observations (not part of build identity) | `observations.json` |
| MRTD and RTMR0–2 rows | Offline register predictions | `measurements.json` |

The Authenticode digest identifies the UKI in the RTMR1 event log but is not itself a register value.

### What first contact proves

The [control plane](manual.md#the-control-plane) endpoint (`:8745`) generates an ephemeral TLS key in memory and serves a quote whose `report_data` is `sha512(purpose ‖ nonce ‖ TLS key ‖ SSH host keys ‖ instance public key ‖ AttestedTLS certificate keys)` (big-endian uint32 length-prefixed; DER SPKI keys).

`tundravm attest` sends a fresh nonce and refuses evidence with a mismatched nonce (replay), mismatched session TLS key (relay), or missing root `endpoint` tag from `tdxs`. On success it pins the bound SSH host keys in `known_hosts` (which flashbox's TLS 1.3 input proxy also reuses safely thanks to TLS 1.3 context separation).

On Azure the TDX quote measures the OpenHCL paravisor and its `report_data` is the hash of the paravisor's runtime data, which carries the vTPM's attestation key (`HCLAkPub`). `attest` verifies that binding, then a fresh vTPM quote signed by that key: its `extraData` is the same nonce binding and its PCR digest covers PCR4, PCR9 and PCR11, which the policy's `vtpm_pcrs` predicts. The paravisor's MRTD and RTMR0 still need `platform_approval`.

- **Delivery**: `secrets deliver` establishes a fresh attested session, accepts each secret (including LUKS2 volume key secrets) once per boot, and rejects names not bound by the active profile.
- **Volume owner**: With an operator-pushed encrypted volume (`Volume.encrypted(..., key=Secret(...))`), the owner signs writes over the quote binding; the first signed write pins that SSH key in the LUKS2 header (plaintext) and an encrypted copy inside the volume. On TDX, SSH keys are accepted only after delivering the volume key confirms the encrypted copy, so deliver the volume key first and attest again.
- **Restricted logins**: Host SSH runs `dropbear-bin` with `NoNewPrivileges=yes` and `RestrictSUIDSGID=yes`. `Login` accounts execute only the static `logincli` binary over their measured JSON manifest (`/etc/tundravm/cli/<name>.json`, `restrict,command="..."` keys in production), and privileged commands cross the peer-authenticated (`SO_PEERCRED`) `ops-exec` Unix socket over a bounded binary wire protocol (zero untrusted JSON parsing as root) with server-side parameter validation, firewall-mode enforcement, per-UID concurrency limits, and process-group cleanup—no `openssh-server`, no setuid `sudo`, and never a shell.
- **`AttestedTLS`**: `attest --tls PORT` and `tools/cmd/attested-client` pin the listener's TLS key to the verified quote.

## Platform limits

| Platform | Works | Limitations |
|---|---|---|
| **Local QEMU (`simulated`)** | Boots `qemu.raw` via OVMF (KVM or TCG), runs dev services & probe | No TDX; evidence is `simulated`; production builds fail closed |
| **Local TDX (`tdx`)** | Boots TDVF with `tdx-guest` | MRTD and RTMR0 require host `platform_approval` |
| **GCP** | `deploy`, `tundravm-NAME` disks, `upgrade`/`rollback`, full predictions | Tested against fake `gcloud`; does not create cloud firewall rules |
| **Azure** | `deploy`, LUN-mapped data disks, OpenHCL + vTPM (`PCR4`/`9`/`11`) attestation verification | Tested against fake `az` and mock vTPM; no `upgrade`; paravisor MRTD/RTMR0 require `platform_approval` |
| **Apple Silicon** | Builds identical bytes in x86-64 Lima guest | Slower under QEMU TCG emulation |

Additional limits across all platforms:

- **Simulated secrets**: Never deliver production secrets to a simulated instance—tundravm cannot distinguish test values from real ones.
- **Volumes**: No built-in snapshots, backups, rollback detection, or resize. Local QEMU instances get fresh 16 GiB sparse disks per instance.
- **`TpmSeal`**: `Secret(..., source=TpmSeal(...))` currently seals to vTPM NV without PCR binding (`recovery="none"`, lost vTPM state means lost data). For hardware-attested unattended release, use `Secret(..., source=AttestedPull(...))`.
- **Firewall modes on TDX**: Extending RTMR3 requires Linux 6.16+; Debian trixie's default 6.12 kernel refuses TDX switches (use `Kernel.build` with 6.16+).
- **Fetched Go toolchains**: On Linux x86-64 hosts without Go 1.21+, tundravm downloads the `go.mod` toolchain and verifies it against `sum.golang.org`'s signed transparency log (rejecting split-view forks).

## Recovery

Recovery always means **replacement, never in-place repair**: launch a fresh VM from an approved build and move persistent `Volume` disks to it.

### Upgrade and rollback

On GCP, `deploy upgrade INSTANCE --build NEW --policy FILE [NAME=@FILE...]`:

1. Launches candidate VM from `NEW` without volumes.
2. Attests the candidate and delivers its secrets.
3. Stops the old instance (draining and fencing it).
4. Moves all persistent volumes from old to candidate.
5. Delivers volume key secrets to open encrypted volumes and waits for application readiness.

If attestation fails in step 2, the old VM stays untouched. `deploy rollback INSTANCE` runs the same sequence back to the previous build. Always review `tundravm show --diff OLD NEW` and commit the approved policy beforehand.

### Replacing a lost instance

Stop the dead/old VM first so two VMs never attach the same disk, then redeploy with `existing:<disk>`:

```console
$ tundravm deploy gcp --build build/attested-node/production/<id> --volume data=existing:<disk>
$ tundravm attest attested-node-2 --policy policies/attested-node-gcp.json
$ tundravm secrets deliver attested-node-2 --policy policies/attested-node-gcp.json data-key=@data-key logs-client=@logs-client.pem
```

### When opening a volume fails

**Never reformat the disk.** A failed key leaves the volume closed and dependent services stopped:

1. Inspect console logs (`tundravm deploy logs INSTANCE` or `run logs`) for `runtime-init-keys` / `runtime-init-disks`.
2. Re-run `tundravm attest INSTANCE --policy FILE` to confirm you deployed the intended build.
3. Reboot the VM and retry `tundravm secrets deliver INSTANCE KEY=@FILE` (each secret is accepted once per boot).
4. Verify no other VM still holds the disk, then reattach with `--volume NAME=existing:ID`.
5. If a `TpmSeal` key's vTPM state is lost, restore from your own backup onto a fresh volume.
