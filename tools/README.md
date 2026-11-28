# tundravm Go tools

Standalone Go module (`github.com/Hyodar/tundra/tools`) holding the runtime binaries built into tundravm images and host-side verification tools. Images build guest binaries from this directory via `tundravm:tools`; nothing in `tools/` is packaged into the Python wheel.

## Guest binaries (`cmd/`)

Built into images as needed and registered in `TOOL_PROGRAMS` (`src/tundravm/_modules/base.py`):

| Binary | Purpose |
| --- | --- |
| `attested-endpoint` | Guest control plane: quote-bound TLS evidence, operator secret delivery, volume unlock, and mode switching. |
| `disk-setup` | LUKS encryption, ext4 formatting, and mounting of persistent volumes. |
| `image-metrics` | Writes image identity and system health metrics for Prometheus node exporter's textfile collector. |
| `key-gen` | Generates and manages random, TPM-sealed, and pipe-delivered keys at boot. |
| `logincli` | Static restricted SSH command dispatcher reading per-login measured manifests at `/etc/tundravm/cli/<user>.json`. |
| `mode-switch` | Transitions firewall modes, extends RTMR3, logs switch events, and loads nftables transactions. |
| `ops-exec` | Privileged Unix-socket executor (`SO_PEERCRED`) for `Command(sudo=True)` enforcing parameter checks and firewall modes as root without `sudo`. |
| `secret-fetch` | Pulls guest secrets and attested volume keys from `AttestedPull`, Vault, and cloud secret managers, with optional refresh. |
| `tdxs` | Local Unix-socket attestation daemon issuing and validating TDX/Azure/GCP/simulator quotes. |

## Host tools (`cmd/`)

Run on the operator or relying-party host, never installed in guest images (`HOST_TOOLS`):

| Binary | Purpose |
| --- | --- |
| `attested-client` | Relying-party verifier for an `AttestedTLS` port: checks TLS certificate binding against a verified quote. |
| `measured-boot` | Pre-calculates UEFI/TPM2 PCR and RTMR digests for a disk image or UKI. |

## Packages (`pkg/`)

- `attestation` — Core quote types, caller binding, and TDX/Azure/GCP/simulator issuers and verifiers.
- `disks` — Device discovery, LUKS setup, ext4 formatting, and mount orchestration (`disk-setup`).
- `endpoint` — Quote-bound HTTPS server, owner registration, secret delivery, and mode API (`attested-endpoint`).
- `exec` — Subprocess wrapper used by `disk-setup` and `key-gen`.
- `keys` — Key config, random/TPM/pipe delivery, and atomic credential writes (`key-gen`).
- `logincli` — Measured JSON manifest loader, arg parser/validator, help formatter, and `ops-exec` Unix-socket client/server (`logincli`, `ops-exec`).
- `measure` — PE Authenticode hashing and PCR4/PCR9/PCR11/RTMR measurement replay (`measured-boot`).
- `modes` — Firewall mode state, event log parsing, and monotonic transition guards (`mode-switch`, `endpoint`).
- `owner` — Owner SSH key verification and quote-bound registration (`endpoint`, `disks`).
- `secretfetch` — Multi-source secret pull adapters (tundravm broker, CoCo KBS, Vault, GCP/Azure/AWS) and refresh loop (`secret-fetch`).
- `tdxs` — Socket transport, peer credential caller stamping, and issuer/validator manager (`tdxs`).
- `tpm` — `tpm2-tools` NV sealing wrapper (`key-gen`).
- `verify` — Relying-party attestation and TLS pinning verification (`attested-client`).

## Testing & building

Run from `tools/` (or with `go -C tools`):

```bash
go vet ./...
go test ./...
go build ./cmd/...
```
