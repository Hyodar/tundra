# Glossary

Quick lookup for tundravm, mkosi, and Intel TDX terms. You don't need to read this upfront—jump back here whenever a term in the [guide](guide.md) or [manual](manual.md) is unfamiliar.

## Foundations

**mkosi.** systemd's OS image builder. tundravm compiles your Python `Image` into a standard `mkosi/` directory that `mkosi` alone can build.

**Intel TDX.** Hardware isolation that runs a VM as a *trust domain* (TD) whose memory the host cannot read or tamper with. The CPU signs a *quote* of what booted so clients can verify the VM before trusting it.

## Authoring

**Image.** A frozen Python `Image(...)` value describing an entire OS: packages, services, components, firewall, storage, and profiles. An *image file* binds one to `image`.

**Implied.** Everything every image gets automatically: pinned Debian trixie, systemd, default-deny firewall, NTS time, DNS-over-TLS, measured UKI, and the `tdxs` evidence service. See [What is implied](manual.md#what-is-implied).

**Component.** A reusable Python class (`Component`) bundling packages, builds, services, egress rules, and lint checks, exposing typed exports like `.rpc` or `.ready`.

**Service.** A program run as a sandboxed systemd unit under its own system user.

**Container.** A program running in its own immutable, measured Debian root image with isolated PID and network namespaces.

**Profile.** A named variation on the base `production` image. `dev=DevAccess(...)` adds a non-production `dev` profile with debugging tools, serial console, and a boot probe.

**Development and production.** Non-production profiles (`dev`, `Profile(production=False)`) produce development builds for local testing; only production builds should hold real secrets.

## Storage, secrets & network

**Volume.** A persistent ext4 disk that survives reboots: either LUKS2-encrypted (`Volume.encrypted("data", key=Secret(...))`, keyed by any `Secret` source — `OperatorPush()`, `TpmSeal(...)`, `AttestedPull(...)`, `Vault`, or cloud secret managers) or explicitly plain (`Volume.unencrypted(...)`).

**Owner.** The single SSH key authorized to sign writes on an image with an operator-pushed encrypted volume (`Volume.encrypted(..., key=Secret(...))`). Pinned in the volume header on first signed write.

**Secret.** A runtime credential never baked into the image. Delivered over attested TLS, pulled from a secret manager, or sealed in a vTPM (`Secret`), or generated fresh on tmpfs at boot (`GeneratedKey`).

**Instance key.** A fresh secp256k1 key pair generated on tmpfs at every boot and bound into the attestation quote.

**Control plane.** The attested endpoint (`:8745`) plus SSH (`:22`). Automatically enabled whenever an image has operator-pushed secrets (including operator-pushed volume keys), firewall modes, or `AttestedTLS`.

**Ingress.** A public TLS listener (`AttestedTLS` or `TLS`) that terminates outside connections and proxies to a loopback service.

**Firewall mode.** A named set of firewall rules (e.g. `production`, `maintenance`). Images boot into `production`; every switch extends RTMR3.

**Keep-list.** The exact Prometheus metric series allowed to leave the VM. Everything else stays inside the guest.

## Build, run & verify

**Lock.** `build/tundravm.lock`: pins the Debian snapshot, all source commits/digests, and toolchain versions. Required for production builds.

**Tree.** The generated `mkosi/` project directory. Commit it so code reviews show OS-level diffs.

**Build directory.** An immutable output directory (`build/<image>/production/<id>/`) containing disk images, `manifest.json`, `measurements.json`, and SBOM.

**Measurements.** Predicted TDX registers (MRTD, RTMR0–2) computed at build time. A *policy* is the approved set of measurements a verifier accepts.

**Security mode.** How an instance runs: `simulated` (local QEMU, no TDX) or `tdx` (real Intel TDX). Production builds *fail closed* without TDX and start no services.

**Boot probe.** An in-guest self-check run only in development builds (`tundravm dev` / `run --probe`) verifying services, ports, egress, and hardening.

**Instance.** One local QEMU or cloud VM launched from a build, tracked under `.tundravm/instances/<image>-<n>/`.

**Attest.** Requesting a fresh quote from an instance, checking it against a policy, and printing a verdict (`trusted` is required for production secrets).
