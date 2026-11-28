# flashbox

Ports Flashbots' `flashbox-l1` searcher sandbox (BoB, commit `09c7576`) to one tundravm `Image`: an L1 Ethereum node (Nethermind + Lighthouse on mainnet) beside an isolated searcher container sharing one operator-unlocked encrypted volume, timed maintenance firewall modes extended into RTMR3, delayed log streaming, and SigV4-signed boolean health metrics.

For a full walkthrough of every component, generated unit, firewall rule, and side-by-side equivalence with Flashbots' `flashbox-l1`, see [`WALKTHROUGH.md`](WALKTHROUGH.md).

## Architecture mapping

| flashbots-images | tundravm ([`image.py`](image.py)) |
|---|---|
| podman, `init-container.sh` | `Searcher(...)` composing `Container("bob", ssh=, expose=, egress=, modes=, binds=)` |
| `init-firewall.sh`, `toggle`, `firewall-config` | `Network(modes={"production": Mode(), "maintenance": Mode(ingress=[searcher.ssh])})` + `network.commands.switch` |
| `searchersh.c`, `99-searcher`, dropbear | `Image(..., ssh=Login("searcher", owner=True, commands={...}))` with `Command.tail`/`.reboot`/`.shell` |
| tdx-init, `persistent-mount.service` | `Volume.encrypted("data", key=Secret("data-key"))` |
| `lighthouse.service`, `lighthouse_logs` | `Lighthouse(disable_quic=, logs=, ...)`, `GeneratedKey.hex("jwt", bytes=32)`, `Searcher(logs_from=[lighthouse.logs])` |
| Container execution client | `Nethermind(expose_p2p=True)` on the host, relayed via `Searcher(rpc=nethermind.rpc)` |
| `recording_rules.yml`, SigV4, 443 proxy | `health_rules(searcher, data)` using `HostMetrics` & `.under()`/`.over()`/`.and_()`, `SigV4`, `Proxy.passthrough(...)` |
| Static hosts in `after-init`, tx-stream `DROP` | `Host(...)` pins & `Egress(deny=)` in [`components/orderflow.py`](components/orderflow.py) |
| `delay-pipe`, `input-only-proxy` | [`channels/`](channels/) Go binaries run as sandboxed `Service`s in `container.group` |
| `config.d/` kernel + BBR | `Kernel.build(..., base=DebianConfig(...))` + `KernelFragment` |

### Key design choices

- **Measured container root**: The container installs declared Debian packages from the pinned snapshot rather than pulling mutable OCI tags at runtime.
- **Mutual TLS 1.3 input channel**: `input-proxy` (`:27018`) reuses the container's quote-bound SSH Ed25519 host key as its TLS 1.3 server identity and pins the operator's key as its client identity.
- **Host execution client**: Nethermind runs on the host so it can share `GeneratedKey.hex("jwt", bytes=32)` with Lighthouse cleanly while exposing only JSON-RPC (`127.0.0.1:8545`) into the container.
- **Built-in defaults**: Attested endpoint (`:8745`), CPU mitigations, DNS-over-TLS, default-deny egress, metadata blocking, cloud glue, and kernel hardening come automatically with `Image`.

### Intentional refusals vs flashbots-images

- Mutable OCI registry tags (`Container` builds from the pinned Debian snapshot).
- Host-clock cooldowns / `stopped` mode (boots into `production`; maintenance windows expire after 30m of monotonic boot time).
- Root SSH logins or port 22 inside a mode (`searcher` listens on 22; only container port 10022 toggles).
- `CONFIG_IPV6=n` (nftables uses a unified `inet` table) and weakening the container sshd sandbox.

## Quick workflow

Run inside `examples/flashbox/` (prefix commands with `uv run`):

```console
$ cd examples/flashbox
$ tundravm lock
$ tundravm check --tree mkosi
$ tundravm dev
$ tundravm build --target gcp
$ tundravm deploy gcp --build build/flashbox/production/ID --volume data=create:2048GiB
$ tundravm attest flashbox-1 --policy POLICY --identity ~/.ssh/searcher
$ tundravm secrets deliver flashbox-1 --policy POLICY data-key=@data-key metrics-aws=@aws-credentials
$ tundravm ssh flashbox-1 toggle maintenance
$ tundravm ssh flashbox-1 logs --lines 500
$ tundravm ssh flashbox-1 --login bob
```

When only one instance is active, `ssh` and `attest` select it automatically (`tundravm ssh toggle maintenance`). Use `tundravm ssh --print` to inspect the pinned `ssh` command line.
