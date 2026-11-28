<p align="center">
  <img src="docs/logo.svg" alt="tundravm" width="700"/>
</p>

<p align="center">
  <a href="https://github.com/Hyodar/tundra/actions/workflows/ci.yml"><img src="https://github.com/Hyodar/tundra/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.12%2B-blue.svg" alt="Python 3.12+"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"/></a>
  <a href="https://github.com/systemd/mkosi"><img src="https://img.shields.io/badge/mkosi-v27.1-8b5cf6.svg" alt="mkosi v27.1"/></a>
</p>

<br>

**tundravm** is an image compiler and operations CLI built on top of `mkosi` for reproducible Intel TDX confidential VMs. Describe an entire OS in one Python file—then inspect, lint, diff, boot-probe, reproducibly build, deploy, attest, and upgrade it from a single CLI without hand-writing `mkosi.conf` trees, systemd hardening, nftables rules, or LUKS unlock scripts.

## What an image looks like

```python
from tundravm import AttestedTLS, DevAccess, File, Image, Secret, Service, TcpProbe, Volume

data = Volume.encrypted("data", key=Secret("data-key"))
token = Secret("api-token")

app = Service(
    "app",
    ["/usr/bin/busybox", "httpd", "-f", "-p", "127.0.0.1:8080", "-h", "/srv/www"],
    state=data.directory("app"),
    credentials=[token],
    readiness=TcpProbe(8080),
)

image = Image(
    "demo",
    packages=["busybox"],
    files=[File.text("/srv/www/index.html", "<h1>hello TDX</h1>\n")],
    services=[app],
    ingress=[AttestedTLS(443, app.endpoint(8080))],
    dev=DevAccess(password="tdx"),
)
```

Every `Image` compiles to a readable, standalone `mkosi` 27.1 tree with pinned Debian trixie packages, strict systemd sandboxing, default-deny inbound and outbound firewalling, NTS time, DNS-over-TLS, and `tdxs` attestation built in.

```text
image.py ─▶ show / check ─▶ dev (QEMU + probe) ─▶ lock / build / verify ─▶ deploy ─▶ attest ─▶ secrets
```

## Engineering workflow on top of `mkosi`

### Examine, lint & diff before building

Inspect what an image actually puts into the OS in milliseconds—no VM or `mkosi` run required—and commit the generated `mkosi/` tree so code reviews show exact systemd, firewall, and package diffs:

```console
$ tundravm show image.py --profile production   # services, packages, firewall, control plane
$ tundravm show --diff old.py new.py            # OS-level diff between revisions or builds
$ tundravm check image.py --tree mkosi          # static security linter + golden tree check
$ tundravm build --tree-only mkosi              # emit a standalone mkosi 27.1 project
```

`tundravm show` resolves every declaration into concrete OS facts:

```text
Services (1):
  app
    hardening    static
    volume       /persistent/data/app on Volume.encrypted("data", key=Secret("data-key"))
    credentials  Secret("api-token")
    probe        yes, TcpProbe(8080)

Firewall (9):
  in    22/tcp                                                         dropbear.service
  in    443/tcp                                                        attested-tls-443.service
  in    8745/tcp                                                       attested-endpoint
  out   123/udp, time.cloudflare.com:4460/tcp, nts.netnod.se:4460/tcp  chrony.service
  out   1.1.1.1:853/tcp, 1.0.0.1:853/tcp                               systemd-resolved.service

Control plane (3):
  endpoint          8745/tcp, TLS bound to the quote
  secret data-key   the operator, over the endpoint
  secret api-token  the operator, over the endpoint
```

### Iterate locally in QEMU

`dev` builds the development profile, boots it locally under QEMU, and runs the compiled-in boot probe verifying services, ports, egress rules, hardening, and attestation:

```console
$ tundravm dev                                  # build --dev, boot QEMU, run boot probe
$ tundravm run status                           # check instance state, ports, owner
$ tundravm run probe                            # re-read boot probe verdicts
$ tundravm run logs                             # stream serial console logs
```

### Lock, build & verify

Pin every Debian snapshot, source checkout, and Go/Rust/.NET toolchain into `build/tundravm.lock`, produce immutable artifacts (`qemu.raw`, `gcp.tar.gz`, `azure.vhd`) with offline TDX register predictions (`measurements.json`) and an SPDX SBOM, and prove bit-for-bit reproducibility:

```console
$ tundravm lock                                 # pin snapshot, sources & toolchains
$ tundravm build --target gcp                   # build immutable artifacts + measurements.json + SBOM
$ tundravm verify build/demo/latest-production --rebuild
```

### Deploy, attest, deliver secrets & upgrade

Dry-run cloud calls with `--plan`, verify a fresh nonce-bound quote before releasing any credential or volume key, and upgrade by launching and attesting a fresh replacement VM before moving disks:

```console
$ tundravm deploy gcp --build latest --volume data=create:100GiB --plan
$ tundravm deploy gcp --build latest --volume data=create:100GiB
$ tundravm attest demo-1 --policy build/demo/latest-production/measurements.json --tls 443
$ tundravm secrets deliver demo-1 data-key=@data-key api-token=@token
$ tundravm ssh demo-1                           # quote-pinned host keys, measured command menu
$ tundravm deploy upgrade demo-1 --build latest --policy policies/new.json data-key=@data-key api-token=@token
$ tundravm deploy rollback demo-2 --policy policies/old.json data-key=@data-key api-token=@token
```

## Quickstart

Requires Debian 13 or Ubuntu 24.04 (`lima` backend on macOS).

```console
$ sudo apt install debian-archive-keyring qemu-system-x86 ovmf
$ uv tool install git+https://github.com/Hyodar/tundra@master
$ tundravm doctor
$ tundravm new my-image && cd my-image
$ uv run tundravm dev
```

## Documentation

| Goal | Read |
|---|---|
| Build a real Ethereum node step by step | [The Guide](docs/guide.md) (6 stages) |
| Copy-paste recipes for common tasks | [Cookbook](docs/howto.md) |
| Full reference for slots, builds, and errors | [Manual](docs/manual.md) · [CLI](docs/reference/cli.md) · [API](docs/reference/api.md) · [Lint](docs/reference/lint.md) |
| Threat model, attestation, and incident recovery | [Trust & Recovery](docs/trust.md) |
| Look up unfamiliar TDX / mkosi terms | [Glossary](docs/terms.md) |

See [`examples/attested-node`](examples/attested-node/) and [`examples/flashbox`](examples/flashbox/) (Flashbots' searcher sandbox ported to one `Image`) for full production-shaped images.

## Contributing

```console
$ uv sync
$ uv run ruff check . && uv run mypy . && uv run pytest -q -m "not integration"
```
