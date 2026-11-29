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

**tundravm** compiles a Python `Image` definition into a reproducible `mkosi` 27.1 tree for Intel TDX VMs, and provides a CLI to inspect, test, build, deploy, and operate the resulting images.

## Quickstart

Requires Debian 13 or Ubuntu 24.04 (`lima` backend on macOS).

```console
$ sudo apt install debian-archive-keyring qemu-system-x86 ovmf
$ uv tool install git+https://github.com/Hyodar/tundra@master
$ tundravm doctor
$ tundravm new my-image && cd my-image
```

## Define an image

`image.py` declares packages, files, services, volumes, secrets, and ingress:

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

## Inspect and check

Inspect the resolved image, check lint rules, diff two revisions (or two builds), or emit the standalone `mkosi/` tree:

```console
$ tundravm show image.py --profile production
$ tundravm show --diff old.py new.py
$ tundravm check image.py --tree mkosi
$ tundravm build --tree-only mkosi
```

`tundravm show` prints the resolved services, packages, units, firewall rules, and control plane:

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

## Run locally

`dev` builds the `dev` profile, boots it under QEMU, runs the in-guest boot probe, and streams the console:

```console
$ tundravm dev
$ tundravm run status
$ tundravm run probe
$ tundravm run logs
```

## Lock, build, and verify

`lock` pins the Debian snapshot, source commits/digests, and Go/Rust/.NET toolchains into `build/tundravm.lock`. `build` writes disk artifacts (`qemu.raw`, `gcp.tar.gz`, `azure.vhd`), `measurements.json` (predicted MRTD and RTMR0–2), `manifest.json`, and `sbom.spdx.json` under `build/demo/`:

```console
$ tundravm lock
$ tundravm build --target gcp
$ tundravm verify build/demo/latest-production --rebuild
```

## Deploy, attest, and operate

Use `--plan` to preview cloud CLI calls before deploying. After boot, attest the instance (optionally checking an `AttestedTLS` listener with `--tls`), deliver volume keys and secrets over the bound TLS session, connect over SSH, or upgrade/roll back by replacing the VM and moving its disks:

```console
$ tundravm deploy gcp --build latest --volume data=create:100GiB --plan
$ tundravm deploy gcp --build latest --volume data=create:100GiB
$ tundravm attest demo-1 --policy build/demo/latest-production/measurements.json --tls 443
$ tundravm secrets deliver demo-1 data-key=@data-key api-token=@token
$ tundravm ssh demo-1
$ tundravm deploy upgrade demo-1 --build latest --policy policies/new.json data-key=@data-key api-token=@token
$ tundravm deploy rollback demo-2 --policy policies/old.json data-key=@data-key api-token=@token
```

## Documentation

| Goal | Read |
|---|---|
| Build a real Ethereum node step by step | [The Guide](docs/guide.md) (6 stages) |
| Copy-paste recipes for common tasks | [Cookbook](docs/howto.md) |
| Full reference for slots, builds, and errors | [Manual](docs/manual.md) · [CLI](docs/reference/cli.md) · [API](docs/reference/api.md) · [Lint](docs/reference/lint.md) |
| Threat model, attestation, and incident recovery | [Trust & Recovery](docs/trust.md) |
| Look up unfamiliar TDX / mkosi terms | [Glossary](docs/terms.md) |

See [`examples/attested-node`](examples/attested-node/) and [`examples/flashbox`](examples/flashbox/) for full production-shaped images.

## Contributing

```console
$ uv sync
$ uv run ruff check . && uv run mypy . && uv run pytest -q -m "not integration"
```
