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

**tundravm** compiles a Python `Image` definition into a reproducible `mkosi` 27.1 tree for Intel TDX VMs, and ships a CLI to inspect, diff, test, build, deploy, and attest the resulting images.

## Quickstart

Requires Debian 13 or Ubuntu 24.04 (`lima` backend on macOS).

```sh
sudo apt install debian-archive-keyring qemu-system-x86 ovmf
uv tool install git+https://github.com/Hyodar/tundra@master
```

Check what this host can build, run, deploy, and verify (pass `--color always|never|auto` on any command to control ANSI output):

```sh
tundravm doctor
```

<p>
  <img src="docs/cli-doctor.svg" alt="tundravm doctor --color always" width="820"/>
</p>

Scaffold a new project (`image.py`, `pyproject.toml`, tests):

```sh
tundravm new demo && cd demo
```

## Define an image

An image file declares packages, files, services, volumes, secrets, and ingress in one `Image`:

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

## Inspect and diff

`show` resolves the image without running `mkosi`, printing its services, kernel command line, nftables rules, and control plane:

```sh
tundravm show --profile production
```

<p>
  <img src="docs/cli-show.svg" alt="tundravm show --profile production --color always" width="820"/>
</p>

`show --diff` integrates with git to compare OS-level changes across commits (`--diff` defaults to `HEAD` vs working tree; also accepts `REF`, `OLD..NEW`, two image files, or two builds):

```sh
tundravm show --diff HEAD --profile production
```

<p>
  <img src="docs/cli-diff.svg" alt="tundravm show --diff HEAD --profile production --color always" width="820"/>
</p>

Validate lint rules and drift against a committed `mkosi/` tree (generated with `tundravm build --tree-only mkosi`):

```sh
tundravm check --tree mkosi
```

## Run locally

`dev` builds the `dev` profile, boots it under QEMU, runs the in-guest boot probe, and streams the serial console:

```sh
tundravm dev
```

## Build and deploy

Pin the Debian snapshot, sources, and toolchains, then build immutable artifacts (`qemu.raw`, `gcp.tar.gz`, `azure.vhd`), predicted TDX measurements (`measurements.json`), and an SPDX SBOM:

```sh
tundravm lock
tundravm build --target gcp
```

Deploy to GCP or Azure (add `--plan` to dry-run cloud CLI calls), then verify attestation and deliver volume keys and secrets over the quote-bound TLS session:

```sh
tundravm deploy gcp --build latest --volume data=create:100GiB
tundravm attest demo-1 --policy build/demo/latest-production/measurements.json --tls 443
tundravm secrets deliver demo-1 data-key=@data-key api-token=@token
```

See the [Cookbook](docs/howto.md) and [CLI reference](docs/reference/cli.md) for `verify --rebuild`, `run`, `ssh`, and `deploy upgrade` / `rollback`.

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

```sh
uv sync
uv run ruff check . && uv run mypy . && uv run pytest -q -m "not integration"
```
