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

**tundravm** builds reproducible Intel TDX confidential VM images from a single Python file—without hand-writing `mkosi.conf` trees, systemd hardening, nftables rules, or LUKS unlock scripts.

## What an image looks like

```python
from tundravm import File, Image, Service
from tundravm.components import DevAccess
from tundravm.ports import AttestedTLS
from tundravm.secrets import Secret
from tundravm.storage import OperatorKey, Volume
from tundravm.systemd import TcpProbe

data = Volume("data", unlock=OperatorKey())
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
    ingress=[AttestedTLS(443, upstream=app.endpoint(8080))],
    dev=DevAccess(password="tdx"),
)
```

Every `Image` compiles to a readable, reproducible `mkosi` tree with pinned Debian trixie packages, strict systemd sandboxing, default-deny inbound and outbound firewalling, NTS time, DNS-over-TLS, and `tdxs` attestation built in.

```text
image.py ─▶ check ─▶ dev (local QEMU) ─▶ lock ─▶ build ─▶ deploy ─▶ attest ─▶ secrets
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

`tundravm dev` builds the `dev` profile, boots it locally under QEMU, runs the in-guest boot probe, and streams the console.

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
