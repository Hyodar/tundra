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

**tundravm** compiles a Python `Image` into a reproducible `mkosi` 27.1 tree for Intel TDX VMs, with a CLI to inspect, diff, run, build, and deploy it.

```python
from tundravm import AttestedTLS, DevAccess, File, Image, Secret, Service, TcpProbe, TpmSeal, Volume

data_key = Secret("data-key", source=TpmSeal(platform="gcp"))
data = Volume.encrypted("data", key=data_key)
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
    targets=["gcp"],
    dev=DevAccess(password="tdx"),
)
```

## Quickstart

Requires Debian 13 or Ubuntu 24.04 (`lima` backend on macOS).

```sh
sudo apt install debian-archive-keyring qemu-system-x86 ovmf
uv tool install git+https://github.com/Hyodar/tundra@master
```

Check what this host can build, run, deploy, and verify:

```sh
tundravm doctor
```

<p>
  <img src="docs/cli-doctor.svg" alt="tundravm doctor --color always" width="820"/>
</p>

Create a starter project and boot its `dev` profile locally in QEMU:

```sh
tundravm new demo && cd demo
tundravm dev
```

## Inspect and diff

`tundravm show` resolves an image without running `mkosi`; `show --diff` compares compiled OS changes against git (`HEAD`, a ref, or `OLD..NEW`). Pass `--color always|never|auto` on any command.

```sh
tundravm show --diff HEAD --profile production
```

<p>
  <img src="docs/cli-diff.svg" alt="tundravm show --diff HEAD --profile production --color always" width="820"/>
</p>

## Measure

Every build predicts the registers a TDX quote of the image will report, per target and boot path:

```sh
tundravm build
tundravm show latest --measurements
```

<p>
  <img src="docs/cli-measure.svg" alt="tundravm show latest --measurements --color always" width="820"/>
</p>

Use `tundravm check` to lint the image before building. For `lock`, `build`, `deploy`, `attest`, and `secrets`, see [The Guide](docs/guide.md) and the [Cookbook](docs/howto.md).

## Batteries included

The hard parts of a confidential VM come as components an image opts into: `Tdxs` for quotes, the attested endpoint for secret delivery and volume unlock, encrypted volumes, TPM-sealed keys, firewall modes, restricted SSH logins. Each is one declaration; the runtime tools behind them are built from [`tools/`](tools/) into the image only when used.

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
