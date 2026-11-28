"""flashbox: flashbots-images' flashbox-l1, the BoB searcher sandbox, as one image.

An L1 node, Nethermind and Lighthouse on mainnet, runs beside the searcher's container,
and both keep their state on one volume whose unlock the searcher's key signs. The
firewall boots into production mode; maintenance also opens the container's SSH, and
every switch lands in RTMR3. What leaves the image is the records the health rules
export and the image's identity series, signed for Amazon Managed Prometheus.
"""

from components.health import health_rules
from components.lighthouse import Lighthouse
from components.nethermind import Nethermind
from components.searcher import Searcher

from tundravm import (
    Command,
    Debian,
    DebianConfig,
    DevAccess,
    GeneratedKey,
    Git,
    Image,
    Kernel,
    KernelFragment,
    Login,
    Mode,
    Network,
    Observability,
    OperatorPush,
    PrometheusRemoteWrite,
    Proxy,
    RootFS,
    Secret,
    SigV4,
    Vault,
    Volume,
)

# ── Storage & L1 node ───────────────────────────────────────────────────────
data = Volume.encrypted("data", key=Secret("data-key"))
jwt = GeneratedKey.hex("jwt", bytes=32)

nethermind = Nethermind(
    jwt=jwt, config="mainnet", state=data.directory("nethermind"), expose_p2p=True
)
lighthouse = Lighthouse(
    execution=nethermind.engine_api,
    jwt=jwt,
    network="mainnet",
    checkpoint_sync_url="https://mainnet.checkpoint.sigp.io",
    state=data.directory("lighthouse"),
    logs=data.directory("lighthouse-logs"),
    expose_p2p=True,
    disable_quic=True,
    disable_optimistic_finalized_sync=True,
    state_cache_size=32,
    logfile_format="JSON",
    logfile_debug_level="debug",
    logfile_max_number=5,
    logfile_max_size=100,
)

# ── Searcher sandbox ────────────────────────────────────────────────────────
searcher = Searcher(
    rpc=nethermind.rpc,
    volume=data,
    log_group="searcher",
    delay=300,
    logs_from=[lighthouse.logs],
)

# ── Access, firewall modes & metrics ────────────────────────────────────────
network = Network(
    modes={
        "production": Mode(),
        "stopped": Mode(lasts="15m"),
        "maintenance": Mode(ingress=[searcher.ssh], after="stopped", wait="5m"),
    }
)
operator = Login(
    "searcher",
    owner=True,
    help="operate the flashbox searcher",
    commands={
        "status": network.commands.status,
        "toggle": network.commands.switch,
        "logs": Command.tail(searcher.logs, help="the searcher's delayed output"),
        "restart-lighthouse": Command.restart(lighthouse),
        "reboot": Command.reboot(modes=["maintenance"]),
        "shell": Command.shell(help="a shell as searcher"),
    },
)
metrics_vault = Vault("https://vault.flashbox.example", auth="gcp", role="flashbox")
metrics = PrometheusRemoteWrite(
    url="https://metrics.flashbox.example/api/v1/write",
    credential=SigV4(
        "us-east-2",
        Secret("metrics-aws", source=[metrics_vault.secret("node/metrics"), OperatorPush()]),
    ),
    rules=health_rules(searcher, data),
)

# ── Kernel & image ──────────────────────────────────────────────────────────
# flashbots-images builds gregkh's 6.18.57 on the config of Debian's 6.18.15 backport;
# olddefconfig gives each option added since then its default.
kernel = Kernel.build(
    "6.18.57",
    Git("https://github.com/gregkh/linux", "2ff600d29ee478d0a8d46ef8a58afb5e038fe692"),
    base=DebianConfig(
        "6.18.15-1~bpo13+1",
        snapshot="20261003T143013Z",
        sha256="7008d38386b9c9552fc347e5ea3a6f85e4e8ce9333a9e4c6f09ad3055348d959",
    ),
    fragments=[
        KernelFragment(
            {
                "CONFIG_DEFAULT_FQ": "y",
                "CONFIG_DEFAULT_FQ_CODEL": "n",
                "CONFIG_DEFAULT_NET_SCH": '"fq"',
                "CONFIG_TCP_CONG_BBR": "y",
                "CONFIG_DEFAULT_BBR": "y",
                "CONFIG_DEFAULT_CUBIC": "n",
                "CONFIG_DEFAULT_TCP_CONG": '"bbr"',
            },
            reason="fq paces TCP and BBR is flashbox's congestion control",
        )
    ],
    cmdline=["transparent_hugepage=madvise"],
)

image = Image(
    "flashbox",
    base=Debian(snapshot="20261018T143805Z"),
    sysctl={"vm.max_map_count": 2097152},
    components=[nethermind, lighthouse, searcher],
    network=network,
    ssh=operator,
    kernel=kernel,
    rootfs=RootFS.verity(),
    observability=Observability(metrics=metrics, proxy=Proxy.passthrough("10.88.0.100", 443)),
    targets=("qemu", "azure", "gcp"),
    dev=DevAccess(password="tdx"),
)
