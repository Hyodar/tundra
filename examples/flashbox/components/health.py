"""flashbox's health records, computed in the guest from the node exporter's series.

Each record that leaves is a 0/1 boolean or a count, after flashbots' ``recording_rules.yml``;
the series they read stay in the TEE.
"""

from tundravm.components import HostMetrics, RecordingRule
from tundravm.storage import Volume

from .searcher import Searcher


def health_rules(searcher: Searcher, volume: Volume) -> list[RecordingRule]:
    """The searcher's liveness, load and OOM kills, the volume's free space, and traffic."""
    unit = searcher.metrics
    disk = volume.metrics
    cpu_ratio = RecordingRule(
        "flashbox:container_cpu_ratio",
        f"{unit.cpu_seconds.rate('5m').sum()} / {HostMetrics.cpus}",
        export=False,
    )
    return [
        RecordingRule("flashbox:container_alive", unit.active.max()),
        cpu_ratio,
        RecordingRule(
            "flashbox:container_average_cpu_is_under_80_percent",
            f"({cpu_ratio.selector.avg_over('15m').under(0.8)})"
            f" * ({cpu_ratio.selector.max_over('10m', offset='5m').under(0.7)})",
        ),
        RecordingRule("flashbox:container_oom_kills_count", unit.oom_kills),
        RecordingRule("flashbox:disk_free_space_is_over_10_percent", disk.used_ratio.under(0.9)),
        RecordingRule("flashbox:disk_free_space_is_over_128_gb", disk.available.over("128Gi")),
        RecordingRule("flashbox:network_is_up", HostMetrics.network_up()),
    ]
