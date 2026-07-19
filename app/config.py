from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import os

from scapy.all import get_working_ifaces


def _default_interface() -> str | None:
    configured = os.getenv("NTA_INTERFACE")
    if configured:
        return configured

    for interface in get_working_ifaces():
        name = interface.name.lower()
        description = getattr(interface, "description", "") or ""
        if "loopback" in name or "loopback" in description.lower() or name in {"lo", "lo0"}:
            return interface.name
    working_ifaces = get_working_ifaces()
    return working_ifaces[0].name if working_ifaces else None


@dataclass(slots=True)
class Settings:
    app_name: str = "Network Traffic Analyzer"
    database_path: Path = field(default_factory=lambda: Path(os.getenv("NTA_DB_PATH", "data/traffic.db")))
    interface: str | None = field(default_factory=_default_interface)
    capture_bpf: str = os.getenv("NTA_BPF", "tcp or udp")
    retention_seconds: int = int(os.getenv("NTA_RETENTION_SECONDS", "3600"))
    port_scan_threshold: int = int(os.getenv("NTA_PORT_SCAN_THRESHOLD", "10"))
    port_scan_window_seconds: int = int(os.getenv("NTA_PORT_SCAN_WINDOW_SECONDS", "10"))
    syn_flood_threshold: int = int(os.getenv("NTA_SYN_FLOOD_THRESHOLD", "20"))
    syn_flood_window_seconds: int = int(os.getenv("NTA_SYN_FLOOD_WINDOW_SECONDS", "5"))
    alert_cooldown_seconds: int = int(os.getenv("NTA_ALERT_COOLDOWN_SECONDS", "30"))


settings = Settings()
