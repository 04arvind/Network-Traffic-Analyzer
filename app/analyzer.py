from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone

from .config import Settings
from .schemas import AlertEvent, PacketEvent


@dataclass(slots=True)
class _AlertCooldown:
    last_fired: float = 0.0


class RuleEngine:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._port_history: dict[str, deque[tuple[float, int | None]]] = defaultdict(deque)
        self._syn_history: dict[str, deque[float]] = defaultdict(deque)
        self._cooldowns: dict[tuple[str, str | None], _AlertCooldown] = defaultdict(_AlertCooldown)

    def evaluate(self, packet: PacketEvent) -> list[AlertEvent]:
        alerts: list[AlertEvent] = []
        now = packet.epoch
        if packet.src_ip and packet.dst_port is not None:
            maybe_port_scan = self._observe_port_activity(packet, now)
            if maybe_port_scan is not None:
                alerts.append(maybe_port_scan)
            maybe_syn_flood = self._observe_syn_activity(packet, now)
            if maybe_syn_flood is not None:
                alerts.append(maybe_syn_flood)
            maybe_unusual = self._observe_unusual_port_access(packet)
            if maybe_unusual is not None:
                alerts.append(maybe_unusual)
        return alerts

    def _observe_port_activity(self, packet: PacketEvent, now: float) -> AlertEvent | None:
        history = self._port_history[packet.src_ip or "unknown"]
        history.append((now, packet.dst_port))
        cutoff = now - self.settings.port_scan_window_seconds
        while history and history[0][0] < cutoff:
            history.popleft()

        distinct_ports = {port for _, port in history if port is not None}
        if len(distinct_ports) >= self.settings.port_scan_threshold:
            return self._maybe_fire_alert(
                rule="port_scan",
                source_ip=packet.src_ip,
                destination_ip=packet.dst_ip,
                destination_port=packet.dst_port,
                severity="high",
                message=(
                    f"Port scan suspected: {packet.src_ip} touched {len(distinct_ports)} distinct ports "
                    f"within {self.settings.port_scan_window_seconds}s"
                ),
                evidence={"distinct_ports": sorted(distinct_ports), "window_seconds": self.settings.port_scan_window_seconds},
                cooldown_key=("port_scan", packet.src_ip),
                now=now,
            )
        return None

    def _observe_syn_activity(self, packet: PacketEvent, now: float) -> AlertEvent | None:
        flags = (packet.tcp_flags or "").upper()
        if "S" not in flags or "A" in flags:
            return None

        history = self._syn_history[packet.src_ip or "unknown"]
        history.append(now)
        cutoff = now - self.settings.syn_flood_window_seconds
        while history and history[0] < cutoff:
            history.popleft()

        if len(history) >= self.settings.syn_flood_threshold:
            return self._maybe_fire_alert(
                rule="syn_flood",
                source_ip=packet.src_ip,
                destination_ip=packet.dst_ip,
                destination_port=packet.dst_port,
                severity="critical",
                message=(
                    f"SYN flood suspected: {packet.src_ip} sent {len(history)} SYN packets "
                    f"in {self.settings.syn_flood_window_seconds}s"
                ),
                evidence={"syn_count": len(history), "window_seconds": self.settings.syn_flood_window_seconds},
                cooldown_key=("syn_flood", packet.src_ip),
                now=now,
            )
        return None

    def _observe_unusual_port_access(self, packet: PacketEvent) -> AlertEvent | None:
        if packet.dst_port not in {23, 3389, 445, 5900, 3306, 1433}:
            return None
        return AlertEvent(
            timestamp=datetime.fromtimestamp(packet.epoch, tz=timezone.utc),
            rule="unusual_port",
            severity="low",
            source_ip=packet.src_ip,
            destination_ip=packet.dst_ip,
            destination_port=packet.dst_port,
            message=f"Traffic to sensitive port {packet.dst_port} from {packet.src_ip}",
            evidence={"port": packet.dst_port, "protocol": packet.protocol},
        )

    def _maybe_fire_alert(
        self,
        *,
        rule: str,
        source_ip: str | None,
        destination_ip: str | None,
        destination_port: int | None,
        severity: str,
        message: str,
        evidence: dict[str, object],
        cooldown_key: tuple[str, str | None],
        now: float,
    ) -> AlertEvent | None:
        cooldown = self._cooldowns[cooldown_key]
        if now - cooldown.last_fired < self.settings.alert_cooldown_seconds:
            return None
        cooldown.last_fired = now
        return AlertEvent(
            timestamp=datetime.fromtimestamp(now, tz=timezone.utc),
            rule=rule,
            severity=severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            destination_port=destination_port,
            message=message,
            evidence=evidence,
        )
