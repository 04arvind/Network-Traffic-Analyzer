from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class PacketEvent(BaseModel):
    timestamp: datetime
    epoch: float
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str
    tcp_flags: str | None = None
    packet_size: int
    summary: str
    interface: str | None = None


class AlertEvent(BaseModel):
    timestamp: datetime
    rule: str
    severity: str
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    message: str
    evidence: dict[str, object] = Field(default_factory=dict)


class StatsResponse(BaseModel):
    total_packets: int
    total_alerts: int
    packets_per_second: float
    top_talkers: list[dict[str, object]]
    protocol_breakdown: list[dict[str, object]]
    recent_packets: list[PacketEvent]
    recent_alerts: list[AlertEvent]


class DemoScanRequest(BaseModel):
    source_ip: str = "10.0.0.5"
    target_ip: str = "127.0.0.1"
    start_port: int = 20
    end_port: int = 60
    delay: float = 0.0
