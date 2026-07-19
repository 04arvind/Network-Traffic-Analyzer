from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from .schemas import AlertEvent, PacketEvent


class TrafficStore:
    def __init__(self, database_path: Path):
        self.database_path = database_path
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        self._connection = sqlite3.connect(self.database_path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._initialize_schema()

    def _initialize_schema(self) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                create table if not exists packets (
                    id integer primary key autoincrement,
                    ts real not null,
                    iso_ts text not null,
                    src_ip text,
                    dst_ip text,
                    src_port integer,
                    dst_port integer,
                    protocol text not null,
                    tcp_flags text,
                    packet_size integer not null,
                    summary text not null,
                    interface text
                )
                """
            )
            self._connection.execute(
                """
                create table if not exists alerts (
                    id integer primary key autoincrement,
                    ts real not null,
                    iso_ts text not null,
                    rule text not null,
                    severity text not null,
                    source_ip text,
                    destination_ip text,
                    destination_port integer,
                    message text not null,
                    evidence_json text not null
                )
                """
            )
            self._connection.execute("create index if not exists idx_packets_ts on packets(ts)")
            self._connection.execute("create index if not exists idx_packets_src on packets(src_ip)")
            self._connection.execute("create index if not exists idx_alerts_ts on alerts(ts)")

    def store_packet(self, packet: PacketEvent) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                insert into packets (
                    ts, iso_ts, src_ip, dst_ip, src_port, dst_port, protocol,
                    tcp_flags, packet_size, summary, interface
                ) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    packet.epoch,
                    packet.timestamp.astimezone(timezone.utc).isoformat(),
                    packet.src_ip,
                    packet.dst_ip,
                    packet.src_port,
                    packet.dst_port,
                    packet.protocol,
                    packet.tcp_flags,
                    packet.packet_size,
                    packet.summary,
                    packet.interface,
                ),
            )

    def store_alert(self, alert: AlertEvent) -> None:
        with self._lock, self._connection:
            self._connection.execute(
                """
                insert into alerts (
                    ts, iso_ts, rule, severity, source_ip, destination_ip,
                    destination_port, message, evidence_json
                ) values (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.timestamp.timestamp(),
                    alert.timestamp.astimezone(timezone.utc).isoformat(),
                    alert.rule,
                    alert.severity,
                    alert.source_ip,
                    alert.destination_ip,
                    alert.destination_port,
                    alert.message,
                    json.dumps(alert.evidence),
                ),
            )

    def purge_older_than(self, cutoff_epoch: float) -> None:
        with self._lock, self._connection:
            self._connection.execute("delete from packets where ts < ?", (cutoff_epoch,))
            self._connection.execute("delete from alerts where ts < ?", (cutoff_epoch,))

    def get_recent_packets(self, limit: int = 100) -> list[PacketEvent]:
        rows = self._connection.execute(
            "select * from packets order by ts desc limit ?",
            (limit,),
        ).fetchall()
        return [self._packet_from_row(row) for row in rows]

    def get_recent_alerts(self, limit: int = 100) -> list[AlertEvent]:
        rows = self._connection.execute(
            "select * from alerts order by ts desc limit ?",
            (limit,),
        ).fetchall()
        return [self._alert_from_row(row) for row in rows]

    def get_stats(self, window_seconds: int = 60) -> dict[str, object]:
        cutoff_epoch = datetime.now(tz=timezone.utc).timestamp() - window_seconds
        packet_rows = self._connection.execute(
            "select * from packets where ts >= ? order by ts desc",
            (cutoff_epoch,),
        ).fetchall()
        alert_rows = self._connection.execute(
            "select * from alerts where ts >= ? order by ts desc",
            (cutoff_epoch,),
        ).fetchall()

        packets = [self._packet_from_row(row) for row in packet_rows]
        alerts = [self._alert_from_row(row) for row in alert_rows]

        total_packets = self._connection.execute("select count(*) from packets").fetchone()[0]
        total_alerts = self._connection.execute("select count(*) from alerts").fetchone()[0]
        packets_per_second = round(len(packets) / max(window_seconds, 1), 2)

        talkers = Counter()
        talker_bytes = Counter()
        protocols = Counter()
        for packet in packets:
            if packet.src_ip:
                talkers[packet.src_ip] += 1
                talker_bytes[packet.src_ip] += packet.packet_size
            protocols[packet.protocol] += 1

        top_talkers = [
            {"src_ip": src_ip, "packets": count, "bytes": talker_bytes[src_ip]}
            for src_ip, count in talkers.most_common(10)
        ]
        protocol_breakdown = [
            {"protocol": protocol, "count": count}
            for protocol, count in protocols.most_common()
        ]

        return {
            "total_packets": total_packets,
            "total_alerts": total_alerts,
            "packets_per_second": packets_per_second,
            "top_talkers": top_talkers,
            "protocol_breakdown": protocol_breakdown,
            "recent_packets": packets,
            "recent_alerts": alerts,
        }

    @staticmethod
    def _packet_from_row(row: sqlite3.Row) -> PacketEvent:
        return PacketEvent(
            timestamp=datetime.fromisoformat(row["iso_ts"]),
            epoch=row["ts"],
            src_ip=row["src_ip"],
            dst_ip=row["dst_ip"],
            src_port=row["src_port"],
            dst_port=row["dst_port"],
            protocol=row["protocol"],
            tcp_flags=row["tcp_flags"],
            packet_size=row["packet_size"],
            summary=row["summary"],
            interface=row["interface"],
        )

    @staticmethod
    def _alert_from_row(row: sqlite3.Row) -> AlertEvent:
        return AlertEvent(
            timestamp=datetime.fromisoformat(row["iso_ts"]),
            rule=row["rule"],
            severity=row["severity"],
            source_ip=row["source_ip"],
            destination_ip=row["destination_ip"],
            destination_port=row["destination_port"],
            message=row["message"],
            evidence=json.loads(row["evidence_json"]),
        )
