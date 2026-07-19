from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

from scapy.all import IP, IPv6, TCP, UDP, conf, sniff

from .analyzer import RuleEngine
from .realtime import RealtimeHub
from .schemas import PacketEvent
from .storage import TrafficStore


def parse_packet(packet, interface: str | None = None) -> PacketEvent | None:
    if IP in packet:
        network_layer = packet[IP]
    elif IPv6 in packet:
        network_layer = packet[IPv6]
    else:
        return None

    protocol = "OTHER"
    src_port = None
    dst_port = None
    tcp_flags = None
    if TCP in packet:
        protocol = "TCP"
        transport = packet[TCP]
        src_port = int(transport.sport)
        dst_port = int(transport.dport)
        tcp_flags = str(transport.flags)
    elif UDP in packet:
        protocol = "UDP"
        transport = packet[UDP]
        src_port = int(transport.sport)
        dst_port = int(transport.dport)

    timestamp = datetime.fromtimestamp(float(packet.time), tz=timezone.utc)
    event = PacketEvent(
        timestamp=timestamp,
        epoch=float(packet.time),
        src_ip=str(network_layer.src),
        dst_ip=str(network_layer.dst),
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        tcp_flags=tcp_flags,
        packet_size=len(packet),
        summary=packet.summary(),
        interface=interface,
    )
    return event


class PacketSniffer:
    def __init__(self, *, store: TrafficStore, analyzer: RuleEngine, hub: RealtimeHub, interface: str | None, bpf_filter: str):
        self.store = store
        self.analyzer = analyzer
        self.hub = hub
        self.interface = interface
        self.bpf_filter = bpf_filter
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    def start(self) -> threading.Thread:
        if self._thread and self._thread.is_alive():
            return self._thread
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="packet-sniffer", daemon=True)
        self._thread.start()
        return self._thread

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        try:
            conf.sniff_promisc = False
            while not self._stop.is_set():
                sniff(
                    iface=self.interface,
                    lfilter=lambda packet: IP in packet or IPv6 in packet,
                    prn=self._process_packet,
                    store=False,
                    timeout=1,
                )
        except Exception as error:
            print(f"[capture] sniffing stopped: {error}")

    def _process_packet(self, packet) -> None:
        event = parse_packet(packet, interface=self.interface)
        if event is None:
            return

        print(json.dumps(event.model_dump(), default=str))
        self.store.store_packet(event)
        self.hub.publish({"type": "packet", "payload": event.model_dump(mode="json")})

        alerts = self.analyzer.evaluate(event)
        for alert in alerts:
            if alert is None:
                continue
            self.store.store_alert(alert)
            self.hub.publish({"type": "alert", "payload": alert.model_dump(mode="json")})
