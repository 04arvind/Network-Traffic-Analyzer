from __future__ import annotations

import argparse
import json
import time
from urllib.request import Request, urlopen

from scapy.all import IP, TCP, RandShort, get_working_ifaces, send


def choose_interface(preferred: str | None) -> str:
    if preferred:
        return preferred

    for interface in get_working_ifaces():
        name = interface.name.lower()
        description = getattr(interface, "description", "") or ""
        if "loopback" in name or "loopback" in description.lower() or name in {"lo", "lo0"}:
            return interface.name

    working_ifaces = get_working_ifaces()
    if not working_ifaces:
        raise RuntimeError("No usable network interfaces were found for Scapy send()")
    return working_ifaces[0].name


def run_scan(target: str, start_port: int, end_port: int, delay: float, interface: str) -> None:
    for port in range(start_port, end_port + 1):
        packet = IP(dst=target) / TCP(sport=RandShort(), dport=port, flags="S")
        send(packet, iface=interface, verbose=False)
        time.sleep(delay)


def trigger_demo_api(target: str, start_port: int, end_port: int, delay: float, source_ip: str, api_url: str) -> None:
    request = Request(
        api_url,
        data=json.dumps(
            {
                "source_ip": source_ip,
                "target_ip": target,
                "start_port": start_port,
                "end_port": end_port,
                "delay": delay,
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:
        print(response.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate localhost traffic to demo detection rules.")
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--start-port", type=int, default=20)
    parser.add_argument("--end-port", type=int, default=60)
    parser.add_argument("--delay", type=float, default=0.05)
    parser.add_argument("--iface", default=None, help="Override the interface used for Scapy send().")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000/demo/scan", help="Local FastAPI demo ingest endpoint.")
    parser.add_argument("--mode", choices=["demo", "raw", "both"], default="demo")
    args = parser.parse_args()
    if args.mode in {"raw", "both"}:
        interface = choose_interface(args.iface)
        print(f"Using interface: {interface}")
        run_scan(args.target, args.start_port, args.end_port, args.delay, interface)

    if args.mode in {"demo", "both"}:
        trigger_demo_api(
            target=args.target,
            start_port=args.start_port,
            end_port=args.end_port,
            delay=args.delay,
            source_ip="10.0.0.5",
            api_url=args.api_url,
        )


if __name__ == "__main__":
    main()
