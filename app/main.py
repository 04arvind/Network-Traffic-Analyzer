from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .analyzer import RuleEngine
from .capture import PacketSniffer
from .config import settings
from .schemas import DemoScanRequest, PacketEvent
from .realtime import RealtimeHub
from .storage import TrafficStore


templates = Jinja2Templates(directory="app/templates")


@asynccontextmanager
async def lifespan(app: FastAPI):
    store = TrafficStore(settings.database_path)
    hub = RealtimeHub()
    analyzer = RuleEngine(settings)
    sniffer = PacketSniffer(
        store=store,
        analyzer=analyzer,
        hub=hub,
        interface=settings.interface,
        bpf_filter=settings.capture_bpf,
    )
    loop = asyncio.get_running_loop()
    hub.start(loop)
    broadcaster = asyncio.create_task(hub.broadcaster())
    try:
        sniffer.start()
    except Exception as error:
        print(f"[capture] sniffing disabled: {error}")

    app.state.store = store
    app.state.hub = hub
    app.state.analyzer = analyzer
    app.state.sniffer = sniffer
    app.state.broadcaster = broadcaster
    try:
        yield
    finally:
        sniffer.stop()
        broadcaster.cancel()
        try:
            await broadcaster
        except asyncio.CancelledError:
            pass


app = FastAPI(title=settings.app_name, lifespan=lifespan)
app.mount("/static", StaticFiles(directory="app/static"), name="static")


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "request": request,
            "app_name": settings.app_name,
            "interface": settings.interface or "default",
        },
    )


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> Response:
    return Response(status_code=204)


@app.get("/alerts")
async def alerts(limit: int = 50):
    return {"items": [alert.model_dump(mode="json") for alert in app.state.store.get_recent_alerts(limit=limit)]}


@app.get("/stats")
async def stats():
    return app.state.store.get_stats()


@app.post("/demo/scan")
async def demo_scan(payload: DemoScanRequest):
    from datetime import datetime, timezone
    import asyncio

    packets_created = 0
    alerts_created = 0
    for port in range(payload.start_port, payload.end_port + 1):
        packet = PacketEvent(
            timestamp=datetime.now(tz=timezone.utc),
            epoch=datetime.now(tz=timezone.utc).timestamp(),
            src_ip=payload.source_ip,
            dst_ip=payload.target_ip,
            src_port=40000 + (port - payload.start_port),
            dst_port=port,
            protocol="TCP",
            tcp_flags="S",
            packet_size=60,
            summary=f"IP / TCP {payload.source_ip}:* > {payload.target_ip}:{port} S",
            interface=settings.interface,
        )
        app.state.store.store_packet(packet)
        app.state.hub.publish({"type": "packet", "payload": packet.model_dump(mode="json")})
        packets_created += 1

        alerts = app.state.analyzer.evaluate(packet)
        for alert in alerts:
            app.state.store.store_alert(alert)
            app.state.hub.publish({"type": "alert", "payload": alert.model_dump(mode="json")})
            alerts_created += 1

        if payload.delay > 0:
            await asyncio.sleep(payload.delay)

    return {"packets_created": packets_created, "alerts_created": alerts_created}


@app.websocket("/traffic/live")
async def traffic_live(websocket: WebSocket):
    hub: RealtimeHub = app.state.hub
    await hub.connect(websocket)
    try:
        await websocket.send_json({"type": "snapshot", "payload": app.state.store.get_stats(window_seconds=60)})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(websocket)
    except Exception:
        hub.disconnect(websocket)


def main() -> None:
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=False)


if __name__ == "__main__":
    main()
