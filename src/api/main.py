import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import urlparse

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator
from starlette.concurrency import run_in_threadpool

from src.api.simulator import KINDS, simulate
from src.api.sniffer import LiveSniffer
from src.detector import score_flow
from src.flow import FEATURE_NAMES
from src.models.ml_engine import MLEngine

log = logging.getLogger("aegis")
DEMO_MODE = os.getenv("CLOUD_DEMO_MODE", "False").lower() == "true"
templates = Jinja2Templates(directory=Path(__file__).resolve().parents[2] / "templates")


class FlowIn(BaseModel):
    features: dict[str, Annotated[float, Field(ge=0, allow_inf_nan=False)]]
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress

    @field_validator("features")
    @classmethod
    def exact_features(cls, v):
        if set(v) != set(FEATURE_NAMES):
            raise ValueError(f"features must be exactly: {', '.join(FEATURE_NAMES)}")
        return v


class Clients:
    def __init__(self):
        self.sockets: set[WebSocket] = set()

    async def broadcast(self, event: dict):
        for ws in list(self.sockets):
            try:
                await asyncio.wait_for(ws.send_json(event), timeout=2)
            except Exception:
                self.sockets.discard(ws)


clients = Clients()


@asynccontextmanager
async def lifespan(app: FastAPI):
    loop = asyncio.get_running_loop()

    def emit(event):  # called from the capture threads
        if not loop.is_closed():
            asyncio.run_coroutine_threadsafe(clients.broadcast(event), loop)

    app.state.engine = MLEngine()
    app.state.sniffer = LiveSniffer(app.state.engine, emit, os.getenv("AEGIS_IFACE"))
    yield
    app.state.sniffer.stop()


app = FastAPI(title="Aegis-NIDS", lifespan=lifespan)


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse(request=request, name="index.html", context={"demo_mode": DEMO_MODE})


@app.get("/health")
async def health():
    return {"status": "ok", "live_capture": app.state.sniffer.running}


@app.get("/api/v1/model")
async def model_info():
    return app.state.engine.meta


@app.post("/api/v1/predict")
async def predict(flow: FlowIn):
    event = await run_in_threadpool(
        score_flow, app.state.engine, flow.features, str(flow.src_ip), str(flow.dst_ip), "api")
    await clients.broadcast(event)
    return event


def same_origin(ws: WebSocket) -> bool:
    """Stops other websites the user visits from driving the sniffer."""
    origin = ws.headers.get("origin")
    return origin is None or urlparse(origin).netloc == ws.headers.get("host")


@app.websocket("/ws")
async def websocket(ws: WebSocket):
    if not same_origin(ws):
        await ws.close(code=1008)
        return
    await ws.accept()
    clients.sockets.add(ws)
    try:
        await ws.send_json(app.state.sniffer.status())
        while True:
            try:
                cmd = json.loads(await ws.receive_text())
                action = cmd["action"]
            except (ValueError, KeyError, TypeError):
                await ws.send_json({"type": "error", "msg": "Invalid command"})
                continue
            if action == "toggle_sniffer" and not DEMO_MODE:
                sniffer = app.state.sniffer
                await run_in_threadpool(sniffer.start if cmd.get("state") else sniffer.stop)
            elif action == "simulate" and cmd.get("type") in KINDS:
                for event in await run_in_threadpool(simulate, app.state.engine, cmd["type"]):
                    await clients.broadcast(event)
            else:
                await ws.send_json({"type": "error", "msg": "Unknown command"})
    except WebSocketDisconnect:
        pass
    finally:
        clients.sockets.discard(ws)
