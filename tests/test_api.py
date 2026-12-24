import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from src.api.main import app
from src.api.simulator import DEMO_FLOWS


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def flow(label="BENIGN", **changes):
    return {"features": DEMO_FLOWS[label][0], "src_ip": "203.0.113.5", "dst_ip": "10.0.0.1"} | changes


def test_pages(client):
    assert client.get("/").status_code == 200
    assert client.get("/health").json() == {"status": "ok", "live_capture": False}
    assert client.get("/api/v1/model").json()["dataset"] == "CICIDS2017"


def test_predict_attack(client):
    r = client.post("/api/v1/predict", json=flow("DoS")).json()
    assert (r["prediction"], r["is_threat"], r["source"]) == ("DoS", True, "api")
    assert r["explanation"]


@pytest.mark.parametrize("bad", [
    {"features": [1, 2]},
    {"features": {"fwd_packets": 1}},
    {"features": DEMO_FLOWS["DoS"][0] | {"extra": 1}},
    {"features": DEMO_FLOWS["DoS"][0] | {"fwd_packets": -1}},
    {"features": DEMO_FLOWS["DoS"][0] | {"fwd_packets": "nan"}},
    {"src_ip": "<img src=x onerror=alert(1)>"},
])
def test_bad_input_is_rejected(client, bad):
    assert client.post("/api/v1/predict", json=flow(**bad)).status_code == 422


@pytest.mark.parametrize("kind,expected", [("portscan", "PortScan"), ("synflood", "SYNFlood")])
def test_simulator_over_websocket(client, kind, expected):
    with client.websocket_connect("/ws") as ws:
        assert ws.receive_json() ["active"] is False
        ws.send_json({"action": "simulate", "type": kind})
        event = ws.receive_json()
        while event["prediction"] != expected:
            event = ws.receive_json()
        assert event["source"] == "simulated"


def test_websocket_survives_garbage(client):
    with client.websocket_connect("/ws") as ws:
        ws.receive_json()
        for text in ("not json", "[]", '{"action": "simulate", "type": "nope"}'):
            ws.send_text(text)
            assert ws.receive_json()["type"] == "error"


def test_other_websites_cannot_connect(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws", headers={"origin": "https://evil.example"}) as ws:
            ws.receive_json()
