"""Dashboard simulator: real held-out CICIDS2017 flows and synthetic scan/flood packets."""
import json
import random
import time

from src.detector import Detector, score_flow
from src.flow import Packet
from src.models.ml_engine import MODEL_DIR

DEMO_FLOWS = json.loads((MODEL_DIR / "demo_flows.json").read_text())
REPLAYS = {"normal": "BENIGN", "dos": "DoS", "bruteforce": "BruteForce", "bot": "Bot", "webattack": "WebAttack"}
KINDS = [*REPLAYS, "portscan", "synflood"]


def scan_packets(src, dst, ports=100, start=0.0):
    return [Packet(start + i * 0.01, src, dst, 40000, i + 1, "TCP", 0, "S") for i in range(ports)]


def flood_packets(src, dst, count=400, start=0.0):
    return [Packet(start + i * 0.005, src, dst, 1024 + i, 80, "TCP", 0, "S") for i in range(count)]


def simulate(engine, kind) -> list[dict]:
    src, dst = f"203.0.113.{random.randint(1, 254)}", "192.0.2.10"  # documentation addresses
    if kind in REPLAYS:
        label = REPLAYS[kind]
        event = score_flow(engine, random.choice(DEMO_FLOWS[label]), src, dst, "simulated")
        return [{**event, "true_label": label}]
    if kind in ("portscan", "synflood"):
        events = []
        detector = Detector(engine, events.append, source="simulated")
        for p in (scan_packets if kind == "portscan" else flood_packets)(src, dst, start=time.time()):
            detector.packet(p)
        return events
    raise ValueError(f"unknown simulation {kind!r}")
