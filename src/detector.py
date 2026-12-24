"""Packets in, detections out. Shared by the live sniffer, simulator and tests."""
import threading
import time

from src.behavior import BehaviorDetector
from src.flow import Flow, FlowTable, Packet
from src.flow_rules import FlowRules
from src.models.ml_engine import MITRE

BLOCK_SCORE = 0.9


def describe(source, detector, prediction, src, dst, **extra):
    return {"type": "detection", "source": source, "detector": detector, "prediction": prediction,
            "src_ip": src, "dst_ip": dst, "score": None, "is_threat": True, "mitre": MITRE.get(prediction),
            "explanation": [], "evidence": {}, "block_recommended": False, "latency_ms": None, **extra}


def score_flow(engine, features, src, dst, source, baseline=None):
    start = time.perf_counter()
    r = engine.predict(features, baseline)
    latency = round((time.perf_counter() - start) * 1000, 2)
    block = r["is_threat"] and r["detector"] == "classifier" and r["score"] >= BLOCK_SCORE
    return describe(source, r["detector"], r["prediction"], src, dst, score=round(r["score"], 4),
                    is_threat=r["is_threat"], mitre=r["mitre"], explanation=r["explanation"],
                    block_recommended=block, latency_ms=latency)


class Detector:
    """Thread-safe: packets arrive on the capture thread, tick() on another."""

    def __init__(self, engine, emit, source="live", baseline=None, on_flow=None):
        self.engine = engine
        self.emit = emit
        self.source = source
        self.baseline = baseline
        self.on_flow = on_flow or self._score  # calibration collects flows instead
        self.flows = FlowTable()
        self.behavior = BehaviorDetector()
        self.rules = FlowRules()
        self.finished: list[Flow] = []
        self.lock = threading.Lock()

    def packet(self, p: Packet):
        with self.lock:
            alerts = self.behavior.add(p)
            done = self.flows.add(p)
            if done and done.established:
                self.finished.append(done)
        self._report(alerts)

    def _report(self, alerts):
        for a in alerts:
            self.emit(describe(self.source, "behavior", a.kind, a.src, a.dst,
                               evidence=a.evidence, block_recommended=a.blockable))

    def _score(self, flow):
        # Without a local baseline the models mislabel most real traffic, so only the rules run.
        if self.source == "live" and self.baseline is None:
            return
        self.emit(score_flow(self.engine, flow.features(), flow.first.src, flow.first.dst,
                             self.source, self.baseline))

    def tick(self, now: float):
        """Score finished flows here so the model never slows packet capture."""
        with self.lock:
            done = self.finished + [f for f in self.flows.expire(now) if f.established]
            self.finished = []
            alerts = self.rules.tick(now, self.flows.flows.values())
        for f in done:
            alerts += self.rules.finished(f)
        self._report(alerts)
        for f in done:
            if f.scorable:
                self.on_flow(f)
