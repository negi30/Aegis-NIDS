"""Run detection over a recorded capture, using packet timestamps as the clock."""
from scapy.utils import PcapReader

from src.api.sniffer import parse
from src.detector import Detector


def replay(path, detector: Detector):
    now = next_tick = None
    with PcapReader(str(path)) as packets:
        for raw in packets:
            p = parse(raw)
            if p is None:
                continue
            detector.packet(p)
            now = p.ts
            if next_tick is None or now >= next_tick:
                detector.tick(now)
                next_tick = now + 1
    if now is not None:
        detector.tick(now + detector.flows.active_timeout + 1)  # flush what is still open


def normal_flows(path) -> list[dict]:
    rows = []
    detector = Detector(None, lambda event: None, on_flow=lambda flow: rows.append(flow.features()))
    replay(path, detector)
    return rows
