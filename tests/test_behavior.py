import random

from src.api.simulator import flood_packets, scan_packets
from src.behavior import BehaviorDetector
from src.flow import Packet


def feed(detector, packets):
    return [a for p in packets for a in detector.add(p)]


def handshake(ts, src, sport, dst, dport):
    return [Packet(ts, src, dst, sport, dport, "TCP", 0, "S"),
            Packet(ts + 0.02, dst, src, dport, sport, "TCP", 0, "SA"),
            Packet(ts + 0.04, src, dst, sport, dport, "TCP", 0, "A")]


def test_port_scan_alerts_once():
    alerts = feed(BehaviorDetector(), scan_packets("6.6.6.6", "10.0.0.1", 1000))
    assert [(a.kind, a.src, a.blockable) for a in alerts] == [("PortScan", "6.6.6.6", True)]


def test_scan_answered_with_resets_is_detected():
    packets = []
    for p in scan_packets("6.6.6.6", "10.0.0.1"):
        packets += [p, Packet(p.ts, p.dst, p.src, p.dport, p.sport, "TCP", 0, "RA")]
    assert [a.kind for a in feed(BehaviorDetector(), packets)] == ["PortScan"]


def test_host_sweep():
    packets = [Packet(i * 0.01, "6.6.6.6", f"10.0.0.{i}", 4000, 22, "TCP", 0, "S") for i in range(1, 100)]
    assert [a.kind for a in feed(BehaviorDetector(), packets)] == ["HostSweep"]


def test_syn_flood_from_one_source_is_blockable():
    alerts = feed(BehaviorDetector(), flood_packets("6.6.6.6", "10.0.0.1"))
    assert [(a.kind, a.blockable) for a in alerts] == [("SYNFlood", True)]


def test_spoofed_flood_is_detected_but_blames_nobody():
    packets = [Packet(i * 0.005, f"7.7.{i // 250}.{i % 250}", "10.0.0.1", 1024 + i, 80, "TCP", 0, "S") for i in range(400)]
    assert [(a.kind, a.blockable) for a in feed(BehaviorDetector(), packets)] == [("SYNFlood", False)]


def test_busy_legitimate_traffic_is_quiet():
    packets = []
    for i in range(1000):  # 200 completed connections/s to one server
        packets += handshake(i * 0.005, "10.0.0.5", 2000 + i, "10.0.0.1", 443)
    for i in range(200):  # one browser reaching many hosts
        packets += handshake(i * 0.02, "10.0.0.6", 9000 + i, f"20.0.0.{i}", 443)
    assert feed(BehaviorDetector(), sorted(packets, key=lambda p: p.ts)) == []


def test_slow_attempts_outside_window_are_forgotten():
    packets = [Packet(i * 1.0, "10.0.0.5", "10.0.0.1", 4000, i + 1, "TCP", 0, "S") for i in range(200)]
    detector = BehaviorDetector()
    assert feed(detector, packets) == []
    assert len(detector.attempts) <= 12


def test_state_is_bounded_and_fully_released():
    detector = BehaviorDetector(max_attempts=500)
    rnd = random.Random(0)
    for i in range(5000):
        detector.add(Packet(i * 1e-4, f"8.8.{rnd.randrange(250)}.{rnd.randrange(250)}", "10.0.0.1", i, 80, "TCP", 0, "S"))
        assert len(detector.attempts) <= 500
    detector.add(Packet(1000.0, "9.9.9.9", "10.0.0.1", 1, 80, "TCP", 0, "S"))
    assert len(detector.attempts) == len(detector.sources) == len(detector.ports) == len(detector.hosts) == 1
