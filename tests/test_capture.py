"""Real packet bytes through the same path live traffic takes."""
from scapy.all import DNS, IP, TCP, UDP, Ether, IPv6, Raw, rdpcap, wrpcap

from src.api.sniffer import parse
from src.detector import Detector


def test_parse_ignores_ethernet_padding():
    raw = bytes(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1, dport=2, flags="A")) + b"\0" * 6
    p = parse(Ether(raw))
    assert (p.payload, p.flags) == (0, "A")


def test_parse_payload_sizes_and_other_traffic():
    assert parse(Ether(bytes(Ether() / IP() / TCP(options=[("NOP", None)] * 4) / Raw(b"x" * 100)))).payload == 100
    assert parse(Ether(bytes(Ether() / IPv6() / UDP() / Raw(b"x" * 30)))).payload == 30
    assert parse(Ether() / Raw(b"hi")) is None


def run_pcap(engine, tmp_path, packets):
    path = str(tmp_path / "t.pcap")
    wrpcap(path, packets)
    events = []
    detector = Detector(engine, events.append, source="pcap")
    last = 0
    for pkt in rdpcap(path):
        p = parse(pkt)
        detector.packet(p)
        last = p.ts
    detector.tick(last + 200)
    return events


def at(ts, pkt):
    pkt = Ether() / pkt
    pkt.time = ts
    return pkt


def test_scan_pcap_is_detected(engine, tmp_path):
    packets = [at(1000 + i * 0.01, IP(src="6.6.6.6", dst="10.0.0.1") / TCP(sport=4444, dport=i + 1, flags="S")) for i in range(200)]
    events = run_pcap(engine, tmp_path, packets)
    assert [e["prediction"] for e in events] == ["PortScan"]
    assert events[0]["block_recommended"]


def test_dns_pcap_is_not_classified_as_attack(engine, tmp_path):
    a, b = "10.0.0.5", "10.0.0.1"
    packets = []
    for n in range(2):
        packets.append(at(1000 + n * 0.01, IP(src=a, dst=b) / UDP(sport=5353, dport=53) / DNS()))
        packets.append(at(1000.02 + n * 0.01, IP(src=b, dst=a) / UDP(sport=53, dport=5353) / DNS() / Raw(b"x" * 80)))
    events = run_pcap(engine, tmp_path, packets)
    assert len(events) == 1
    assert not events[0]["block_recommended"] and events[0]["detector"] != "behavior"
