"""Live capture with scapy."""
import logging
import threading
import time

from scapy.all import IP, TCP, UDP, AsyncSniffer, IPv6

from src.detector import Detector
from src.flow import Packet
from src.models.baseline import Baseline

log = logging.getLogger("aegis.sniffer")
UI_PACKETS_PER_SECOND = 20


def parse(pkt) -> Packet | None:
    if IP in pkt:
        ip = pkt[IP]
        ip_payload = ip.len - ip.ihl * 4 if ip.len else len(ip.payload)
    elif IPv6 in pkt:
        ip = pkt[IPv6]
        ip_payload = ip.plen if ip.plen else len(ip.payload)
    else:
        return None
    # Payload comes from the IP length, so Ethernet padding is not counted.
    if TCP in pkt:
        l4 = pkt[TCP]
        header = l4.dataofs * 4 if l4.dataofs else len(l4) - len(l4.payload)
        return Packet(float(pkt.time), ip.src, ip.dst, l4.sport, l4.dport, "TCP",
                      max(0, ip_payload - header), str(l4.flags))
    if UDP in pkt:
        l4 = pkt[UDP]
        return Packet(float(pkt.time), ip.src, ip.dst, l4.sport, l4.dport, "UDP", max(0, ip_payload - 8))
    return None


class LiveSniffer:
    def __init__(self, engine, emit, iface=None, baseline=None):
        self.engine = engine
        self.emit = emit
        self.iface = iface
        self.baseline = baseline or Baseline.load()
        self.lock = threading.Lock()
        self.capture = None
        self.stopping = threading.Event()
        self.detector = None
        self._second, self._shown = 0, 0

    @property
    def running(self):
        return self.capture is not None

    def status(self):
        return {"type": "status", "active": self.running, "calibrated": self.baseline is not None}

    def _on_packet(self, pkt):
        p = parse(pkt)
        if p is None:
            return
        self.detector.packet(p)
        if int(p.ts) != self._second:
            self._second, self._shown = int(p.ts), 0
        if self._shown < UI_PACKETS_PER_SECOND:  # the feed is a sample; detection sees everything
            self._shown += 1
            self.emit({"type": "raw_packet", "src": f"{p.src}:{p.sport}", "dst": f"{p.dst}:{p.dport}",
                       "proto": p.proto, "len": len(pkt)})

    def _tick(self, stopping, detector):
        while not stopping.wait(1):
            try:
                detector.tick(time.time())
            except Exception:
                log.exception("Scoring failed")

    def start(self):
        with self.lock:
            if self.capture:
                return
            self.detector = Detector(self.engine, self.emit, baseline=self.baseline)
            ready = threading.Event()
            capture = AsyncSniffer(prn=self._on_packet, store=False, iface=self.iface, started_callback=ready.set)
            capture.start()
            # An unprivileged capture dies in its thread without calling back.
            deadline = time.time() + 5
            while not ready.is_set() and capture.thread.is_alive() and time.time() < deadline:
                time.sleep(0.05)
            if not ready.is_set():
                self.emit({"type": "error", "msg": "Could not capture packets. Run the server with sudo."})
                return
            self.capture = capture
            self.stopping = threading.Event()
            threading.Thread(target=self._tick, args=(self.stopping, self.detector), daemon=True).start()
        self.emit(self.status())

    def stop(self):
        with self.lock:
            if not self.capture:
                return
            self.stopping.set()
            if self.capture.running:
                self.capture.stop(join=False)
            self.capture = None
        self.emit(self.status())
