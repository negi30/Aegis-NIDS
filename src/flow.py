"""Packets -> bidirectional flows -> the model's features.

FEATURES is the only definition of the model's input. Training reads these
columns from CICIDS2017 and the live sniffer computes the same quantities, in
the same units (microseconds, payload bytes, sample standard deviation).
"""
import statistics
from dataclasses import dataclass, field

# our name -> CICIDS2017 (CICFlowMeter) column
FEATURES = {
    "flow_duration_us": "Flow Duration",
    "fwd_packets": "Total Fwd Packets",
    "bwd_packets": "Total Backward Packets",
    "fwd_bytes": "Total Length of Fwd Packets",
    "bwd_bytes": "Total Length of Bwd Packets",
    "fwd_len_max": "Fwd Packet Length Max",
    "fwd_len_mean": "Fwd Packet Length Mean",
    "fwd_len_std": "Fwd Packet Length Std",
    "bwd_len_max": "Bwd Packet Length Max",
    "bwd_len_mean": "Bwd Packet Length Mean",
    "bwd_len_std": "Bwd Packet Length Std",
    "bytes_per_s": "Flow Bytes/s",
    "packets_per_s": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "flow_iat_max": "Flow IAT Max",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "fwd_iat_max": "Fwd IAT Max",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "bwd_iat_max": "Bwd IAT Max",
}
FEATURE_NAMES = list(FEATURES)

# Ethernet pads short frames, which CICFlowMeter counted as up to 6 payload bytes.
MAX_PADDING = 6
MIN_PACKETS = 4


def is_scorable(fwd_len_max, bwd_packets, total_packets):
    """The model only sees two-way flows that carry client data.

    Empty connections and teardown fragments look the same whether or not they
    are malicious; scans and floods are handled by BehaviorDetector instead.
    Works on scalars and on pandas columns.
    """
    return (fwd_len_max > MAX_PADDING) & (bwd_packets >= 1) & (total_packets >= MIN_PACKETS)


@dataclass(frozen=True)
class Packet:
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: str  # "TCP" or "UDP"
    payload: int = 0
    flags: str = ""  # TCP flags as scapy prints them, e.g. "S", "SA", "FA"


def _stats(values):
    """max, mean, sample std"""
    if not values:
        return 0.0, 0.0, 0.0
    std = statistics.stdev(values) if len(values) > 1 else 0.0
    return float(max(values)), statistics.fmean(values), std


def _gaps_us(times):
    return [max(0.0, (b - a) * 1e6) for a, b in zip(times, times[1:])]


@dataclass
class Flow:
    first: Packet  # its sender is the "forward" side
    fwd: list = field(default_factory=list)  # (timestamp, payload bytes)
    bwd: list = field(default_factory=list)
    last_ts: float = 0.0

    def add(self, p: Packet):
        forward = (p.src, p.sport) == (self.first.src, self.first.sport)
        (self.fwd if forward else self.bwd).append((p.ts, p.payload))
        self.last_ts = max(self.last_ts, p.ts)

    @property
    def packet_count(self):
        return len(self.fwd) + len(self.bwd)

    @property
    def established(self):
        """The server answered and the client carried on."""
        return len(self.fwd) >= 2 and len(self.bwd) >= 1

    @property
    def scorable(self):
        fwd_max = max((n for _, n in self.fwd), default=0)
        return bool(is_scorable(fwd_max, len(self.bwd), self.packet_count))

    def features(self) -> dict:
        fwd_len = [n for _, n in self.fwd]
        bwd_len = [n for _, n in self.bwd]
        fwd_t = [t for t, _ in self.fwd]
        bwd_t = [t for t, _ in self.bwd]
        times = sorted(fwd_t + bwd_t)
        duration = max(0.0, (times[-1] - times[0]) * 1e6)
        seconds = duration / 1e6
        fmax, fmean, fstd = _stats(fwd_len)
        bmax, bmean, bstd = _stats(bwd_len)
        imax, imean, istd = _stats(_gaps_us(times))
        fimax, fimean, fistd = _stats(_gaps_us(fwd_t))
        bimax, bimean, bistd = _stats(_gaps_us(bwd_t))
        total = sum(fwd_len) + sum(bwd_len)
        return {
            "flow_duration_us": duration,
            "fwd_packets": len(fwd_len),
            "bwd_packets": len(bwd_len),
            "fwd_bytes": sum(fwd_len),
            "bwd_bytes": sum(bwd_len),
            "fwd_len_max": fmax, "fwd_len_mean": fmean, "fwd_len_std": fstd,
            "bwd_len_max": bmax, "bwd_len_mean": bmean, "bwd_len_std": bstd,
            "bytes_per_s": total / seconds if seconds else 0.0,
            "packets_per_s": len(times) / seconds if seconds else 0.0,
            "flow_iat_mean": imean, "flow_iat_std": istd, "flow_iat_max": imax,
            "fwd_iat_mean": fimean, "fwd_iat_std": fistd, "fwd_iat_max": fimax,
            "bwd_iat_mean": bimean, "bwd_iat_std": bistd, "bwd_iat_max": bimax,
        }


class FlowTable:
    """Groups packets into flows. Not thread-safe; the caller holds a lock."""

    def __init__(self, idle_timeout=30.0, active_timeout=120.0, max_flows=20_000, max_packets=5_000):
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.max_flows = max_flows
        self.max_packets = max_packets
        self.flows: dict[tuple, Flow] = {}
        self.dropped = 0

    @staticmethod
    def _key(p: Packet):
        a, b = (p.src, p.sport), (p.dst, p.dport)
        return (p.proto, *((a, b) if a <= b else (b, a)))

    def add(self, p: Packet) -> Flow | None:
        """Record a packet; return the flow if this packet completed it."""
        key = self._key(p)
        flow = self.flows.get(key)
        if flow is None:
            # Joining a TCP connection midway would give a wrong direction and
            # duration, so only start on the client's SYN.
            if p.proto == "TCP" and not ("S" in p.flags and "A" not in p.flags):
                return None
            if len(self.flows) >= self.max_flows:
                self.dropped += 1
                return None
            flow = self.flows[key] = Flow(first=p)
        flow.add(p)
        # CICFlowMeter closes a flow at the first FIN, so we do too.
        ended = p.proto == "TCP" and ("F" in p.flags or "R" in p.flags)
        if ended or flow.packet_count >= self.max_packets:
            return self.flows.pop(key)
        return None

    def expire(self, now: float) -> list[Flow]:
        done = [
            k for k, f in self.flows.items()
            if now - f.last_ts > self.idle_timeout or now - f.first.ts > self.active_timeout
        ]
        return [self.flows.pop(k) for k in done]
