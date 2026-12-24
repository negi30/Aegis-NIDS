"""Scan and SYN-flood detection from half-open connections.

These attacks spread over many tiny flows, so no single flow looks wrong. We
count connection attempts that never complete a handshake inside a sliding
window. Completed connections are removed, so a busy browser does not add up.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass

from src.flow import Packet


@dataclass(frozen=True)
class BehaviorAlert:
    kind: str
    src: str
    dst: str
    evidence: dict
    blockable: bool  # False when no single source is responsible


class BehaviorDetector:
    def __init__(self, window=10.0, scan_ports=50, sweep_hosts=50, flood_syns=300,
                 cooldown=60.0, max_attempts=100_000):
        self.window = window
        self.scan_ports = scan_ports
        self.sweep_hosts = sweep_hosts
        self.flood_syns = flood_syns
        self.cooldown = cooldown
        self.max_attempts = max_attempts
        self.attempts: dict[tuple, float] = {}  # (src, sport, dst, dport) -> time, oldest first
        self.ports = defaultdict(Counter)    # (src, dst)   -> ports tried
        self.hosts = defaultdict(Counter)    # (src, dport) -> hosts tried
        self.sources = defaultdict(Counter)  # (dst, dport) -> sources
        self.pending = Counter()             # (dst, dport) -> half-open total
        self.alerted: dict[tuple, float] = {}

    def _groups(self, attempt):
        src, _, dst, dport = attempt
        return ((self.ports, (src, dst), dport), (self.hosts, (src, dport), dst),
                (self.sources, (dst, dport), src))

    def _forget(self, attempt):
        if self.attempts.pop(attempt, None) is None:
            return
        for table, key, item in self._groups(attempt):
            table[key][item] -= 1
            if table[key][item] <= 0:
                del table[key][item]
            if not table[key]:
                del table[key]
        target = attempt[2:]
        self.pending[target] -= 1
        if self.pending[target] <= 0:
            del self.pending[target]

    def _expire(self, now):
        while self.attempts:
            oldest = next(iter(self.attempts))
            if now - self.attempts[oldest] <= self.window and len(self.attempts) < self.max_attempts:
                break
            self._forget(oldest)
        if len(self.alerted) > 1000:
            self.alerted = {k: t for k, t in self.alerted.items() if now - t < self.cooldown}

    def _alert(self, now, kind, src, dst, evidence, blockable, target):
        key = (kind, target)
        if now - self.alerted.get(key, float("-inf")) < self.cooldown:
            return []
        self.alerted[key] = now
        return [BehaviorAlert(kind, src, dst, {**evidence, "window_s": self.window}, blockable)]

    def add(self, p: Packet) -> list[BehaviorAlert]:
        if p.proto != "TCP":
            return []
        self._expire(p.ts)
        attempt = (p.src, p.sport, p.dst, p.dport)
        if "S" not in p.flags:
            # The client's ACK completes the handshake. A RST does not.
            if "A" in p.flags and "R" not in p.flags:
                self._forget(attempt)
            return []
        if "A" in p.flags or attempt in self.attempts:
            return []

        self.attempts[attempt] = p.ts
        for table, key, item in self._groups(attempt):
            table[key][item] += 1
        target = (p.dst, p.dport)
        self.pending[target] += 1

        alerts = []
        ports = len(self.ports[(p.src, p.dst)])
        if ports >= self.scan_ports:
            alerts += self._alert(p.ts, "PortScan", p.src, p.dst,
                                  {"distinct_ports": ports}, True, (p.src, p.dst))
        hosts = len(self.hosts[(p.src, p.dport)])
        if hosts >= self.sweep_hosts:
            alerts += self._alert(p.ts, "HostSweep", p.src, p.dst,
                                  {"distinct_hosts": hosts, "port": p.dport}, True, (p.src, p.dport))
        half_open = self.pending[target]
        if half_open >= self.flood_syns:
            sources = self.sources[target]
            top, count = sources.most_common(1)[0]
            alerts += self._alert(p.ts, "SYNFlood", top, p.dst,
                                  {"half_open": half_open, "distinct_sources": len(sources), "port": p.dport},
                                  count / half_open >= 0.8, target)
        return alerts
