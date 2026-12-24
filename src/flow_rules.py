"""Rules over whole connections: repeated logins, connection floods, slow HTTP.

Each connection looks ordinary on its own. The pattern is one source making
many of them to one service.
"""
from collections import Counter, defaultdict, deque

from src.behavior import BehaviorAlert

LOGIN_PORTS = {21, 22, 23, 445, 1433, 3306, 3389, 5432, 5900}


class FlowRules:
    def __init__(self, logins=10, login_window=60.0, connections=150, connection_window=10.0,
                 stalled=40, stalled_age=5.0, cooldown=60.0):
        self.logins, self.login_window = logins, login_window
        self.connections, self.connection_window = connections, connection_window
        self.stalled, self.stalled_age = stalled, stalled_age
        self.cooldown = cooldown
        self.recent = defaultdict(deque)  # (src, dst, dport) -> end times
        self.alerted = {}

    def _alert(self, now, kind, key, evidence, blockable):
        if now - self.alerted.get((kind, key), float("-inf")) < self.cooldown:
            return []
        self.alerted[(kind, key)] = now
        src, dst, dport = key
        return [BehaviorAlert(kind, src, dst, {**evidence, "port": dport}, blockable)]

    def finished(self, flow):
        """Call for every established flow, including ones the server cut short:
        SSH servers drop clients early after repeated failures."""
        p = flow.first
        if p.proto != "TCP":
            return []
        key, now = (p.src, p.dst, p.dport), flow.last_ts
        login = p.dport in LOGIN_PORTS
        window, limit = ((self.login_window, self.logins) if login
                         else (self.connection_window, self.connections))
        times = self.recent[key]
        times.append(now)
        while now - times[0] > window:
            times.popleft()
        if len(times) < limit:
            return []
        # A busy proxy also opens many connections, so floods are left to an analyst.
        return self._alert(now, "BruteForce" if login else "ConnectionFlood", key,
                           {"connections": len(times), "window_s": window}, login)

    def tick(self, now, open_flows):
        waiting = Counter()
        for f in open_flows:
            # Client keeps sending, server has never had enough to answer.
            if (f.first.proto == "TCP" and now - f.first.ts >= self.stalled_age and f.bwd
                    and sum(n for _, n in f.fwd) > 0 and not any(n for _, n in f.bwd)):
                waiting[(f.first.src, f.first.dst, f.first.dport)] += 1
        alerts = []
        for key, count in waiting.items():
            if count >= self.stalled:
                alerts += self._alert(now, "SlowDoS", key, {"stalled_connections": count}, True)
        for key in [k for k, t in self.recent.items() if now - t[-1] > self.login_window]:
            del self.recent[key]
        self.alerted = {k: t for k, t in self.alerted.items() if now - t < self.cooldown}
        return alerts
