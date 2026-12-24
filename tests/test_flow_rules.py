from src.flow import Flow, Packet
from src.flow_rules import FlowRules


def connection(ts, dport, sport=5000, reply=100, src="6.6.6.6"):
    dst = "10.0.0.1"
    flow = Flow(first=Packet(ts, src, dst, sport, dport, "TCP", 0, "S"))
    flow.add(flow.first)
    flow.add(Packet(ts, src, dst, sport, dport, "TCP", 50, "PA"))
    flow.add(Packet(ts, dst, src, dport, sport, "TCP", reply, "PA"))
    return flow


def kinds(rules, flows):
    return [a.kind for f in flows for a in rules.finished(f)]


def test_repeated_logins_alert_once():
    assert kinds(FlowRules(), [connection(i, 22) for i in range(40)]) == ["BruteForce"]


def test_occasional_logins_are_quiet():
    assert kinds(FlowRules(), [connection(i * 10, 22) for i in range(40)]) == []


def test_connection_flood_is_not_blockable():
    rules = FlowRules()
    alerts = [a for i in range(300) for a in rules.finished(connection(i * 0.01, 80))]
    assert [(a.kind, a.blockable) for a in alerts] == [("ConnectionFlood", False)]


def test_many_clients_are_not_a_flood():
    assert kinds(FlowRules(), [connection(i * 0.01, 80, src=f"10.1.0.{i % 50}") for i in range(1000)]) == []


def test_slow_dos_needs_many_stalled_connections():
    stalled = [connection(0, 80, i, reply=0) for i in range(60)]
    answered = [connection(0, 80, i, reply=500) for i in range(60)]
    assert [a.kind for a in FlowRules().tick(10, stalled)] == ["SlowDoS"]
    assert FlowRules().tick(2, stalled) == []  # still young
    assert FlowRules().tick(10, stalled[:10]) == []
    assert FlowRules().tick(10, answered) == []


def test_state_is_released():
    rules = FlowRules()
    rules.finished(connection(0, 80))
    rules.tick(1000, [])
    assert not rules.recent


def test_logins_cut_short_by_the_server_still_count(engine):
    from src.detector import Detector
    events = []
    detector = Detector(engine, events.append)
    for i in range(12):
        c, s, t = ("6.6.6.6", 5000 + i), ("10.0.0.1", 22), i * 0.5
        for ts, (a, b), flags in ((t, (c, s), "S"), (t + .01, (s, c), "SA"), (t + .02, (c, s), "A"), (t + .03, (s, c), "FA")):
            detector.packet(Packet(ts, *(a[0], b[0], a[1], b[1]), "TCP", 0, flags))
    detector.tick(10)
    assert [e["prediction"] for e in events] == ["BruteForce"]
