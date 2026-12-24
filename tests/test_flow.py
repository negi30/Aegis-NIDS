import statistics

import pytest

from src.flow import FEATURE_NAMES, Flow, FlowTable, Packet

C, S = ("10.0.0.1", 5000), ("10.0.0.2", 80)


def pkt(ts, forward=True, payload=0, flags="A", proto="TCP"):
    (src, sport), (dst, dport) = (C, S) if forward else (S, C)
    return Packet(ts, src, dst, sport, dport, proto, payload, flags)


def test_features_match_hand_calculation():
    packets = [pkt(0.0, flags="S"), pkt(0.1, False, flags="SA"), pkt(0.3, payload=100), pkt(1.0, False, 500)]
    flow = Flow(first=packets[0])
    for p in packets:
        flow.add(p)
    f = flow.features()
    assert list(f) == FEATURE_NAMES
    assert f["flow_duration_us"] == pytest.approx(1_000_000)
    assert (f["fwd_packets"], f["bwd_packets"], f["fwd_bytes"], f["bwd_bytes"]) == (2, 2, 100, 500)
    assert (f["fwd_len_max"], f["fwd_len_mean"]) == (100, 50)
    assert f["fwd_len_std"] == pytest.approx(statistics.stdev([0, 100]))
    assert f["bytes_per_s"] == pytest.approx(600)
    assert f["packets_per_s"] == pytest.approx(4)
    assert f["flow_iat_mean"] == pytest.approx(1_000_000 / 3)
    assert f["flow_iat_max"] == pytest.approx(700_000)
    assert f["fwd_iat_mean"] == pytest.approx(300_000)
    assert f["bwd_iat_mean"] == pytest.approx(900_000)


def test_zero_duration_flow_has_finite_rates():
    flow = Flow(first=pkt(1.0))
    flow.add(pkt(1.0))
    assert flow.features()["bytes_per_s"] == 0


def test_both_directions_are_one_flow_closed_by_fin():
    table = FlowTable()
    assert table.add(pkt(0, flags="S")) is None
    assert table.add(pkt(0.1, False, flags="SA")) is None
    assert table.add(pkt(0.2, payload=50, flags="PA")) is None
    flow = table.add(pkt(0.3, False, flags="FA"))
    assert flow.scorable and flow.first.src == C[0]
    assert not table.flows


def test_connection_joined_midway_is_ignored():
    table = FlowTable()
    table.add(pkt(0, False, 500, "PA"))
    assert not table.flows


def test_udp_flow_expires_when_idle():
    table = FlowTable(idle_timeout=5)
    for t in range(4):
        table.add(pkt(t, t % 2 == 0, 40, "", "UDP"))
    assert table.expire(7) == []
    assert table.expire(9)[0].scorable


def test_long_flow_is_cut_at_active_timeout():
    table = FlowTable(idle_timeout=30, active_timeout=120)
    table.add(pkt(0, flags="S"))
    table.add(pkt(119, payload=10))
    assert len(table.expire(121)) == 1


def test_table_is_bounded():
    table = FlowTable(max_flows=10)
    for port in range(20):
        table.add(Packet(0, "1.1.1.1", "2.2.2.2", port, 80, "TCP", 0, "S"))
    assert len(table.flows) == 10 and table.dropped == 10


@pytest.mark.parametrize("fwd,bwd,payload,expected", [(3, 1, 0, False), (4, 0, 50, False), (2, 1, 50, False), (2, 2, 50, True)])
def test_only_two_way_flows_with_data_are_scorable(fwd, bwd, payload, expected):
    flow = Flow(first=pkt(0))
    for i in range(fwd):
        flow.add(pkt(i, payload=payload))
    for i in range(bwd):
        flow.add(pkt(i, False))
    assert flow.scorable is expected
