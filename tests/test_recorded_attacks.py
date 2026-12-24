"""Real nmap, hping3, SSH brute force, slowloris and curl traffic from tests/lab."""
from pathlib import Path

import pytest

from src.detector import Detector
from src.models.baseline import Baseline
from src.pcap import normal_flows, replay

FIXTURES = Path(__file__).parent / "fixtures"
NORMAL_HOST = ".10"
EXPECTED = {".21": "PortScan", ".22": "PortScan", ".23": "BruteForce", ".24": "SlowDoS",
            ".25": "ConnectionFlood", ".26": "SYNFlood"}


@pytest.fixture(scope="module")
def baseline():
    return Baseline.fit(normal_flows(FIXTURES / "benign.pcap.gz"))


@pytest.fixture(scope="module")
def events(engine, baseline):
    out = []
    replay(FIXTURES / "attacks.pcap.gz", Detector(engine, out.append, baseline=baseline))
    return out


@pytest.mark.parametrize("host,attack", EXPECTED.items())
def test_attack_is_named(events, host, attack):
    assert attack in {e["prediction"] for e in events if e["src_ip"].endswith(host)}


def test_normal_host_is_left_alone(events):
    mine = [e for e in events if e["src_ip"].endswith(NORMAL_HOST)]
    assert len(mine) > 100
    assert not any(e["is_threat"] and e["detector"] != "anomaly" for e in mine)
    assert not any(e["block_recommended"] for e in mine)
    assert sum(e["is_threat"] for e in mine) / len(mine) < 0.08


def test_rules_work_without_a_baseline(engine):
    out = []
    replay(FIXTURES / "attacks.pcap.gz", Detector(engine, out.append))
    assert {e["detector"] for e in out} == {"behavior"}
    assert {e["prediction"] for e in out} == set(EXPECTED.values())


def test_baseline_refuses_too_little_data():
    with pytest.raises(ValueError, match="at least"):
        Baseline.fit([])
