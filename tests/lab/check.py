"""Pass/fail for a live lab run:  python tests/lab/check.py data/lab/attacks.jsonl"""
import json
import sys

EXPECTED = {"21": "PortScan", "22": "PortScan", "23": "BruteForce", "24": "SlowDoS", "25": "ConnectionFlood", "26": "SYNFlood"}
events = [e for e in map(json.loads, open(sys.argv[1])) if e["type"] == "detection"]
by_host = {}
for e in events:
    by_host.setdefault(e["src_ip"].rsplit(".", 1)[1], []).append(e)
ok = True
for host, attack in EXPECTED.items():
    found = any(e["prediction"] == attack for e in by_host.get(host, []))
    ok &= found
    print(f"{'caught' if found else 'MISSED'}  {attack} (.{host})")
normal = by_host.get("10", [])
alerts = [e for e in normal if e["is_threat"] and e["detector"] != "anomaly"]
hints = sum(e["detector"] == "anomaly" for e in normal)
ok &= bool(normal) and not alerts
print(f"normal traffic: {len(normal)} flows, {len(alerts)} false alerts, {hints} anomaly hints")
sys.exit(not ok)
