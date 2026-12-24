"""Learn this network's normal traffic.

    sudo tcpdump -i en0 -s 100 -w normal.pcap     # let it run during ordinary use
    python -m scripts.calibrate normal.pcap
"""
import argparse

from src.models.baseline import BASELINE_PATH, Baseline
from src.pcap import normal_flows

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("--out", default=BASELINE_PATH)
    args = ap.parse_args()
    rows = normal_flows(args.pcap)
    try:
        Baseline.fit(rows).save(args.out)
    except ValueError as e:
        raise SystemExit(str(e))
    print(f"Baseline from {len(rows)} flows saved to {args.out}")
