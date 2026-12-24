"""Print detections in a capture:  python -m scripts.analyze_pcap traffic.pcap"""
import argparse
from collections import Counter

from src.detector import Detector
from src.models.baseline import BASELINE_PATH, Baseline
from src.models.ml_engine import MLEngine
from src.pcap import replay


def summarize(events):
    return Counter((e["src_ip"], e["detector"], e["prediction"], e["block_recommended"])
                   for e in events if e["type"] == "detection")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pcap")
    ap.add_argument("--baseline", default=BASELINE_PATH)
    args = ap.parse_args()
    baseline = Baseline.load(args.baseline)
    print("Baseline:", "local" if baseline else "none, so rules only (run scripts.calibrate to enable the ML tiers)")
    events = []
    replay(args.pcap, Detector(MLEngine(), events.append, baseline=baseline))
    for (src, detector, prediction, block), n in sorted(summarize(events).items()):
        print(f"{n:6}  {src:16} {prediction:16} {detector:11} {'BLOCK RECOMMENDED' if block else ''}")
