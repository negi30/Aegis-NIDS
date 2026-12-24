"""Runs the real sniffer inside the lab and writes its events to a file."""
import json
import sys
import time

from src.api.sniffer import LiveSniffer
from src.models.baseline import Baseline
from src.models.ml_engine import MLEngine

with open(sys.argv[2], "w") as out:
    def emit(event):
        if event["type"] != "raw_packet":
            out.write(json.dumps(event) + "\n")
            out.flush()

    sniffer = LiveSniffer(MLEngine(), emit, "eth0", Baseline.load("/out/baseline.joblib"))
    sniffer.start()
    time.sleep(float(sys.argv[1]))
    sniffer.stop()
