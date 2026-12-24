# Aegis-NIDS

A hybrid network intrusion detection system. It captures live packets, detects attacks with behaviour rules and machine learning, and explains each result on a real-time dashboard.

![Python](https://img.shields.io/badge/Python-3.12+-blue.svg)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

```mermaid
flowchart LR
    A[Live packets or pcap] --> B[Half-open connection rules]
    A --> C[Flow table]
    C --> D[Connection rules]
    C -->|22 features| E{Fits local baseline?}
    E -->|yes| N[Normal]
    E -->|no| F[Random forest]
    F -->|attack| H[SHAP explanation]
    F -->|not a known attack| G[Anomaly hint]
    B & D & G & H --> W[WebSocket dashboard]
```

## What it detects

| Attack | How |
|---|---|
| Port scan, host sweep, SYN flood | Connection attempts that never complete, in a 10 s window |
| Login brute force, connection flood, slow HTTP DoS | Many connections from one source to one service |
| DoS, brute force, bot, web attack flows | Random forest trained on CICIDS2017, explained with SHAP |
| Unusual flows | Gaussian mixture model of normal traffic; low-severity hints only |

Aegis only detects. It recommends sources to block but never changes your firewall.

## Results

### Live attacks

`tests/lab` runs real tools against the live sniffer in a private Docker network, alongside normal browsing, downloads, DNS and SSH. Over the final four runs:

- **Attacks:** 24 of 24 caught. Each run had `nmap -sS`, `nmap -sT`, SSH brute force, slowloris, an HTTP connection flood and an `hping3` SYN flood.
- **Normal traffic:** 1 false alert (from the classifier) and 15 low-severity anomaly hints in 575 flows.

The lab is small, and the rules were tuned on earlier runs of the same attacks. In some earlier runs the brute-force script quit after about 9 to 16 attempts and was missed: fewer than 10 login connections a minute stays under the rule.

### CICIDS2017, 5,442 held-out flows

| Class | Precision | Recall | Flows |
|---|---|---|---|
| Benign | 0.996 | 0.999 | 2,499 |
| DoS | 0.999 | 0.997 | 2,482 |
| Brute force | 0.996 | 1.000 | 276 |
| Bot | 1.000 | 0.993 | 148 |
| Web attack | 0.944 | 0.919 | 37 |

Attack recall is 99.7% at a 0.12% false positive rate. Duplicates were removed before splitting, and thresholds were set on a separate validation split.

### Unseen attacks

With an attack family left out of training, the classifier finds almost none of it (0–3%). The anomaly tier does better, but it is unstable. Over five random seeds, at about 2% false positives, it flagged:

| DoS | Brute force | Bot | Web attack |
|---|---|---|---|
| 67–98% | 42–99% | 6–97% | 44–50% |

Treat it as a hint, not as zero-day detection.

## Lessons from testing

- **High dataset scores did not carry over to live traffic.** With no local baseline, the models flagged about 85% of normal lab flows. A baseline from 159 local flows cut that to about 2–4%. So the ML tiers stay off in live mode until you calibrate.
- **Most "web attack" flows in the dataset sample are empty.** They have no payload, so a model learns "idle connection", not "web attack". Aegis only trains on and scores two-way flows that carry data.

## Run it

```bash
pip install -r requirements.txt
sudo python3 -m uvicorn src.api.main:app --port 8080   # sudo is for packet capture
```

Open http://localhost:8080. **Live Tap** starts capturing. The simulator buttons replay real held-out CICIDS2017 flows, or synthetic scan and flood packets, and need no sudo. Set `AEGIS_IFACE` to choose a network interface.

**Calibrate** to turn on the ML tiers. Record at least 100 normal flows while nothing is attacking you, then restart the server:

```bash
sudo tcpdump -i en0 -s 100 -w normal.pcap
python -m scripts.calibrate normal.pcap
```

**Analyse a recording:**

```bash
python -m scripts.analyze_pcap traffic.pcap
```

**Retrain:**

```bash
python -m scripts.train_pipeline CICIDS2017.csv
```

## Test

```bash
pip install -r requirements-dev.txt
pytest                                      # includes recorded traffic from real attack tools

# Live exam (needs Docker): calibrate on normal traffic, then attack
tests/lab/run.sh record benign
python -m scripts.calibrate data/lab/benign.pcap --out data/lab/baseline.joblib
tests/lab/run.sh live attacks
python tests/lab/check.py data/lab/attacks.jsonl
```

## Limitations

- The dashboard and API have no login. Keep them on localhost.
- Payloads are not inspected, so a single malicious request is not detected. There is no UDP scan rule.
- Slow or widely distributed attacks can stay under the thresholds, and source addresses can be spoofed.
- An attack that looks like your baseline is treated as normal by the ML tiers. The rules still apply.
- The training sample has no timestamps, so the split is random rather than by day, which tends to flatter the scores.

## Credits

Trained on a sample of [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) from the Canadian Institute for Cybersecurity (Sharafaldin, Lashkari and Ghorbani, ICISSP 2018), as distributed with [Western OC2 Lab's IDS repository](https://github.com/Western-OC2-Lab/Intrusion-Detection-System-Using-Machine-Learning).
