# ddos-detection-engine

Streaming DDoS detection and mitigation engine, rebuilt from the v1.0 prototype.
Repository: https://github.com/n3m026/ddos-detection-engine
Work in progress: milestone 3 of 5 (pcap flow ingestion). This README only states what the code does today.

## Results so far (all generated from the raw data)

- [reports/evaluation.md](reports/evaluation.md): cross-day evaluation, train on 01-12 and test on 03-11. Binary XGBoost
  gets F1 0.82 and Benign FPR 0.017; recall on the unseen Portmap attack is 0.93. Syn floods are mostly missed: binary
  recall 0.53 and family F1 0.00. Day 01-12 has only 533 Syn flows to train on, against 48,840 on 03-11.
- [reports/evasion.md](reports/evasion.md): 100 B of padding cuts overall recall from 0.71 to 0.43, mostly on Syn and Portmap.
- [reports/benchmark.md](reports/benchmark.md): ONNX Runtime single-flow latency, p50 0.041 ms / p99 0.142 ms on one
  laptop thread.
- Model features: 36 CIC columns that [src/ddosguard/flows.py](src/ddosguard/flows.py) recomputes from packets with the
  same definition and unit, listed with reasons in [src/ddosguard/features.py](src/ddosguard/features.py). The CIC TCP flag
  columns are excluded because they are broken in this dataset.

## Flow ingestion

`ddosguard detect-pcap FILE` reads a pcap, builds bidirectional flows, scores each with the SHA-256-verified ONNX model,
and prints attack verdicts with their top SHAP reasons (`--json` for one object per flow, `--all` to include benign flows).
Exit code 0 means no attack flows, 2 means at least one, and 1 means an error, including a model that fails its hash check.

The extractor ([flows.py](src/ddosguard/flows.py)) keeps integer microseconds end to end. NFStream was the first plan, but its
packet timestamps are whole milliseconds: on a UDP flood with 0.2 ms gaps it reported IAT min/max 0/1 ms where the truth is
0.2/0.2 ms. [tests/test_flows_parity.py](tests/test_flows_parity.py) checks the extractor against an independent scapy + numpy
reference on every feature of every flow in [tests/data/sample.pcap](tests/data/sample.pcap).

Limits:
- The parity test proves the extractor implements the definitions written in `flows.py`. It does not run CICFlowMeter itself.
- CICFlowMeter's TCP FIN/RST flow termination is not replicated, so long TCP sessions can split differently.
- `tests/data/sample.pcap` is synthetic, built by [scripts/make_test_pcap.py](scripts/make_test_pcap.py). It is a test fixture,
  not evidence of detection quality. On it the model flags the UDP flood (with the wrong family, LDAP) and misses the SYN
  flood, consistent with the Syn weakness in the cross-day evaluation.

`models/` is committed (6.2 MB; hashes in `models/manifest.json`) so the CLI runs without the dataset. `scripts/train.py`
rebuilds it; two runs gave identical metrics.

## Dataset

CIC-DDoS2019, as the dhoogla Kaggle parquet release (CICFlowMeter flow features). The raw files are not
in this repository. `python -m ddosguard.data fetch` copies or downloads them and checks every file against
the SHA-256 and row counts in [src/ddosguard/data_manifest.json](src/ddosguard/data_manifest.json).

The file names in that release do not match CIC's day naming. The `*-training` files are capture day 03-11,
and the `*-testing` files are day 01-12. The loader checks this from the labels on every load: Portmap
exists only on 03-11, and NTP, DNS, SNMP, TFTP and WebDDoS exist only on 01-12.

Evaluation plan: train on day 01-12, test on day 03-11. The six attack families present on both days are
LDAP, MSSQL, NetBIOS, Syn, UDP and UDPLag. Portmap appears only on 03-11, so it serves as the unseen attack.

## Setup (Windows PowerShell)

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pip install -e . --no-deps

# Choose one source:
python -m ddosguard.data fetch --from-dir C:\path\to\cicddos2019-parquet
python -m ddosguard.data fetch --kaggle      # needs the kaggle CLI and an API token

python -m ddosguard.data verify
pytest -q
python scripts\data_report.py                # writes reports\data_report.md
python scripts\train.py                      # models\ + reports\evaluation.md (~4 min)
python scripts\benchmark.py                  # reports\benchmark.md
python scripts\evasion.py                    # reports\evasion.md
ddosguard detect-pcap tests\data\sample.pcap --all
```

## Data quality findings

See [reports/data_report.md](reports/data_report.md). It is generated from the raw files.
