# ddos-detection-engine

Streaming DDoS detection and mitigation: packet capture → microsecond flow features → ONNX model +
deterministic rate rules → hash-chained audit log → nftables blocking with TTL.
Rebuilt from a v1.0 prototype with cross-day validation, a reproducible Docker lab and security CI.

Repository: https://github.com/n3m026/ddos-detection-engine ·
[Architecture](ARCHITECTURE.md) · [Threat model (STRIDE)](THREAT_MODEL.md)

Every number below comes from code in this repository: the generated reports in [reports/](reports/),
the tests, or the CI lab run (`scripts/lab_e2e.py`, uploaded as the `lab-results` artifact).

## Results

### Model, cross-day (train CIC-DDoS2019 day 01-12, test day 03-11)

From [reports/evaluation.md](reports/evaluation.md): 306,201 training flows and 125,170 test flows,
36 features, hyperparameters fixed before the test day was used.

| Binary XGBoost, all 03-11 flows | Value |
|---|---|
| Precision / Recall / F1 | 0.986 / 0.707 / 0.824 |
| ROC-AUC / PR-AUC | 0.988 / 0.991 |
| Benign false-positive rate | 0.017 |
| **Recall on Portmap, never seen in training** | **0.934** (n = 685) |
| Without the 5,607 test rows that also occur in training | F1 0.809, Portmap 0.908 |

- **Weakness: Syn floods.** Binary recall is 0.53 and family F1 is 0.00. Day 01-12 has only 533 Syn
  flows to train on, against 48,840 on 03-11. This is the main reason recall is 0.71. The
  deterministic rate rule covers it (see the live lab).
- **Family classifier.** Macro F1 over the 6 shared attack families is 0.579: LDAP 0.92, MSSQL 0.92,
  UDP 0.96, NetBIOS 0.66, Syn 0.00, UDPLag 0.01 (55 test flows).
- **Baselines.** Random forest F1 0.709 and logistic regression F1 0.621 (scaled inside a `Pipeline`).

### Evasion ([reports/evasion.md](reports/evasion.md), 78,743 real attack flows, feature-space simulation)

| Transform | Recall (all attacks) | Most affected |
|---|---|---|
| none | 0.707 | — |
| +100 B payload per forward packet | 0.427 | Syn 0.53 → 0.08 |
| 1000× slower (low-and-slow) | 0.466 | Portmap 0.93 → 0.28, NetBIOS 1.00 → 0.40 |

Padding does not change the packet rate, so the packet-counting rule is unaffected. Low-and-slow traffic
below the rule's limit evades both layers. The limit then caps what each source can send.

### Inference ([reports/benchmark.md](reports/benchmark.md), one laptop, real flows)

- **ONNX Runtime, single flow, 1 thread:** p50 **0.041 ms**, p95 0.076 ms, p99 0.142 ms. Native XGBoost
  on the same task: p50 0.90 ms.
- **Throughput:** 124k flows/s on 1 thread (batch 8192), about 197k flows/s on all threads.
- **One SHAP explanation (top 5 features):** p50 3.5 ms.

### Live Docker lab (GitHub Actions, `container-and-lab` job)

`scripts/lab_e2e.py` floods the lab with `hping3` and checks the results end to end:

| | Dry-run mode | nftables mode (real kernel blocking) |
|---|---|---|
| UDP flood (3,000 × 1024 B, about 5,000 pps) | caught by `ml`, p = 1.0; top SHAP reason: `Packet Length Min = 1024` | same |
| SYN flood (5,000 SYNs, about 5,000 pps) | caught by `ml` + `src_rate` | caught by `src_rate` only: the source was already blocked, the flows were SYN-only, and the model's max was **p = 0.0042** (run 46468576260) |
| Attacker 172.28.0.66 | `dry-run` decision logged | **in `nft` set `blocklist_v4` with timeout 120 s** |
| API's own address 172.28.0.10 | the model flagged the API's reply traffic (p ≈ 0.996); the block was **`refused-protected`** | same |
| Audit chain | `verify_audit_log.py` → `OK: 6 entries` | `OK: 6 entries` |
| Prometheus / Grafana | `flows_inspected` scraped equal to the API counter (5,003); dashboard `ddosguard` provisioned with no manual setup | same |

These live numbers vary a little from run to run. The 5 s capture windows can split a flood flow, and the
layer credited for a batch depends on which flows share it. The table shows CI runs 46468576260 and
46469753090.

### Security checks in CI

- pytest: 93 tests pass in CI. 3 more need the raw dataset and run locally, for 96 in total.
- 6 **real nftables kernel tests** (`sudo`, `CAP_NET_ADMIN`): ruleset, element insertion, kernel TTL
  expiry, cleanup, and protected CIDRs refused before `nft` runs.
- Bandit (`src`, `scripts`, `deploy`): no findings.
- Trivy (`HIGH,CRITICAL`, fixable): **0** in the API image, the sensor image and the repository.
- Byte-identical regeneration of the test pcap, and a `detect-pcap` smoke run.
- Actions are pinned by commit SHA, with `permissions: contents: read`.

## Quick start: live lab

Requires Docker with Compose v2 (on Windows: WSL2 + Docker Desktop).

```bash
cp .env.example .env        # then set DDOSGUARD_API_KEY (32+ chars) and GRAFANA_ADMIN_PASSWORD
docker compose up -d --build                                   # passive: api, sensor, prometheus, grafana
docker compose --profile attack run --rm attacker udp-flood    # floods run only on request, lab subnet only
docker compose --profile attack run --rm attacker syn-flood
```

- Grafana: http://127.0.0.1:3000 (dashboard "ddosguard live lab")
- Prometheus: http://127.0.0.1:9090
- API: http://127.0.0.1:8000 (`/health`, `/metrics`, `/v1/*` with `X-API-Key`)
- Real blocking (adds only `CAP_NET_ADMIN` to the api service):
  `docker compose -f docker-compose.yml -f docker-compose.nftables.yml up -d`
- Full automated check: `python3 scripts/lab_e2e.py [--nftables]`

## Quick start: local Python (Windows PowerShell)

```powershell
py -3.12 -m venv .venv; .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt; pip install -e . --no-deps
pytest -q
ddosguard detect-pcap tests\data\sample.pcap --all     # exit 2 = attack flows found
```

To reproduce the reports you need the dataset (not in the repository; checked with SHA-256 on load):

```powershell
python -m ddosguard.data fetch --from-dir C:\path\to\cicddos2019-parquet   # or: --kaggle
python scripts\data_report.py; python scripts\train.py; python scripts\benchmark.py; python scripts\evasion.py
```

## How it works (short)

- **Data.** The dhoogla CIC-DDoS2019 parquet release. Its `*-training` files are capture day 03-11 and its
  `*-testing` files are day 01-12; the loader checks this from the labels.
- **Features.** 36 features that the dpkt extractor ([flows.py](src/ddosguard/flows.py)) recomputes from
  packets with CICFlowMeter's definitions, in µs. A parity test checks them against an independent
  scapy reference. NFStream was rejected because its timestamps are whole milliseconds.
- **Model artifacts.** No pickle: XGBoost JSON + ONNX, both SHA-256-verified before loading.
- **Policy.** A source is blocked when it exceeds the packet-rate limit, or when the model is at least 99%
  sure. Weaker model hits and destination-rate hits only raise alerts. Loopback, link-local, the host's
  own addresses and configured CIDRs are never blocked.
- **Audit.** SQLite WAL with `BEGIN IMMEDIATE`, and a SHA-256 chain over every entry.

## Limitations

- The model misses Syn floods across capture days. Spoofed-source SYN floods only produce alerts.
- Low-and-slow traffic below the rate limit evades both layers.
- Truncating or rewriting the audit log is only detectable against an externally stored head hash
  (`--expect-head`).
- The request rate limiter and rule state are per process.
- nftables mode runs the API as root inside the container, with only `NET_ADMIN`.
- CICFlowMeter's TCP FIN/RST flow termination is not replicated.
- `tests/data/sample.pcap` is a synthetic test fixture, not evidence of accuracy.

See [THREAT_MODEL.md](THREAT_MODEL.md) for each threat with its control and residual risk.
