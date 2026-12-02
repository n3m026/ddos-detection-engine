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

From [reports/evaluation.md](reports/evaluation.md):
- 306,201 training flows, plus 2 padded copies of each (918,603 rows), and 125,170 test flows.
- 43 features.
- Hyperparameters fixed before the test day was used.

| Binary XGBoost, all 03-11 flows | v2.1 | v2.0 |
|---|---|---|
| Precision / Recall / F1 | 0.992 / 0.973 / **0.983** | 0.986 / 0.707 / 0.824 |
| ROC-AUC / PR-AUC | 0.997 / 0.998 | 0.988 / 0.991 |
| Benign false-positive rate | 0.013 | 0.017 |
| **Syn recall** (533 training flows vs 48,840 test flows) | **0.957** | 0.53 |
| **Recall on Portmap, never seen in training** (n = 685) | **0.964** | 0.934 |
| Without the 5,607 test rows that also occur in training | F1 0.981, Portmap 0.949 | F1 0.809, Portmap 0.908 |
| Recall loss at +100 B padding per forward packet | **9.7%** (0.973 → 0.878) | 39.6% |

**What changed.** [reports/ablation.md](reports/ablation.md) separates the two changes:

| Config | F1 | Syn recall | Recall loss at +100 B |
|---|---|---|---|
| New scale-free features alone | 0.941 | 0.835 | 52.8% (worse) |
| Padding augmentation alone | 0.974 | 0.934 | 3.8% |
| Both, deployed (2 padded copies) | 0.983 | 0.957 | 9.7% |

The scale-free features divide by mean packet size, and padding shifts that mean. That is why they add
padding sensitivity, and why augmentation does most of the work.

- **Family classifier.** Still weak: macro F1 over the 6 shared families is 0.608. LDAP 0.90, MSSQL 0.83,
  UDP 0.96, Syn 0.58, NetBIOS 0.37, UDPLag 0.001 (55 test flows). Treat the family as a hint.
- **Baselines.** Random forest F1 0.980; logistic regression F1 0.614 (scaled inside a `Pipeline`).

### Evasion ([reports/evasion.md](reports/evasion.md), 78,743 real attack flows, feature-space simulation)

| Transform | Recall (all attacks) | Most affected |
|---|---|---|
| none | 0.973 | — |
| +100 B payload | 0.878 | Syn 0.96 → 0.81 |
| +500 B payload (beyond the 0–256 B augmentation range) | 0.380 | Syn 0.003 |
| 1000× slower (low-and-slow) | 0.687 | Portmap 0.27, NetBIOS 0.38, UDPLag 0.27 |

Padding does not change the packet rate, so the packet-counting rules are unaffected. Low-and-slow traffic
below the rule limits evades both layers; the limits then cap what each source can send.

### False-positive safety ([reports/benign_replay.md](reports/benign_replay.md))

All **97,831 real benign flows** (both capture days) were replayed through the gated pipeline. The dataset
has no addresses or timestamps, so they were assigned deterministically.

| Sources | Model-positive flows | Shadow alerts | **Automated blocks (v2.1 gate)** | Blocks the v2.0 policy would have made |
|---:|---:|---:|---:|---:|
| 2,000 | 623 | 618 | **0** | 109 |
| 50 | 623 | 370 | **0** | 46 |

The replay also found two real bugs in the deterministic rule. Fixing them is what made the 0 possible:
- **Long flows booked as bursts.** `src_rate` booked a long flow's whole packet count at its last
  timestamp.
- **Answered traffic counted as flood.** It counted ACKed bulk transfers: a legitimate host moved 52,144
  packets at 11,418 pps.

`src_rate` now counts only the in-window share of one-way traffic.

### Inference ([reports/benchmark.md](reports/benchmark.md), one laptop, real flows)

- **ONNX Runtime, single flow, 1 thread:** p50 **0.018 ms**, p95 0.020 ms, p99 0.025 ms (v2.0 run on the same
  laptop: p50 0.041 ms). Laptop timings vary between runs.
- **Native XGBoost on the same task:** p50 1.15 ms.
- **One SHAP explanation (top 5):** p50 6.0 ms.

### Bounded flow table ([tests/test_flow_memcap.py](tests/test_flow_memcap.py))

500,000 spoofed single-packet SYN flows with a 10,000-flow cap:
- table peak **9,000** flows;
- **492,000** emergency evictions;
- Python heap peak **12.7 MB**;
- every flow still emitted to the rate rules.

CI also bounds the process's peak RSS on Linux.

### Live Docker lab (GitHub Actions, `container-and-lab` job)

`scripts/lab_e2e.py` floods the lab with `hping3` and checks the results end to end:

| | Dry-run mode | nftables mode (real kernel blocking) |
|---|---|---|
| UDP flood (3,000 × 1024 B, about 5,000 pps) | `ml` (p = 1.0) + `src_rate` | same |
| SYN flood (5,000 SYNs, about 5,000 pps) | `src_rate` + `syn_rate` (+ `ml`) | `src_rate` + `syn_rate`; the model's max was **p = 0.011** |
| Attacker 172.28.0.66 | `dry-run` decision logged | **in `nft` set `blocklist_v4` with timeout 120 s** |
| API process | uid **10001**, effective capabilities **none** | uid **10001**, capabilities **none**; the enforcer holds only `NET_ADMIN` |
| Audit chain | `OK: 4 entries`, all Ed25519 signatures valid | same |
| Prometheus / Grafana | `flows_inspected` scraped equal to the API counter (4,782); dashboard provisioned | same (5,002) |

Source: CI run 46893236951. The live numbers vary a little from run to run,
because the 5 s capture windows can split a flood flow.

### Security checks in CI

- pytest: **131 pass** in CI, including the 500k-flow memcap stress test (`DDOSGUARD_STRESS=1`, peak RSS
  bounded below 512 MB). 3 more need the raw dataset and run locally.
- **7 real nftables kernel tests** (`sudo`, `CAP_NET_ADMIN`).
  They cover the ruleset, kernel TTL expiry, cleanup, protected CIDRs being refused, and the full
  API → enforcer socket → `nft` path.
- Report gates (`tests/test_reports.py`): padding degradation < 10%, Syn recall ≥ 0.90, 0 benign-replay
  blocks, model and report on the same feature set.
- Bandit (`src`, `scripts`, `deploy`): no findings.
- Trivy (`HIGH,CRITICAL`, fixable): 0 in the API image, the sensor image and the repository.
- Actions pinned by commit SHA, with `permissions: contents: read`.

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
- Real blocking (the api stays uid 10001 with no capabilities; a separate `enforcer` holds only `NET_ADMIN`):
  `docker compose -f docker-compose.yml -f docker-compose.nftables.yml up -d`
- Signed audit log: put `AUDIT_SIGNING_PRIVATE_KEY` from `python scripts/verify_audit_log.py --keygen` in `.env`.
  Then verify with `verify_audit_log.py /data/audit.db --verify-pubkey <hex> [--checkpoint '<json line from the api log>']`.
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
python scripts\data_report.py; python scripts\train.py; python scripts\ablation.py
python scripts\benchmark.py; python scripts\evasion.py; python scripts\benign_replay.py
```

## How it works (short)

- **Data.** The dhoogla CIC-DDoS2019 parquet release. Its `*-training` files are capture day 03-11 and its
  `*-testing` files are day 01-12; the loader checks this from the labels.
- **Features.** 43 features (32 CIC columns, 4 rates, 7 scale-free shape features) that the dpkt
  extractor ([flows.py](src/ddosguard/flows.py)) recomputes from packets with CICFlowMeter's definitions,
  in µs. A parity test checks them against an independent scapy reference. NFStream was rejected because
  its timestamps are whole milliseconds.
- **TCP flags.** The extractor counts SYN-only, SYN-ACK, ACK and RST packets. These feed the deterministic
  `syn_rate` rule, not the model: CIC's flag columns are broken, so the model could never learn them.
- **Model artifacts.** No pickle: XGBoost JSON + ONNX, both SHA-256-verified before loading.
- **Policy (`MitigationGate`).** A source is blocked when `src_rate` (one-way packets) or `syn_rate`
  corroborates, or when the model flags it in 3 consecutive 5 s windows with at least 100 packets. Any
  other model hit is a `shadow_alert`, which is audited but never acted on.
- **Safety limits.** A circuit breaker switches blocking to alert-only after 20 new blocks per minute.
  Loopback, link-local, the host's own addresses and configured CIDRs are never blocked; this is checked
  in the API and again in the enforcer.
- **Audit.** SQLite WAL with `BEGIN IMMEDIATE`, a SHA-256 chain over every entry, and optional Ed25519
  signatures with exported checkpoints.

## Limitations

- Padding beyond the 0–256 B augmentation range still hurts: +500 B drops recall to 0.38.
- Low-and-slow traffic below the rate limits evades both layers.
- Spoofed-source SYN floods have no loud single source and only produce alerts.
- `src_rate` ignores answered traffic, so an application-layer flood that completes handshakes is left to
  the model and `syn_rate`. The one-way cut-off (0.1) rests on only 22 heavy benign flows.
- With signing on, truncation after the last exported checkpoint is undetectable. The private key sits in
  the API process.
- The enforcer runs as root inside its own container (`NET_ADMIN` only): Docker has no ambient
  capabilities for non-root users.
- The request rate limiter, rule state and flow table are per process. The flow-table cap is an entry
  count, not a byte-accurate memcap.
- CICFlowMeter's TCP FIN/RST flow termination is not replicated.
- `tests/data/sample.pcap` is a synthetic test fixture, not evidence of accuracy.

See [THREAT_MODEL.md](THREAT_MODEL.md) for each threat with its control and residual risk.
