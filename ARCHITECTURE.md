# Architecture

## Components

| Module | Role |
|---|---|
| `ddosguard.data` | Loads the CIC-DDoS2019 parquet release with SHA-256 and row-count checks. Harmonizes labels across capture days and checks each file's day from its labels. |
| `ddosguard.features` | The 36 model inputs: 32 CIC columns that can be recomputed from packets, plus 4 rates derived by one shared function. Every one of the 77 CIC columns is selected or excluded with a reason. |
| `scripts/train.py` | Offline cross-day training (day 01-12 → test on 03-11). Exports XGBoost JSON + ONNX and a SHA-256 manifest. |
| `ddosguard.flows` | pcap → bidirectional flows → the 32 base features, with integer-microsecond timing (dpkt). |
| `ddosguard.model` | Verifies the artifact hashes, runs ONNX inference, and computes TreeSHAP explanations from the XGBoost booster. |
| `ddosguard.rules` | Sliding-window packet-rate rule per key. Deterministic; packet sizes are ignored. |
| `ddosguard.pipeline` | Combines the model with the source-rate and destination-rate rules, applies the block/alert policy, and writes the audit log. |
| `ddosguard.mitigation` | dry-run / nftables / webhook blocking, with protected CIDRs and TTL expiry (also enforced by the kernel). |
| `ddosguard.audit` | Hash-chained SQLite log (WAL + `BEGIN IMMEDIATE`). Checked by `scripts/verify_audit_log.py`. |
| `ddosguard.api` / `serve` / `metrics` | Hardened FastAPI service, container entrypoint and Prometheus metrics. |

## Live lab topology

```mermaid
flowchart LR
    subgraph lab["lab network 172.28.0.0/24 (internal: no route out)"]
        attacker["attacker 172.28.0.66<br/>hping3, profile 'attack' only<br/>cap_drop ALL + NET_RAW"]
        subgraph apins["api network namespace 172.28.0.10"]
            api["api<br/>FastAPI + ONNX + rules<br/>uid 10001, read_only, cap_drop ALL<br/>(nftables override: +NET_ADMIN)"]
            sensor["sensor<br/>tcpdump -G 5 (cap_net_raw file cap)<br/>uid 10002, read_only"]
            nft[("nftables<br/>inet ddosguard<br/>blocklist_v4/v6 with timeout")]
        end
    end
    subgraph mgmt["mgmt network"]
        prom["Prometheus v3.16.0"]
        graf["Grafana 13.3.2<br/>provisioned dark dashboard"]
    end
    vol[("audit-data volume<br/>/data/audit.db")]

    attacker -- "UDP / SYN flood" --> apins
    sensor -- "5 s pcap windows<br/>POST /v1/pcap + X-API-Key<br/>(127.0.0.1)" --> api
    api -- "nft add element … timeout" --> nft
    api --> vol
    prom -- "scrape /metrics every 5 s" --> api
    graf --> prom
```

The sensor shares the API's network namespace (`network_mode: service:api`), so it sees exactly the
traffic that reaches the protected service. The `nftables` input hook blocks in that same namespace.
Every published port is bound to `127.0.0.1`.

## Dual-layer decision flow

```mermaid
flowchart TD
    pcap["pcap window"] --> flows["flows.py<br/>bidirectional flows, µs timing"]
    flows --> mm["model_matrix<br/>36 features"]
    mm --> onnx["ONNX binary model<br/>p(attack)"]
    flows --> src["src_rate rule<br/>packets per source / window"]
    flows --> dst["dst_rate rule<br/>packets per destination / window"]
    onnx --> layers{"layers fired?"}
    src --> layers
    dst --> layers
    layers -- none --> drop["no record"]
    layers -- "any" --> alert["alert per source<br/>layers, family, top-3 SHAP reasons<br/>→ audit log 'detection'"]
    alert --> policy{"src_rate fired<br/>or p ≥ 0.99?"}
    policy -- no --> alertonly["alert only<br/>(p 0.5–0.99, or dst_rate alone)"]
    policy -- yes --> guard{"valid IP and<br/>not protected?"}
    guard -- no --> refused["refused-invalid / refused-protected<br/>→ audit log 'mitigation'"]
    guard -- yes --> block["dry-run / nft add element timeout TTL / webhook<br/>→ audit log 'mitigation'"]
    block --> ttl["TTL expiry loop (5 s)<br/>→ audit log 'mitigation_expired'"]
```

Why the policy looks like this:
- The model's benign false-positive rate is 1.7% (`reports/evaluation.md`). Blocking on every model
  hit would block real users, so blocking on the model alone needs p ≥ 0.99.
- `dst_rate` never blocks. The flood may come from spoofed sources, and the destination is usually the
  protected service itself.
- Rule timestamps are capture times, kept monotonic across batches, so replaying a pcap gives the same
  result every time.

## Audit log: append and verify

```mermaid
sequenceDiagram
    participant W1 as writer A (request thread)
    participant W2 as writer B (request thread)
    participant DB as SQLite (WAL)
    W1->>DB: BEGIN IMMEDIATE (takes the write lock)
    W2->>DB: BEGIN IMMEDIATE (waits, busy_timeout 30 s)
    W1->>DB: SELECT seq, hash ORDER BY seq DESC LIMIT 1
    W1->>DB: INSERT seq+1, prev_hash, payload_sha256,<br/>hash = SHA256(prev | seq | ts | event | payload_sha256)
    W1->>DB: COMMIT
    DB-->>W2: lock granted
    W2->>DB: SELECT newest → chains onto A's entry
    W2->>DB: INSERT + COMMIT
    Note over DB: verify_audit_log.py walks seq 1..n:<br/>genesis prev_hash = 0×64, seq contiguous,<br/>SHA256(payload) = payload_sha256, hash recomputes,<br/>optional --expect-head for truncation
```

## Train/serve consistency

- **Features.** Training uses CICFlowMeter columns, and serving recomputes the same 32 columns from
  packets. Units match: µs for times, transport-payload bytes for lengths, sample std (n−1).
  `tests/test_flows_parity.py` checks every feature of every flow in `tests/data/sample.pcap` against an
  independent scapy + numpy reference.
- **Why not NFStream.** Its packet timestamps are whole milliseconds. On a UDP flood with 0.2 ms gaps
  it reported IAT min/max 0/1 ms where the truth is 0.2/0.2 ms.
- **Known skew.**
  - CICFlowMeter's TCP FIN/RST flow termination is not replicated.
  - Flows end after a 120 s active timeout or at the end of a capture window. The sensor's 5 s windows
    split longer flows.
  - The CIC TCP flag columns are excluded because they are broken in this dataset: values are 0/1
    instead of counts, and SYN is set in only 0.018% of Syn-flood flows.

## Model artifacts

`models/manifest.json` records:
- SHA-256 per artifact
- feature order
- threshold
- family classes
- training seed
- SHA-256 of the data manifest
- ONNX opset
- ONNX parity (max |Δp| = 4.2e-7 binary, 1.1e-6 family)
- library versions

Two training runs produced identical metrics.
