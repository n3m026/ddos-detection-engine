# Architecture

## Components

| Module | Role |
|---|---|
| `ddosguard.data` | Loads the CIC-DDoS2019 parquet release with SHA-256 and row-count checks. Harmonizes labels across capture days and checks each file's day from its labels. |
| `ddosguard.features` | The 43 model inputs: 32 CIC columns that can be recomputed from packets, 4 rates and 7 scale-free shape features (coefficients of variation and ratios), all derived by one shared function. Every one of the 77 CIC columns is selected or excluded with a reason. |
| `ddosguard.augment` | Feature-space payload padding and slowdown of CIC flows. Used for training augmentation and for the evasion evaluation. |
| `scripts/train.py` | Offline cross-day training (day 01-12 → test on 03-11) with 2 padded copies of every training flow. Exports XGBoost JSON + ONNX and a SHA-256 manifest. |
| `ddosguard.flows` | pcap → bidirectional flows → the 32 base features with integer-microsecond timing (dpkt), plus TCP flag ratios (`TCP_COLUMNS`) for the deterministic SYN rule. The active flow table is bounded (`prune_flows`). |
| `ddosguard.model` | Verifies the artifact hashes, runs ONNX inference, and computes TreeSHAP explanations from the XGBoost booster. |
| `ddosguard.rules` | Sliding-window packet-rate rule per key. Deterministic; packet sizes are ignored. |
| `ddosguard.pipeline` | Combines the model with the `src_rate`, `syn_rate` and `dst_rate` rules; `MitigationGate` decides block vs `shadow_alert`; writes the audit log. |
| `ddosguard.mitigation` | dry-run / nftables / webhook blocking with protected CIDRs, TTL expiry (also enforced by the kernel) and the blast-radius circuit breaker. nftables either directly or via the enforcer socket. |
| `ddosguard.enforcer` | The only process that runs `nft` in the container lab. It re-validates every request it receives over a Unix socket. |
| `ddosguard.audit` | Hash-chained SQLite log (WAL + `BEGIN IMMEDIATE`) with optional Ed25519 signatures and exported checkpoints. Checked by `scripts/verify_audit_log.py`. |
| `ddosguard.api` / `serve` / `metrics` | Hardened FastAPI service, container entrypoint and Prometheus metrics. |

## Live lab topology

```mermaid
flowchart LR
    subgraph lab["lab network 172.28.0.0/24 (internal: no route out)"]
        attacker["attacker 172.28.0.66<br/>hping3, profile 'attack' only<br/>cap_drop ALL + NET_RAW"]
        subgraph apins["api network namespace 172.28.0.10"]
            api["api<br/>FastAPI + ONNX + rules + gate<br/>uid 10001, NO capabilities,<br/>read_only, no-new-privileges"]
            sensor["sensor<br/>tcpdump -G 5 (cap_net_raw file cap)<br/>uid 10002, read_only"]
            enforcer["enforcer (nftables override only)<br/>cap_drop ALL + NET_ADMIN<br/>read_only, no-new-privileges"]
            nft[("nftables<br/>inet ddosguard<br/>blocklist_v4/v6 with timeout")]
        end
    end
    subgraph mgmt["mgmt network"]
        prom["Prometheus v3.16.0"]
        graf["Grafana 13.3.2<br/>provisioned dark dashboard"]
    end
    vol[("audit-data volume<br/>/data/audit.db")]
    sock[("enforcer-socket tmpfs<br/>/run/ddosguard/enforcer.sock<br/>mode 0660, group 0")]

    attacker -- "UDP / SYN flood" --> apins
    sensor -- "5 s pcap windows<br/>POST /v1/pcap + X-API-Key<br/>(127.0.0.1)" --> api
    api -- "{op, ip, ttl_s} JSON" --> sock
    sock --> enforcer
    enforcer -- "nft add element … timeout" --> nft
    api --> vol
    prom -- "scrape /metrics every 5 s" --> api
    graf --> prom
```

The sensor and the enforcer share the API's network namespace (`network_mode: service:api`). The sensor
sees exactly the traffic that reaches the protected service, and the enforcer's `nftables` input hook
blocks in that same namespace. The API holds no capabilities in any mode.

Why a separate enforcer: Docker gives no ambient capabilities to non-root users, and `no-new-privileges`
strips file capabilities, so a uid-10001 process cannot hold `CAP_NET_ADMIN`. The enforcer is root
inside its own container, with `NET_ADMIN` as its only capability. It accepts only `{"op": "add" |
"delete", "ip", "ttl_s"}`, and it re-checks the address, the protected networks and the TTL bounds
itself. Every published port is bound to `127.0.0.1`.

## Detection and mitigation decision flow

```mermaid
flowchart TD
    pcap["pcap window"] --> flows["flows.py<br/>µs flows + TCP flag ratios<br/>bounded flow table"]
    flows --> mm["model_matrix<br/>43 features"]
    mm --> onnx["ONNX binary model<br/>p(attack)"]
    flows --> src["src_rate<br/>ONE-WAY packets per source<br/>(in-window share of long flows)"]
    flows --> syn["syn_rate<br/>SYN-only packets per source"]
    flows --> dst["dst_rate<br/>packets per destination"]
    onnx --> gate["MitigationGate<br/>model hits per source per 5 s window"]
    onnx --> layers{"layers fired?"}
    src --> layers
    syn --> layers
    dst --> layers
    layers -- none --> drop["no record"]
    layers -- any --> decide{"src_rate or syn_rate?"}
    decide -- yes --> block
    decide -- no --> persist{"model hit in 3 consecutive<br/>windows, ≥ 100 packets?"}
    gate --> persist
    persist -- yes --> block
    persist -- "no, model only" --> shadow["shadow_alert<br/>audited + counted, never blocked"]
    persist -- "no, dst_rate only" --> alertonly["alert only"]
    block["block request"] --> guard{"valid IP, not protected,<br/>breaker closed?"}
    guard -- no --> refused["refused-invalid / refused-protected / breaker-open<br/>→ audit 'mitigation'"]
    guard -- yes --> act["dry-run / enforcer → nft add element timeout TTL / webhook<br/>→ audit 'mitigation'"]
    act --> ttl["TTL expiry loop (5 s)<br/>→ audit 'mitigation_expired'"]
```

Why the policy looks like this:
- **One model window is not enough to act on.** The model's benign FPR is 1.3%, and in the v2.0 live
  lab it scored the API's own replies at p ≈ 0.996. On the 97,831 real benign flows, the v2.0 policy (block
  on one flow with p ≥ 0.99) would have blocked 109 sources; the gate blocks 0
  (`reports/benign_replay.md`).
- **`src_rate` counts one-way traffic only.** Floods go unanswered: heavy attack flows have a
  backward/forward ratio ≤ 0.0005. Legitimate bulk transfers are ACKed: heavy benign flows have 0.19–4.4.
  A long flow contributes only the share of its packets that falls inside the rule window.
- **`dst_rate` never blocks.** The flood may come from spoofed sources, and the destination is usually
  the protected service.
- **The circuit breaker caps automated blocks at 20 new addresses per minute.** Beyond that, a spoofed
  flood or a false-positive wave turns blocking off (alert-only) for 300 s.
- **Rule timestamps are capture times, kept monotonic across batches,** so replaying a pcap gives the
  same result every time.

## Bounded flow table

```mermaid
flowchart LR
    pkt["new flow"] --> chk{"active ≥ 90% of<br/>MAX_ACTIVE_FLOWS?"}
    chk -- no --> add["add to table"]
    chk -- yes --> prune["prune_flows → 75%:<br/>1. single-packet flows<br/>2. one-way flows<br/>3. oldest flows"]
    prune --> emit["evicted flows still emitted<br/>(rate rules keep counting)"]
    prune --> add
```

Measured in `tests/test_flow_memcap.py`: with 500,000 spoofed SYNs and a 10,000-flow cap, the table peaked
at 9,000 flows, 492,000 flows were evicted, and the Python heap peak was 12.7 MB. CI also measures peak RSS on
Linux.

## Audit log: append, sign, verify

```mermaid
sequenceDiagram
    participant W1 as writer A (request thread)
    participant W2 as writer B (request thread)
    participant DB as SQLite (WAL)
    participant LOG as external log (container logs)
    W1->>DB: BEGIN IMMEDIATE (takes the write lock)
    W2->>DB: BEGIN IMMEDIATE (waits, busy_timeout 30 s)
    W1->>DB: SELECT seq, hash ORDER BY seq DESC LIMIT 1
    W1->>DB: INSERT seq+1, prev_hash, payload_sha256,<br/>hash = SHA256(prev | seq | ts | event | payload_sha256),<br/>signature = Ed25519(seq | hash) if a key is set
    W1->>DB: COMMIT
    W1->>LOG: checkpoint {seq, hash, signature}
    DB-->>W2: lock granted
    W2->>DB: SELECT newest → chains onto A's entry
    W2->>DB: INSERT + COMMIT
    Note over DB: verify_audit_log.py walks seq 1..n:<br/>genesis, contiguous seq, payload digests, chain hashes,<br/>--verify-pubkey: every signature (keyless rewrite fails),<br/>--checkpoint: exported head must still be there (truncation fails)
```

## Train/serve consistency

- **Features.** Training uses CICFlowMeter columns, and serving recomputes the same 32 base columns
  from packets. The 11 derived features come from the same `model_matrix` function on both sides. Units
  match: µs for times, transport-payload bytes for lengths, sample std (n−1).
  `tests/test_flows_parity.py` checks every feature of every flow, plus the TCP flag ratios, against an
  independent scapy + numpy reference.
- **Why not NFStream.** Its packet timestamps are whole milliseconds. On a UDP flood with 0.2 ms gaps it
  reported IAT min/max 0/1 ms where the truth is 0.2/0.2 ms.
- **Known skew.**
  - CICFlowMeter's TCP FIN/RST flow termination is not replicated.
  - The sensor's 5 s windows split longer flows.
  - The TCP flag ratios are **not** model features: the CIC flag columns are broken (0/1 values instead
    of counts; SYN set in only 0.018% of Syn-flood flows), so they drive the deterministic `syn_rate` rule
    instead.

## Model artifacts

`models/manifest.json` records:
- SHA-256 per artifact
- feature order (43)
- threshold
- family classes
- training seed
- SHA-256 of the data manifest
- ONNX opset
- ONNX parity (max |Δp| = 4.5e-7 binary, 9.2e-7 family)
- library versions

`tests/test_reports.py` fails CI if any of these happen:
- the committed model and report disagree on the feature set;
- padding degradation reaches 10%;
- cross-day Syn recall drops below 0.90;
- the benign replay records any automated block.
