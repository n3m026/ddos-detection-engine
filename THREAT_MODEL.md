# Threat model (STRIDE)

Scope: the ddosguard detection service (`src/ddosguard/`), its sensor and mitigation path, and the
Docker lab (`docker-compose.yml`). Every number below comes from a generated report in `reports/`, a
test in `tests/`, or the CI lab run (`scripts/lab_e2e.py`, artifact `lab-results`). Nothing is estimated
unless it is marked as an estimate.

## Assets and trust boundaries

| Asset | Why it matters |
|---|---|
| Model artifacts (`models/`) | They decide what gets flagged. A swapped model silently disables detection. |
| Audit log (`/data/audit.db`) | Evidence of every detection and block, used for incident review. |
| Mitigation path (`nft` / webhook) | It can cut traffic off. A mistake here is a self-inflicted outage. |
| API key | Gives access to scoring, the audit log and mitigation status. |
| The protected service and gateway | Must stay reachable whatever the attacker sends. |

Trust boundaries:
1. Network packets → sensor. Fully attacker-controlled, including source addresses.
2. Sensor or client → API (`/v1/pcap`, `/v1/flows`). Authenticated, but the body content is untrusted.
3. API → kernel (`nft`) and API → webhook. Only validated addresses cross this boundary.
4. Operator → audit DB and model files. Trusted, but it must be possible to detect after the fact that they were altered.

## Threats, controls and residual risk

| # | STRIDE | Threat | Control (where) | Evidence | Residual risk |
|---|---|---|---|---|---|
| 1 | D | Malformed or hostile pcap crashes the parser or exhausts the API | `flows.py`: a bad packet is skipped, never raised; a bad link type or a non-pcap file becomes a `ValueError` and then HTTP 400. API: 20 MB body cap, `Content-Length` required (411), 120 requests/min per client before auth | `tests/test_flows_robustness.py` (garbage, truncated, ARP, wrong link type, non-pcap, 13-byte file); `tests/test_api.py` (413, 411, 400) | No fuzzing campaign has been run. A 20 MB capture of small packets still costs CPU. |
| 2 | D | **Spoofed single-packet flood exhausts flow-table memory** | `flows.py`: the active table is capped at `DDOSGUARD_MAX_ACTIVE_FLOWS` (default 100,000). At 90% `prune_flows` evicts single-packet flows first, then one-way flows, then the oldest, down to 75%. Evicted flows are still emitted, so `dst_rate` keeps seeing the flood | `tests/test_flow_memcap.py`: **500,000** spoofed SYNs with a 10,000 cap: peak table **9,000**, **492,000** evictions, Python heap peak **12.7 MB**, every flow still emitted. CI also bounds peak RSS on Linux | The output DataFrame of one upload still grows with its flow count (bounded by the 20 MB body cap). The cap is an entry count; there is no byte-accurate memcap. |
| 3 | S | ML evasion by **payload padding** | Training is augmented with 2 padded copies of every flow (0–256 B per forward packet). 7 scale-free features. The packet-counting rules ignore sizes | `reports/evaluation.md`: +100 B drops recall **0.973 → 0.878** (**9.7%** relative; v2.0: 0.707 → 0.427). `reports/ablation.md` shows augmentation does most of the work. `tests/test_reports.py` gates the degradation below 10% | Padding of 500 B still cuts recall to **0.380** (Syn 0.003). The augmentation range stops at 256 B. |
| 4 | S | ML evasion by **low-and-slow** sending | Rate rules cap every source at `max_pps` | `reports/evasion.md`: 1000× slower drops overall recall to **0.687**, Portmap to **0.267**, NetBIOS to **0.377** | Traffic below `max_pps` evades both layers by design. The cap limits harm per source; it does not detect the traffic. |
| 5 | D | **Syn flood blind spot** | Cross-day Syn recall is now **0.957** (v2.0: 0.53) thanks to augmentation and new features. The deterministic `syn_rate` rule counts SYN-only packets per source from real TCP flags (`flows.py` `TCP_COLUMNS`) | `reports/evaluation.md`, `reports/ablation.md`, `tests/test_pipeline.py::test_syn_rate_rule_corroborates_and_blocks`, live lab | The family classifier still mislabels Syn (F1 0.58). A SYN flood from **random spoofed sources** has no loud source: only `dst_rate` alerts. That needs SYN cookies or upstream filtering. |
| 6 | D / S | **False-positive collateral DoS**: the model, or a heavy legitimate host, triggers blocks | `MitigationGate` (`pipeline.py`): a block needs `src_rate` / `syn_rate` corroboration, **or** model hits in 3 consecutive 5 s windows with ≥ 100 packets. A single model window is a `shadow_alert`. `src_rate` counts only **one-way** flows (backward < 0.1 × forward) and only the in-window share of long flows | `reports/benign_replay.md`: all **97,831** real benign flows → **0** automated blocks in both scenarios; the v2.0 policy would have blocked **109** and **46** sources. Tests for the gate, gaps, the packet floor, long transfers and answered traffic | The one-way threshold (0.1) rests on only 22 heavy benign flows (min ratio 0.19). An attacker that completes handshakes (an application-layer flood) is not counted by `src_rate`. |
| 7 | D | **Blast radius**: spoofed sources or a false-positive wave fill the blocklist | `Mitigator` circuit breaker: more than `DDOSGUARD_BREAKER_MAX_BLOCKS_PER_MIN` (20) new blocks in 60 s → `breaker-open` (alert-only) for `DDOSGUARD_BREAKER_COOLDOWN_S` (300 s); gauge `ddosguard_circuit_breaker_open` | `tests/test_mitigation.py` (trips on the 4th of 3 allowed, recovers after cooldown, counts only the last minute) | While open, real attackers are not blocked either: the breaker trades protection for safety. It resets on its own. |
| 8 | D / S | **Spoofed or misattributed source causes self-DoS** | Loopback, unspecified, link-local, multicast, this host's addresses and `DDOSGUARD_PROTECTED_CIDRS` are refused before any action, in the API **and again in the enforcer**. Every block has a TTL (kernel-side too) | `tests/test_mitigation.py`, `tests/test_enforcer.py`, real-kernel `tests/integration/test_nftables_live.py`. v2.0 live lab: the model flagged the API's own replies (p ≈ 0.996) and the block was `refused-protected`; with the gate, single-window model hits no longer reach the mitigator | A spoofed address of a legitimate third party can still be blocked for one TTL if a rule corroborates it. |
| 9 | E / T | **Command injection into `nft`** | The API validates with `ipaddress` and sends `{op, ip, ttl_s}` JSON; the **enforcer re-validates** everything (op whitelist, address, protected networks, TTL 1–86,400) and builds the argv itself, `shell=False` | `tests/test_enforcer.py`: `1.2.3.4; nft flush ruleset`, unknown ops, bad TTLs, protected addresses and oversized requests never reach `nft` | A compromised API can still add or remove timed blocks of non-protected addresses. |
| 10 | E | **Privilege of the mitigation path** | The API runs as uid **10001** with **no capabilities**, `read_only`, `no-new-privileges`, in **every** mode. Only the ~100-line `enforcer` holds `NET_ADMIN` (`cap_drop: [ALL]`), reached over a 0660 Unix socket on a tmpfs volume shared with the API only | CI lab: `id -u` = 10001 and `CapEff` = 0 for the API; the enforcer's `CapEff` = bit 12 only. Real-kernel test of the socket path | The enforcer is root inside its container: Docker gives non-root users no ambient capabilities. The sensor drops `no-new-privileges` for tcpdump's file capability. |
| 11 | T / R | **Audit log tampering** | SHA-256 chain, contiguous `seq`, genesis link, WAL + `BEGIN IMMEDIATE`. Optional **Ed25519** signature per entry (`AUDIT_SIGNING_PRIVATE_KEY`); each signed head is logged as a JSON checkpoint outside the DB | `tests/test_audit.py`: edits, deletions, insertions, gaps, genesis, 320 concurrent appends; a **full rewrite from genesis** fails `--verify-pubkey`; **truncation below an exported checkpoint** fails `--checkpoint`; forged checkpoint and wrong key rejected | Truncation after the last exported checkpoint is undetectable. The private key lives in the API process: code execution there can sign. |
| 12 | T | **Model tampering** | `models/manifest.json` SHA-256 per artifact; `Detector` refuses to load on mismatch; no pickle; `.gitattributes` keeps bytes identical | `tests/test_model.py`, `tests/test_cli.py` | The manifest sits next to the models; in the container both are in a read-only image layer. |
| 13 | S / D | **API key brute force** | ≥ 32-character key, `secrets.compare_digest`, per-client rate limit **before** auth | `tests/test_api.py` | The limiter is per process; no lockout or key rotation. |
| 14 | D | **API memory exhaustion** | 20 MB body cap; 411 for chunked bodies; ≤ 1,000 flows per JSON request; strict Pydantic validation | `tests/test_api.py` | One 20 MB pcap is parsed in memory. |
| 15 | I | Error responses or metrics leak data | Sanitized 500/422; `/metrics` has counts only; ports bound to `127.0.0.1` | `tests/test_api.py` | `/metrics` is unauthenticated. |
| 16 | T | Supply chain | Exact pins; Actions pinned by SHA; `permissions: contents: read`; Trivy on images and repo | `.github/workflows/ci.yml` | Base images pinned by tag, not digest; Trivy `ignore-unfixed`. |
| 17 | D | Train/serve skew | 43 features, all recomputed from packets with CIC definitions; parity test against an independent scapy/numpy reference (TCP flag ratios included); µs timing | `tests/test_flows_parity.py` | FIN/RST termination not replicated; 5 s windows split flows; the flag ratios are not model features (CIC's flag columns are broken). |

## What is deliberately out of scope

- Volumetric floods that saturate the link before packets reach the host. They need upstream scrubbing.
- Authenticated webhook receivers. Webhook mode sends a JSON POST without a signature.
- Multi-replica deployment. The rate limiter and rule state are per process.
