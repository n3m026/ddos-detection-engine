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
| 1 | D | Malformed or hostile pcap crashes the parser or exhausts the API | `flows.py`: a bad packet is skipped, never raised; a bad link type or a non-pcap file becomes a `ValueError` and then HTTP 400. API: 20 MB body cap, `Content-Length` required (411), 120 requests/min per client before auth | `tests/test_flows_robustness.py` (garbage, truncated, ARP, wrong link type, non-pcap, 13-byte file); `tests/test_api.py` (413, 411, 400) | No fuzzing campaign has been run. A 20 MB capture of small packets still costs CPU; per-flow state grows with the number of flows in one upload. |
| 2 | S | ML evasion by **payload padding** | The rate rule counts packets, so bytes cannot hide it. Policy: a rate-rule hit leads to a block. | `reports/evasion.md`: 100 B of padding drops overall recall from **0.707 to 0.427** (Syn 0.53→0.08, Portmap 0.93→0.83). Padding leaves the packet rate unchanged. | Padding that also stays under `src_max_pps` evades both layers. |
| 3 | S | ML evasion by **low-and-slow** sending | The rate rule caps every source at `max_pps`. | `reports/evasion.md`: slowing 1000× drops Portmap recall **0.934→0.283** and NetBIOS **1.00→0.40**. LDAP, MSSQL and UDP stay ≥ 0.995. | Traffic below `max_pps` evades both layers by design. The cap limits the harm each source can do; it does not detect the traffic. |
| 4 | D | **Cross-day Syn blind spot** in the model | Deterministic `src_rate` rule (`pipeline.py`) | Cross-day Syn recall **0.53**, Syn family F1 **0.00** (`reports/evaluation.md`; only 533 Syn training flows). Live lab, nftables mode: 5,000 SYN-only flows scored **p ≤ 0.0042** by the model, and `src_rate` caught them; the source was blocked. | A SYN flood from **random spoofed sources** has no loud single source: `dst_rate` raises an alert but does not block (on purpose). It needs SYN cookies or upstream filtering. |
| 5 | D / S | **Spoofed or misattributed source causes self-DoS** through mitigation | `mitigation.py`: loopback, unspecified, link-local and multicast addresses, this host's own addresses, and `DDOSGUARD_PROTECTED_CIDRS` are refused before any action. Every block has a TTL (kernel-side timeout too). Model-only blocks need p ≥ 0.99. | `tests/test_mitigation.py`, real-kernel `tests/integration/test_nftables_live.py`. **Live:** the model flagged the API's own reply traffic (p = 0.9978 in dry-run, 0.9953 in nftables mode); the block of `172.28.0.10` was `refused-protected`. | A spoofed address of a legitimate third party can still be blocked for one TTL (120 s in the lab, 300 s by default). |
| 6 | E / T | **Command injection into `nft`** | `ipaddress.ip_address()` validation, canonical form, argument list with `shell=False`; nothing else reaches `nft` | `tests/test_mitigation.py`: `1.2.3.4; rm -rf /`, `$(id)`, `10.0.0.0/8`, `localhost` and more are refused and `nft` never runs. The argv is checked exactly. | No known path. The `nft` binary itself is trusted. |
| 7 | T / R | **Audit log tampering** (edit, delete, insert, reorder) | `audit.py`: SHA-256 chain over `prev_hash, seq, ts, event, payload digest`; contiguous `seq`; genesis link; WAL with `BEGIN IMMEDIATE`, so concurrent writers cannot fork the chain | `tests/test_audit.py`: edited payload, recomputed row, deleted row, inserted row, gap, altered genesis, 8 threads × 40 appends with no fork. Live: `verify_audit_log.py` → `OK: 6 entries` in both lab modes. | **Truncating the newest entries or rewriting the whole chain** is only detected with `--expect-head` against a hash stored elsewhere. There is no signing key, so anyone with write access to the DB can recompute SHA-256. |
| 8 | T | **Model tampering** (swapped or edited artifact) | `models/manifest.json` holds a SHA-256 per artifact, and `Detector` refuses to load on any mismatch. No pickle anywhere (XGBoost JSON + ONNX). `.gitattributes` keeps the bytes identical across checkouts. | `tests/test_model.py`, `tests/test_cli.py` (one appended byte → exit 1, `sha256 mismatch`) | The manifest sits next to the models: someone who can write both can replace both. In the container both are baked into a read-only image layer. |
| 9 | S / D | **API key brute force** | Key of at least 32 characters, enforced at startup; `secrets.compare_digest`; per-client rate limit applied **before** auth | `tests/test_api.py` (401 for wrong, missing, prefix and suffix keys; 429 after the limit; short key refuses to start) | The limiter is in memory and per process, so a distributed guess from many IPs is only slowed. There is no lockout and no key rotation. |
| 10 | D | **API memory exhaustion** | 20 MB body cap; chunked bodies refused (411); at most 1,000 flows per JSON request; Pydantic rejects NaN, Inf, negative values and unknown fields | `tests/test_api.py` | One 20 MB pcap is parsed fully in memory. *Estimate:* the cap also limits what one 5 s sensor window can carry (at most about 119k packets of 1024 B UDP at snaplen 160); bigger windows get 413. |
| 11 | I | Error responses leak internals; metrics leak data | 500 → `{"detail":"internal error","request_id":…}`; 422 lists field locations and messages without the input; `/metrics` has counts only; all ports bound to `127.0.0.1` | `tests/test_api.py` (secret text absent from the 500 body; NaN not echoed) | `/metrics` is unauthenticated (normal for Prometheus); anyone with lab-host access can read the counters. |
| 12 | E | Container breakout or privilege misuse | API: non-root uid 10001, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, tmpfs `/tmp`, only `/data` writable. nftables mode adds **only** `NET_ADMIN`, never `privileged`. | CI builds and runs both modes. Trivy: **0 fixable HIGH/CRITICAL** in `ddosguard-api` and `ddosguard-sensor` (Debian 12.15) and in the repository. | nftables mode runs the API as **root inside the container** (with only `NET_ADMIN`), because Docker gives no ambient capabilities to non-root users. The sensor drops `no-new-privileges`, because its tcpdump needs the `cap_net_raw` file capability. |
| 13 | T | Supply chain (dependencies, actions, images) | Exact pins in `requirements*.txt`; GitHub Actions pinned by commit SHA; `permissions: contents: read`; Trivy on images and repo | `.github/workflows/ci.yml` | Base images are pinned by tag, not digest. Trivy runs with `ignore-unfixed`, so known-unfixable CVEs are not gated. |
| 14 | D | Train/serve skew makes live verdicts differ from evaluation | Only 36 features that `flows.py` recomputes with CIC definitions; parity test against an independent scapy/numpy reference; µs timing kept end to end (NFStream rejected: whole-ms timestamps) | `tests/test_flows_parity.py` | CICFlowMeter's TCP FIN/RST flow termination is not replicated, and the Java tool is not run in the parity test. Windowed capture splits flows at 5 s boundaries. |

## What is deliberately out of scope

- Volumetric floods that saturate the link before packets reach the host. They need upstream scrubbing.
- Authenticated webhook receivers. Webhook mode sends a JSON POST without a signature.
- Multi-replica deployment. The rate limiter and rule state are per process.
