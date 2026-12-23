# Developer Defence Guide

Prepared for **Periyaraja P.M.** to understand, explain, and confidently defend `network_packet_analyzer` (`npa`) in technical interviews.

> **Transparency note:** The original project skeleton and dependency checks (`src/utils/dependency_check.py`, `src/utils/dependency_check_efficient.py`) come from the repository's existing commits on GitHub. Subsequent architecture expansion, modules, tests, and documentation were built collaboratively with an AI engineering assistant. Be ready to describe which parts you authored, which parts were assisted, and — most importantly — understand how every function below works so you can maintain and extend it yourself.

## End-to-End Mental Model (30-Second Pitch)

"Wireshark already excels at dissecting individual packets. Rather than cloning Wireshark, `npa` builds an offline **Network Behaviour Casebook** on top of TShark: it turns packets into deterministic bidirectional flows, normalizes traffic behaviour across 10 dimensions to compare a baseline capture against an investigation capture with compatibility safeguards, emits explainable findings separating **Observation / Inference / Alternative Explanation / Unknown**, and packages cases with SHA-256 tamper-evident manifests in a local terminal workbench."

## Core Transformations

1. **Packet → Flow** (`src/analysis/flow_engine.py`, `FlowEngine.process_packet`):
   - Undirected canonical key `(l4_proto, min((src_ip, src_port), (dst_ip, dst_port)), max(...))`
   - Deterministic ID `FL-` + first 12 uppercase hex chars of `SHA-256("proto|a_ip:a_port|b_ip:b_port|session_index")`.
   - `initiator` is the first observed source; forward vs reverse counters follow `(src_ip, src_port) == (initiator_ip, initiator_port)`.
   - TCP state transitions are tracked purely from *observed* flags — if no SYN was seen, the flow enters `MID_STREAM` rather than falsely assuming handshake success.
2. **Flow / Packet → Observations** (`DnsAnalyzer`, `EndpointInventoryBuilder`):
   - DNS query/response transactions pair by `(client_ip, txid, domain)` to compute latency and unanswered counts; Shannon entropy scores the leftmost label.
   - Endpoint metrics distinguish RFC 1918/4193/loopback/link-local/CGNAT addresses from external endpoints and join manual Endpoint Notebook labels separately (`label_source: "manual"`).
3. **Observations → Findings** (`src/detection/`):
   - Every rule inherits `DetectionRule` and defines a `RuleSpec` with `logic`, `required_observations`, `threshold_keys`, `evidence_fields`, `limitations`, and `false_positives`.
   - Every finding has 4 required reasoning fields (`observation`, `inference`, `alternative_explanation`, `unknown`) and explicit evidence refs (`packet_numbers`, `timestamps`, `flow_ids`, `protocol_fields`).
4. **Two Captures → Behavioural Diff** (`src/analysis/behaviour_compare.py`):
   - Safeguards run *first*: volume floor, duration ratio, link type, snaplen/truncation, backend parity, display-filter/limit scope, and protocol overlap.
   - Normalizes raw totals into rates (`pkts/s`, `flows/s`, `B/s`), percentage-point shifts, ratios, and median/P90 durations before comparing.
   - Never asserts a difference is malicious; caps confidence when safeguards warn.
5. **Case → Tamper-Evident Bundle** (`src/reports/manifest.py`, `src/reports/exporter.py`):
   - Streams SHA-256 of original PCAPs in 1 MiB chunks without modifying source files.
   - Computes canonical JSON (`sort_keys=True`, compact separators) digests per section and an envelope digest.
   - Explicitly disclaims legal chain-of-custody certification.

## Key Algorithms & Why They Were Chosen

- **Canonical 5-tuple + session index hashing:** Constant-time `O(1)` dictionary lookup per packet, deterministic IDs across runs, separates reused ephemeral ports after FIN/RST or idle timeout.
- **Shannon entropy on leftmost DNS label:** Simple `O(L)` measure (`-Σ p log2 p`) capturing randomness in DGA/encoded subdomains while explicitly documenting high-entropy benign false positives (CDNs, UUIDs, DKIM).
- **Coefficient of variation (`pstdev / mean`) for beacon-like timing:** Scale-invariant regularity metric comparing inter-flow start intervals across both 5-second and 5-minute cadences without hardcoding fixed intervals.
- **Bounded reference lists (`max_packet_refs_per_flow=200`):** Prevents unbounded RAM growth on high-volume flows while preserving exact `total_packets` and `total_bytes` counters and flagging `packet_refs_capped = True`.
- **Subsequence fuzzy matcher (`src/ui/tui/palette_actions.py`):** Zero external dependencies, deterministic ranking prioritizing exact substring and prefix hits for the `Ctrl+P` Command Palette.

## What the Implementation *Cannot* Detect (Honest Limits)

- Encrypted payloads (TLS/QUIC/SSH/VPN content) and encrypted DNS (DoH/DoT) hostnames.
- Malware identity, compromise status, authorization, or attacker intent from packets alone.
- Host-side process, user, or command-line attribution.
- Highly jittered beacons, single-session multiplexed C2 channels, or slow scans spanning beyond `flow_idle_timeout_sec` or capture boundaries.
- Full L7 dissection when running on the `stdlib-pcap-minimal` fallback without TShark.
- Packet loss or asymmetric routing upstream of the capture tap.
- Legal chain-of-custody compliance (SHA-256 manifest ensures technical tamper-evidence only).

## Important Classes & Functions to Know Cold

- `PacketRecord`, `FlowRecord`, `StructuredFinding`, `BehaviourDiffItem`, `EvidenceManifest` — `src/models.py`
- `TSharkBackend`, `parse_tshark_line`, `build_tshark_field_args` — `src/parsing/tshark_backend.py`
- `StdlibPcapBackend`, `_decode_dns_name` (note cycle protection!) — `src/parsing/stdlib_pcap_backend.py`
- `LiveCaptureSession.toggle_ui_paused` vs `stop` — `src/capture/live_capture.py`
- `FlowEngine`, `make_canonical_key`, `make_flow_id` — `src/analysis/flow_engine.py`
- `DnsAnalyzer`, `label_shannon_entropy` — `src/analysis/dns_analyzer.py`
- `is_private_ip` — `src/analysis/inventory.py`
- `analyze_pcap` — `src/analysis/pipeline.py`
- `compare_analyses`, `_evaluate_safeguards`, `_cap_confidence` — `src/analysis/behaviour_compare.py`
- `DetectionEngine`, all 9 rules in `src/detection/rules_*.py`
- `WorkspaceDB` — `src/storage/workspace_db.py`
- `CasebookManager` — `src/casebook/manager.py`
- `build_manifest`, `verify_manifest` — `src/reports/manifest.py`
- `detect_keybinding_conflicts` — `src/config/settings.py`
- `NpaWorkbenchApp`, `on_key` input guard — `src/ui/tui/app.py`

## Practice Interview Questions & Technically Accurate Answers

**Q1: Why not just compare packet counts between `baseline.pcap` and `incident.pcap`?**  
*A:* Raw counts confound duration, traffic volume, and capture scope. If `incident.pcap` ran 5× longer, raw counts look 5× higher with zero behavioural change. `compare_analyses()` runs 7 safeguard checks first (volume floor, duration ratio, link type, snaplen/truncation, backend parity, display-filter/limit scope, protocol overlap) and normalizes metrics into rates (`pkts/s`, `flows/s`, `B/s`), percentage-point shares, and duration percentiles (median/P90), capping confidence when safeguards warn.

**Q2: How do both directions of a TCP connection get the same `flow_id`?**  
*A:* `make_canonical_key()` sorts the two `(ip, port)` endpoints lexicographically and pairs them with the transport protocol. The first packet seen establishes `initiator_ip/port` so forward and reverse counters stay directional, while both directions hash to the identical `FL-<12-hex>` ID. When a completed flow (`FIN_BOTH` or `RST`) sees a fresh non-ACK `SYN`, or when idle/active timeouts expire, `session_index` increments so reused ephemeral ports produce distinct IDs.

**Q3: Why did you avoid `ipaddress.is_private` for outbound/inbound classification?**  
*A:* In Python 3.11+, `is_private` includes RFC 5737 documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and changed semantics across versions. Matching explicit RFC 1918, RFC 6598, RFC 4193, loopback, and link-local CIDRs ensures predictable behaviour across Python 3.10–3.15 and correctly treats TEST-NET fixtures as non-private.

**Q4: How do you prevent command injection and external leaks when calling TShark?**  
*A:* `TSharkBackend` and `LiveCaptureSession` pass explicit argv lists to `subprocess.Popen` (never `shell=True`), include `-n` to disable DNS/name resolution so observed IPs are never queried externally, and always terminate/wait on child processes in `finally` / `on_unmount`.

**Q5: If a user hits `Space` to pause the live capture view, are packets dropped?**  
*A:* No. `LiveCaptureSession` keeps reading TShark output into `_ring` (and `dumpcap`/`tshark -w` keeps writing raw PCAP evidence to disk). `toggle_ui_paused()` only freezes updates to `_ui_snapshot`, which is the copy rendered by `LiveCaptureWorkspace`. Switching screens never stops capture; only explicit Stop or app exit (`on_unmount`) terminates it.

**Q6: How does the DNS parser handle malformed compression pointers?**  
*A:* In `StdlibPcapBackend._decode_dns_name()`, a `seen: set[int]` tracks visited offsets. Any pointer cycle immediately terminates decoding instead of looping forever. Full dissection should still use TShark (`wireshark-cli`).

**Q7: Why does the manifest not claim legal chain-of-custody?**  
*A:* Legal chain-of-custody requires organizational procedures, identity verification, physical/digital access logs, and often trusted timestamping/signatures. A local SHA-256 manifest guarantees *technical tamper-evidence* (any change to notes, decisions, config, IDs, or capture hash invalidates `verify_manifest()`), which is useful for reproducibility without making legal claims the software cannot enforce.

**Q8: How do you keep memory bounded on large PCAP files?**  
*A:* SHA-256 is computed in 1 MiB streaming chunks; TShark stdout is iterated line-by-line rather than buffered via JSON; per-flow `packet_numbers` and per-domain references are capped; the timeline keeps top-ranked events up to `max_flow_events`; and live capture uses a fixed-capacity `collections.deque(maxlen=buffer_size)`. One known scaling limit is `FlowEngine._completed` and `_active` holding summary records in RAM — for multi-million-flow captures, periodic flushing of closed flows to SQLite or Parquet would be the next step.

**Q9: Why does your beacon rule trigger false positives and how do you communicate that?**  
*A:* Monitoring agents, NTP, Slack/email sync, and cron API pollers all show low coefficient of variation. The rule never claims "C2 detected": it labels the finding *Beacon-Like Periodic Traffic*, states benign alternatives in `ALTERNATIVE EXPLANATION`, lists missing host context in `UNKNOWN`, records `thresholds_used`, and includes `false_positive_notes` and `limitations` directly in the data model.

**Q10: How do you test a Textual TUI and CLI safely without polluting your real database?**  
*A:* Both support isolation: `NPA_HOME` overrides the workspace directory for CLI tests, and `NpaWorkbenchApp(db=WorkspaceDB(tmp_path))` injects a temporary SQLite database for Textual Pilot tests. Pure logic (`palette_actions.py`, `detect_keybinding_conflicts`, `parse_tshark_line`) is decoupled from Textual and `tshark` so unit tests stay fast and deterministic.
