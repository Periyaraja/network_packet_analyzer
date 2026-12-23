# Technical Walkthrough

Step-by-step trace of how `npa` processes packets end-to-end across the actual codebase.

## 1. Entry Point & Command Routing

- `pyproject.toml` exposes `[project.scripts] npa = "src.ui.cli:main"`.
- `src/ui/cli.py` builds an `argparse` parser for `doctor`, `live`, `analyze`, `compare`, `case`, `rules`, `profile`, `label`, `baseline`, `bookmark`, `verify-manifest`, and `tui`.
- Logging is configured via `src/utils/logging_setup.py`; in `tui` mode `stderr=False` so log lines never corrupt the alternate screen.

## 2. From Capture File to `PacketRecord` Stream

1. `CasebookManager.open_analysis_case()` (`src/casebook/manager.py`) resolves the active `AnalysisProfile` (from SQLite custom profiles merged with built-ins in `src/config/profiles.py`) and loads manual labels from `WorkspaceDB.get_endpoint_labels()`.
2. `analyze_pcap()` (`src/analysis/pipeline.py`) calls `open_capture_stream()` (`src/parsing/loader.py`).
3. `open_capture_stream()` validates that the file exists and is non-empty, picks a backend (`auto` prefers `TSharkBackend`, otherwise `StdlibPcapBackend`), streams a SHA-256 hash using `sha256_file()` (`src/utils/hashing.py`, 1 MiB chunks), and initializes `CaptureMetadata`.
4. `TSharkBackend.iter_packets()` (`src/parsing/tshark_backend.py`) spawns `tshark -n -T fields ...` via `subprocess.Popen` (argv list, no shell) and yields `PacketRecord` instances via `parse_tshark_line()`.
   - When TShark is absent and `auto`/`basic` is selected, `StdlibPcapBackend` (`src/parsing/stdlib_pcap_backend.py`) parses `.pcap` (LE/BE, µs/ns) or basic `.pcapng` (IDB + EPB blocks) and appends an explicit limitation warning to `stats.warnings` with `is_limited = True`.

## 3. Single-Pass Streaming Aggregation

Inside the loop in `src/analysis/pipeline.py`, each `PacketRecord` updates:
- Global protocol counts, top destination port counts, and RFC 1918/4193 private↔public inbound/outbound byte totals.
- `FlowEngine.process_packet()` (`src/analysis/flow_engine.py`):
  - Computes canonical key `(l4_proto, min_ep, max_ep)`.
  - Checks `_should_rollover()` (idle timeout, active timeout, or fresh TCP SYN after RST/FIN_BOTH).
  - Determines direction (`is_fwd`) by comparing packet source `(src_ip, src_port)` to the flow's `initiator_ip/port`.
  - Updates forward/reverse packet & byte counters, bitwise ORs TCP flags, caps `packet_numbers` at `max_packet_refs_per_flow`, and advances observable TCP state progression (`SYN_SENT` → `SYN_ACK` → `ESTABLISHED` → `DATA` → `FIN_WAIT` → `CLOSED_FIN` or `RESET` or `MID_STREAM`).
  - On `finalize()`, flags unanswered TCP SYNs (`packets_rev == 0`) and unanswered DNS queries, then sorts deterministically by `(first_seen, flow_id)`.
- `DnsAnalyzer.process_packet()` (`src/analysis/dns_analyzer.py`):
  - Tracks per-domain query/response counts, RCODEs (`NXDOMAIN`, `SERVFAIL`, `REFUSED`), QTYPEs, clients, resolved IPs, min/max/avg TTL, UTC per-minute query buckets, leftmost-label Shannon entropy, and query→response latencies matched by `(client_ip, txid, domain)`.
- `EndpointInventoryBuilder.process_packet()` (`src/analysis/inventory.py`):
  - Aggregates sent/received counters, unique peer sets, contacted/served ports, protocols, DNS query/NXDOMAIN counts, private/external classification, and joins any manual Endpoint Notebook label (tagged `label_source: "manual"` in `to_dict()`).

## 4. Detection Rules & Timeline

- `DetectionEngine.run()` (`src/detection/engine.py`) executes only rules listed in `profile.enabled_rules`:
  - Scanning (`src/detection/rules_scanning.py`): `TcpSynScanRule`, `HorizontalScanRule`
  - DNS (`src/detection/rules_dns.py`): `DnsAnomalyRule`, `DnsQueryFrequencyRule`
  - Behaviour (`src/detection/rules_behaviour.py`): `RepeatedConnectionRule`, `BeaconLikeTrafficRule`, `UnusualDestinationRule`, `TrafficAsymmetryRule`, `LongLivedConnectionRule`
- If `metadata.backend_is_limited` is `True`, a limitation note is appended to every emitted `StructuredFinding`.
- `build_timeline()` (`src/analysis/timeline.py`) merges ranked flows (prioritizing unanswered, highest bytes), notable DNS domains, and anchored findings into a sorted chronological list of `TimelineEvent` objects.

## 5. Network Behaviour Casebook (`baseline.pcap` vs `incident.pcap`)

`compare_pcaps()` (`src/analysis/behaviour_compare.py`) runs `analyze_pcap()` on both files using the exact same profile, filter, and backend preference, then invokes `compare_analyses()`:
1. `_evaluate_safeguards()` verifies 7 checks and derives `compatible` plus `confidence_cap` (`high`, `medium`, or `low`).
2. Evaluates all 10 behavioural dimensions:
   1. `new_endpoints`
   2. `new_destination_ports`
   3. `protocol_distribution` (percentage-point delta)
   4. `communication_frequency` (flows/s & pkts/s ratio)
   5. `inbound_outbound_pattern` (outbound byte share & B/s)
   6. `new_dns_domains`
   7. `dns_response_behaviour` (NXDOMAIN/SERVFAIL/unanswered pp deltas)
   8. `connection_durations` (median & P90 deltas)
   9. `repeated_patterns` (doubled session counts + inter-arrival CV check)
   10. `traffic_volume` (bytes/s ratio)
3. Caps every diff's confidence using `_cap_confidence(desired, conf_cap)` and populates all 4 evidence-first sections plus baseline/incident packet refs.

## 6. Case Persistence & Tamper-Evident Export

- `WorkspaceDB` (`src/storage/workspace_db.py`) stores cases, decisions, notes, bookmarks, labels, recent PCAPs, baselines, filters, favourites, custom profiles, layouts, reports, and preferences locally.
- `CasebookManager.export_case()` loads the case + notes + bookmarks + decisions, calls `export_case_bundle()` (`src/reports/exporter.py`), writes the report atomically via temp file + `os.replace`, and writes a `.manifest.json` sidecar produced by `build_manifest()` (`src/reports/manifest.py`).
- `verify_manifest()` recomputes every section digest and the top-level envelope digest over canonical sorted JSON.

## 7. Interactive Textual Workbench (`npa tui`)

- `NpaWorkbenchApp` (`src/ui/tui/app.py`) owns a single `WorkbenchContext` (`src/ui/tui/state.py`), the `WorkspaceDB`, the `CasebookManager`, and any running `LiveCaptureSession`.
- Mounting/switching between the 12 screens under `src/ui/tui/screens/` never discards `ctx.active_case_id`, `ctx.selected`, or `ctx.live_session`.
- `NoteEditorModal` (`src/ui/tui/modals.py`) checks `_is_dirty()` before dismissing and opens `ConfirmModal` if unsaved text is present.
- `PreferencesWorkspace` validates candidate keybindings via `detect_keybinding_conflicts()` before saving.
- `on_unmount()` guarantees `live_session.stop()` runs cleanly on exit.
