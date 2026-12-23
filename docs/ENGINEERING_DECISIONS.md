# Engineering Decisions

Key architectural trade-offs made while evolving `network_packet_analyzer` from its initial dependency-check utility into a terminal-first investigation workbench.

## 1. Preserve Existing Foundation & Keep Core Stdlib-Only

- **Decision:** Keep `src/utils/dependency_check.py`, `src/utils/dependency_check_efficient.py`, `src/*/` package layout, `data/{uploads,reports}/.gitkeep`, and `requirements.txt` intact. Build all new core engines using Python 3.10+ standard library modules (`dataclasses`, `sqlite3`, `hashlib`, `struct`, `ipaddress`, `statistics`, `subprocess`, `argparse`).
- **Why:** Reduces supply-chain risk, guarantees the CLI works over minimal SSH environments on Linux and Windows, avoids Python-version wheel breakage (the current host runs Python 3.15.2), and makes every line straightforward to inspect and defend.

## 2. TShark Streaming (`-T fields`) as Primary Dissector, Not Rebuilding Wireshark

- **Decision:** Delegate L2–L7 dissection to `tshark -n -T fields -E separator=\t` streamed line-by-line rather than loading entire JSON trees or writing custom HTTP/TLS/SMB dissectors. Keep `PySharkBackend` as an optional adapter (`--backend pyshark`) and `StdlibPcapBackend` as an explicitly labeled fallback (`is_limited=True`).
- **Why:** TShark's C dissectors are battle-tested and far deeper than any Python reimplementation. Streaming tab-separated lines keeps memory bounded on large captures and eliminates PyShark's asyncio event-loop overhead. The limited fallback exists strictly so synthetic `.pcap` unit tests and constrained machines without `tshark` still execute honestly with clear warnings.

## 3. Canonical Direction-Independent Flow IDs + Session Rollover

- **Decision:** Compute `canonical_key = (proto, min(ep_a, ep_b), max(ep_a, ep_b))` and hash `(proto, a, b, session_index)` with SHA-256 truncated to 12 hex characters (`FL-<hex>`). Roll over `session_index` on idle timeout, active timeout, or a fresh TCP SYN after FIN+FIN or RST.
- **Why:** Both directions of a conversation map to the identical `flow_id` across Flow Explorer, Threat Findings, Timeline, Casebook, and exported reports, while avoiding conflating reused ephemeral ports across separate sessions.

## 4. Explicit Private-Network CIDR Checks Instead of `ipaddress.is_private`

- **Decision:** Check explicit RFC 1918, RFC 6598 (CGNAT), RFC 4193 (ULA), loopback, and link-local networks in `src/analysis/inventory.py` rather than calling `addr.is_private`.
- **Why:** Python's `ipaddress.IPv4Address.is_private` semantics include documentation TEST-NET blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and changed across Python 3.11/3.12+. Explicit CIDR lists behave identically across Python 3.10–3.15 and properly handle RFC 5737 test captures. *(This bug was actually caught by our unit tests!)*

## 5. Normalization & Safeguards Before Behavioural Comparison

- **Decision:** In `src/analysis/behaviour_compare.py`, evaluate 7 safeguard checks first (packet volume floor, duration ratio, link-type parity, snaplen/truncation, backend parity, display-filter/packet-limit scope, protocol overlap) and normalize metrics as rates (`pkts/s`, `flows/s`, `B/s`), percentage points, ratios, and percentiles rather than raw counts.
- **Why:** Comparing raw counts between a 30-second idle capture and a 10-minute busy capture produces meaningless false alarms. Safeguards downgrade the maximum allowed confidence (`high` → `medium` → `low`) or mark captures `INCOMPATIBLE` (e.g., empty capture or mismatched parsing backend).

## 6. Evidence-First 4-Part Output Schema

- **Decision:** Require every `StructuredFinding` and `BehaviourDiffItem` to populate `observation`, `inference`, `alternative_explanation`, and `unknown`, plus packet/flow references and limitations. Keep AI disabled by default (`ENABLE_AI=false`).
- **Why:** Prevents unsupported claims ("malware detected", "compromised", "exfiltration") when packet captures alone cannot establish host process identity, authorization, or encrypted payload content.

## 7. Tamper-Evident Manifest Without Legal Over-Claims

- **Decision:** Export a sidecar `.manifest.json` containing SHA-256 hashes of original PCAPs, config snapshot, finding/diff IDs, evidence references, investigator annotations, per-section digests, and an envelope digest — paired with an explicit disclaimer that it is **not** legal chain-of-custody certification.
- **Why:** Provides strong technical reproducibility and immediately detects post-export edits to notes, decisions, findings, or capture references without misrepresenting legal evidentiary status.

## 8. Textual TUI Decoupled from Engine + Typing-Safe Shortcuts

- **Decision:** Make `textual` and `rich` optional (`pip install -e ".[tui]"`). Keep `npa` CLI completely independent. Separate `palette_actions.py` from `palette.py`. Guard single-character shortcuts in `on_key` when `Input`/`TextArea` holds focus, and only register `Ctrl+P` / `Ctrl+Q` with `priority=True`.
- **Why:** Single-letter shortcuts (`b`, `n`, `c`, `r`, `space`, `1–9`, `/`, `?`) must never steal keystrokes while typing filters, file paths, or investigation notes.

## 9. Separating UI View Pause from Live Capture Acquisition

- **Decision:** `LiveCaptureSession` maintains an internal bounded ring buffer (`_ring`) updated by the background reader thread, and a separate `_ui_snapshot` list returned to the UI. `toggle_ui_paused()` freezes only `_ui_snapshot` copying while TShark and optional `dumpcap` recording continue uninterrupted.
- **Why:** Pausing screen scrolling to inspect a packet must never drop evidence during a live incident. Switching workspaces leaves `app.ctx.live_session` running until explicitly stopped or the application exits.

## 10. Stdout Purity in CLI `--json` Mode

- **Decision:** When `--json` and `--export` are combined in `npa analyze` or `npa compare`, write export path confirmation lines to `stderr` instead of `stdout`.
- **Why:** Ensures `stdout` always contains pure, parseable JSON for piping into `jq` or automation scripts. *(Caught by `tests/test_cli.py`.)*
