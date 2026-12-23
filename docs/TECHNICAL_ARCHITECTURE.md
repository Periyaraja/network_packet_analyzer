# Technical Architecture

This document describes the actual module structure and data flow of `network_packet_analyzer` (`npa`), owned by Periyaraja P.M.

## High-Level Pipeline

```text
PCAP / Live Interface
   │
   ▼
[Acquisition & Dissection]   src/capture/  |  src/parsing/
   │   (TShark `-T fields -n` streaming, optional PyShark, or labeled stdlib fallback)
   ▼
Normalized PacketRecord stream (bounded memory)
   │
   ├──► [Flow Reconstruction]      src/analysis/flow_engine.py
   │      Canonical 5-tuple -> deterministic FL-<12-hex> IDs, TCP state progression
   ├──► [DNS Investigation]        src/analysis/dns_analyzer.py
   │      RCODEs, TTLs, latencies, Shannon entropy, per-minute buckets
   └──► [Endpoint Inventory]       src/analysis/inventory.py
          Observed bytes/packets/peers + manual Endpoint Notebook labels
   │
   ▼
[Explainable Detection Engine]     src/detection/
   │   9 modular rules parameterized by AnalysisProfile
   ▼
[Evidence Timeline]                src/analysis/timeline.py
   │   Chronological merge of flows, DNS anomalies, findings
   ▼
[Network Behaviour Casebook]       src/analysis/behaviour_compare.py
   │   Safeguards -> normalized 10-dimension baseline vs incident diffs
   ▼
[Casebook & Persistence]           src/casebook/  |  src/storage/workspace_db.py (SQLite)
   │   Cases, finding decisions, notes, bookmarks, labels, baselines, layouts, prefs
   ▼
[Reports & Tamper-Evident Manifest] src/reports/
   │   Markdown / JSON atomic writes + canonical SHA-256 sidecar manifest
   ▼
[Presentation]                     src/ui/cli.py  |  src/ui/tui/ (optional Textual)
```

## Module Responsibilities

| Package / File | Responsibility | External Dependencies |
| --- | --- | --- |
| `src/models.py` | Shared dataclasses (`PacketRecord`, `CaptureMetadata`, `FlowRecord`, `DnsSummary`, `EndpointSummary`, `StructuredFinding`, `BehaviourDiffItem`, `AnalysisResult`, `EvidenceManifest`) | stdlib only |
| `src/utils/dependency_check.py` | Original repository dependency checker (preserved) | stdlib + optional `pyshark` |
| `src/utils/dependency_check_efficient.py` | Enhanced structured checker backing `npa doctor` (fixed Windows Npcap DLL check and optional-tool hints) | stdlib only |
| `src/utils/hashing.py` | Streaming 1 MiB SHA-256 file hashing and canonical JSON digests | stdlib only |
| `src/config/paths.py` | OS-appropriate local workspace directory (`NPA_HOME`, XDG on Linux, AppData on Windows) | stdlib only |
| `src/config/profiles.py` | 5 profiles (`quick-triage`, `deep-investigation`, `dns-audit`, `baseline-comparison`, `custom`) and `AnalysisThresholds` | stdlib only |
| `src/config/settings.py` | `WorkbenchPreferences`, `WorkspaceLayout`, `DEFAULT_KEYBINDINGS`, conflict detector | stdlib only |
| `src/storage/workspace_db.py` | Local SQLite schema (13 tables) for cases, decisions, notes, bookmarks, manual labels, recent PCAPs, baselines, filters, favourites, profiles, layouts, reports, prefs | stdlib `sqlite3` |
| `src/parsing/tshark_backend.py` | Primary streaming TShark `-T fields` subprocess wrapper (argv list, no shell, `-n` no DNS resolution) | `tshark` binary |
| `src/parsing/pyshark_backend.py` | Optional compatibility adapter preserving `pyshark` support | `pyshark` + `tshark` |
| `src/parsing/stdlib_pcap_backend.py` | Explicitly-labeled limited fallback reader (`is_limited=True`) for `.pcap` and basic `.pcapng` | stdlib only |
| `src/parsing/loader.py` | File validation, SHA-256 hashing, backend selection (`auto`, `tshark`, `pyshark`, `basic`) | stdlib only |
| `src/capture/interfaces.py` | Passive interface discovery (`tshark -D`, Linux `/sys/class/net`, optional `psutil`) | stdlib / `tshark` |
| `src/capture/live_capture.py` | Passive background capture with ring buffer, optional raw PCAP dump, and UI-pause isolation | `tshark` / `dumpcap` |
| `src/analysis/flow_engine.py` | Bidirectional flow state machine with canonical flow IDs and bounded packet reference lists | stdlib only |
| `src/analysis/dns_analyzer.py` | DNS query/response pairing, RCODE distribution, entropy, TTL stats, latency matching | stdlib only |
| `src/analysis/inventory.py` | Per-IP traffic counters and explicit RFC1918/4193/loopback/CGNAT classification joined with manual labels | stdlib only |
| `src/analysis/timeline.py` | Ranked chronological timeline builder | stdlib only |
| `src/analysis/pipeline.py` | Streaming single-capture orchestration returning `AnalysisResult` | internal |
| `src/analysis/behaviour_compare.py` | Signature 10-dimension offline behavioural comparison engine with safeguard checks | internal |
| `src/detection/*` | `DetectionRule` ABC, `RuleSpec` metadata, 9 rules across scanning/DNS/behaviour, `DetectionEngine` | stdlib only |
| `src/casebook/manager.py` | Case lifecycle, notes, hypothesis/status updates, evidence inspection, export orchestration | internal |
| `src/reports/manifest.py` | Section-digest and envelope-digest tamper-evident manifest generation and verification | stdlib only |
| `src/reports/exporter.py` | Atomic Markdown/JSON exporters + `.manifest.json` sidecar | stdlib only |
| `src/ui/theme.py` & `formatters.py` | Dark palette with `NO_COLOR`/non-TTY fallback and optional Rich formatting | optional `rich` |
| `src/ui/cli.py` | Headless `npa` CLI covering analysis, comparison, case management, doctor, live capture, profiles, labels, baselines, bookmarks, manifest verification | stdlib only |
| `src/ui/tui/` | Optional 12-workspace Textual workstation (`state.py`, `palette_actions.py`, `palette.py`, `modals.py`, `app.py`, `styles.tcss`, `screens/*.py`) | optional `textual` + `rich` |

## Presentation / Engine Separation

No module under `src/analysis/`, `src/detection/`, `src/parsing/`, `src/capture/`, `src/casebook/`, `src/reports/`, or `src/storage/` imports `rich` or `textual`. The pure-Python palette action definitions and fuzzy matcher (`src/ui/tui/palette_actions.py`) are also decoupled from `textual` so they remain directly unit-testable.

## Persistence Schema (`workspace.db`)

SQLite enforces foreign keys (`PRAGMA foreign_keys = ON;`) with short-lived per-operation transactions. Core tables:
- `cases` — metadata, capture paths/SHA-256, serialized `analysis_json` and `comparison_json`.
- `finding_decisions` — composite primary key `(case_id, item_id)` storing `status` (`open|benign|unresolved`) and `hypothesis_state` (`pending|accepted|rejected`).
- `notes` and `bookmarks` — linked optionally to `case_id` and target evidence (`packet|flow|endpoint|dns|finding|timeline|diff`).
- `endpoint_labels` — manual Endpoint Notebook entries (never mixed into raw packet observations; always tagged `[manual]`).
- `recent_pcaps`, `saved_baselines`, `saved_filters`, `favourite_commands`, `profiles`, `layouts`, `reports`, `preferences`.

## Security & Safety Boundaries

- **Strictly passive:** No packet injection, ARP spoofing, or active port scanning. TShark runs with `-n` so observed IPs are never resolved over DNS.
- **Subprocess safety:** All `tshark`/`dumpcap` invocations pass explicit argv lists (`shell=False`) and clean up child processes in `finally` / `on_unmount`.
- **Evidence immutability:** Original PCAP files are opened read-only and never modified; hashes are streamed in 1 MiB chunks.
- **Local-only storage:** External AI remains disabled (`ENABLE_AI=false` in `.env.example`), and no captures, notes, or metadata are transmitted externally.
