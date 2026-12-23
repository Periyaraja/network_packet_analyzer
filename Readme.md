# Network Packet Analyzer (`npa`)

**Owner:** Periyaraja P.M.  
**Repository:** https://github.com/Periyaraja/network_packet_analyzer

`npa` is a terminal-first, evidence-driven **Network Behaviour Casebook** and passive network investigation workbench. Instead of rebuilding Wireshark's protocol dissectors, it delegates packet dissection to **TShark** (with optional **PyShark** compatibility and a clearly labeled minimal stdlib fallback) and focuses original engineering effort on:

- **Network Behaviour Casebook (`npa compare`)** — normalized offline comparison between `baseline.pcap` and `incident.pcap` across 10 behavioural dimensions with compatibility safeguards.
- **Evidence-First Investigation Model** — every finding and behavioural difference separates `OBSERVATION`, `INFERENCE`, `ALTERNATIVE EXPLANATION`, and `UNKNOWN`, linked directly to packet numbers, timestamps, and canonical flow IDs.
- **Deterministic Bidirectional Flow Engine** — canonical direction-independent `FL-<12-hex>` flow identifiers, directional packet/byte counters, observable TCP flag/state progression, unanswered attempt tracking, and session rollover.
- **Explainable Detection Rules** — 9 modular, self-documented rules with configurable thresholds, explicit limitations, and false-positive notes.
- **Tamper-Evident Evidence Manifests** — SHA-256 capture digests (original PCAPs are never modified), canonical section hashes, and manifest verification. *(Technical reproducibility only — not legal chain-of-custody certification.)*
- **Local Personal Security Lab (CLI + optional 12-workspace Textual TUI)** — SQLite-backed cases, notes, hypothesis decisions, bookmarks, manual endpoint labels, saved baselines, profiles, layouts, and conflict-checked keybindings. Zero external uploads.

## Installation

Core engine and headless CLI use only the Python standard library (Python 3.10+).

```bash
# Editable install (core CLI)
pip install -e .

# Optional Rich output + 12-workspace Textual TUI
pip install -e ".[tui]"

# Optional PyShark adapter
pip install -e ".[pyshark]"
```

For full L2–L7 protocol dissection and passive live capture, install Wireshark CLI:

- **Fedora:** `sudo dnf install wireshark-cli`
- **Debian/Ubuntu:** `sudo apt install tshark`
- **Windows:** Install Wireshark (with TShark + Npcap) and add TShark to `PATH`.

## Core Commands

```bash
npa --help
npa doctor
npa live --list
npa live --interface wlan0
npa analyze capture.pcap
npa compare baseline.pcap incident.pcap
npa compare baseline.pcap incident.pcap --save-case --export report.md
npa case list
npa case show <CASE-ID>
npa case evidence <CASE-ID> <ITEM-ID>
npa case note <CASE-ID> "Verified lab host."
npa case hypothesis <CASE-ID> <ITEM-ID> accept
npa case status <CASE-ID> <ITEM-ID> benign
npa case export <CASE-ID> --format json --output case.json
npa verify-manifest case.manifest.json
npa rules
npa profile list
npa label set 192.168.1.10 "My Laptop" --category host
npa baseline save clean-home baseline.pcap
npa tui
```

If installed without editable script setup, invoke via `python3 -m src.ui.cli <command>`.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

TUI Pilot tests in `tests/test_tui.py` run automatically when `textual` is installed (`pip install -e ".[tui]"`).

## Documentation

- [Technical Architecture](docs/TECHNICAL_ARCHITECTURE.md)
- [Engineering Decisions](docs/ENGINEERING_DECISIONS.md)
- [Technical Walkthrough](docs/TECHNICAL_WALKTHROUGH.md)
- [Developer Defence Guide](docs/DEVELOPER_DEFENCE_GUIDE.md)

## Scope & Limitations

- Live capture is strictly **passive** (no packet injection, active scanning, or external DNS lookups via TShark `-n`).
- Without TShark, `npa` falls back to `stdlib-pcap-minimal` (Ethernet II/802.1Q, SLL/SLL2, Raw IP, Loopback + IPv4/IPv6 + TCP/UDP/ICMP/ICMPv6 + basic DNS only) and records explicit warnings in metadata and findings.
- Behavioural differences and triggered rules are investigative leads, **not** proof of malware, compromise, or data exfiltration.
- Existing dependency utilities in `src/utils/dependency_check.py` and `src/utils/dependency_check_efficient.py` from the repository's original commits are preserved.
