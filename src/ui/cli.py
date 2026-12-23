"""Headless, terminal-first CLI entry point (`npa`) for Network Packet Analyzer.

Maintains full independence from the optional Textual TUI so scripting, SSH sessions,
and CI/automated verification work cleanly with or without Rich/Textual installed.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import time
from pathlib import Path
from typing import Sequence

from src import __author__, __ruleset_version__, __version__
from src.capture.interfaces import list_interfaces
from src.capture.live_capture import LiveCaptureSession
from src.casebook.manager import CasebookManager
from src.config.profiles import resolve_profile
from src.detection.engine import list_rule_specs
from src.reports.manifest import verify_manifest
from src.storage.workspace_db import WorkspaceDB
from src.ui.formatters import (
    format_analysis_result,
    format_case_detail,
    format_comparison_result,
    format_doctor_report,
)
from src.utils.dependency_check_efficient import build_npa_doctor_report
from src.utils.hashing import sha256_file
from src.utils.logging_setup import configure_logging


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="npa",
        description=(
            f"Network Packet Analyzer v{__version__} (by {__author__}) — "
            "Network Behaviour Casebook & evidence-first packet investigation workbench."
        ),
    )
    parser.add_argument("--version", action="version", version=f"npa {__version__} (ruleset {__ruleset_version__})")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI/Rich colors (SSH/log friendly).")
    parser.add_argument("--log-level", default="WARNING", choices=["DEBUG", "INFO", "WARNING", "ERROR"])

    sub = parser.add_subparsers(dest="command", required=True)

    # doctor
    p_doc = sub.add_parser("doctor", help="Check TShark, dumpcap, libpcap/Npcap, and optional UI dependencies.")
    p_doc.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report.")

    # live
    p_live = sub.add_parser("live", help="Run passive live packet capture (no injection or scanning).")
    p_live.add_argument("--interface", "-i", help="Network interface name (omit with --list to enumerate).")
    p_live.add_argument("--list", action="store_true", help="List available network interfaces and exit.")
    p_live.add_argument("--filter", "-Y", default="", help="Optional Wireshark display filter.")
    p_live.add_argument("--output", "-w", default="", help="Optional PCAP path to record raw evidence.")
    p_live.add_argument("--count", "-c", type=int, default=0, help="Stop after N packets (0 = until Ctrl+C).")

    # analyze
    p_an = sub.add_parser("analyze", help="Analyze a PCAP/PCAPNG file with flow reconstruction and rules.")
    p_an.add_argument("pcap", help="Path to capture file.")
    p_an.add_argument("--profile", "-p", default="", help="Analysis profile name.")
    p_an.add_argument("--filter", "-Y", default=None, help="Optional display filter.")
    p_an.add_argument("--max-packets", type=int, default=None, help="Cap packets analyzed (0 = unlimited).")
    p_an.add_argument("--backend", choices=["auto", "tshark", "pyshark", "basic"], default="auto")
    p_an.add_argument("--title", default="", help="Custom case title.")
    p_an.add_argument("--save-case", action="store_true", help="Persist analysis as an investigation case.")
    p_an.add_argument("--export", default="", help="Export report to given path (.md or .json).")
    p_an.add_argument("--format", choices=["markdown", "json"], default="markdown", dest="export_fmt")
    p_an.add_argument("--json", action="store_true", dest="as_json", help="Print full JSON result to stdout.")

    # compare (SIGNATURE FEATURE)
    p_cmp = sub.add_parser(
        "compare",
        help="Network Behaviour Casebook: compare baseline.pcap vs incident.pcap.",
    )
    p_cmp.add_argument("baseline", help="Reference baseline PCAP path.")
    p_cmp.add_argument("incident", help="Investigation / incident PCAP path.")
    p_cmp.add_argument("--profile", "-p", default="baseline-comparison", help="Analysis profile name.")
    p_cmp.add_argument("--filter", "-Y", default=None, help="Optional display filter applied to both captures.")
    p_cmp.add_argument("--max-packets", type=int, default=None, help="Cap packets analyzed per capture.")
    p_cmp.add_argument("--backend", choices=["auto", "tshark", "pyshark", "basic"], default="auto")
    p_cmp.add_argument("--title", default="", help="Custom case title.")
    p_cmp.add_argument("--save-case", action="store_true", help="Persist comparison as an investigation case.")
    p_cmp.add_argument("--export", default="", help="Export comparison report to given path.")
    p_cmp.add_argument("--format", choices=["markdown", "json"], default="markdown", dest="export_fmt")
    p_cmp.add_argument("--json", action="store_true", dest="as_json", help="Print full JSON result to stdout.")

    # case management
    p_case = sub.add_parser("case", help="Manage persistent investigation cases, notes, and hypotheses.")
    case_sub = p_case.add_subparsers(dest="case_cmd", required=True)

    pc_open = case_sub.add_parser("open", help="Analyze a PCAP and open a saved investigation case.")
    pc_open.add_argument("pcap")
    pc_open.add_argument("--title", default="")
    pc_open.add_argument("--profile", "-p", default="")
    pc_open.add_argument("--backend", choices=["auto", "tshark", "pyshark", "basic"], default="auto")

    case_sub.add_parser("list", help="List saved investigation cases.")

    pc_show = case_sub.add_parser("show", help="Show case summary, findings, diffs, and notes.")
    pc_show.add_argument("case_id")

    pc_ev = case_sub.add_parser("evidence", help="Inspect detailed evidence for a finding, diff, or flow ID.")
    pc_ev.add_argument("case_id")
    pc_ev.add_argument("item_id")

    pc_note = case_sub.add_parser("note", help="Attach an investigator note to a case or item.")
    pc_note.add_argument("case_id")
    pc_note.add_argument("content")
    pc_note.add_argument("--target-type", default="case")
    pc_note.add_argument("--target-id", default="")

    pc_hyp = case_sub.add_parser("hypothesis", help="Accept, reject, or reset a finding/diff hypothesis.")
    pc_hyp.add_argument("case_id")
    pc_hyp.add_argument("item_id")
    pc_hyp.add_argument("state", choices=["accept", "reject", "pending", "accepted", "rejected"])

    pc_st = case_sub.add_parser("status", help="Mark a finding or diff as benign, unresolved, or open.")
    pc_st.add_argument("case_id")
    pc_st.add_argument("item_id")
    pc_st.add_argument("status", choices=["open", "benign", "unresolved"])

    pc_exp = case_sub.add_parser("export", help="Export a case and its tamper-evident manifest.")
    pc_exp.add_argument("case_id")
    pc_exp.add_argument("--format", choices=["markdown", "json"], default="markdown", dest="export_fmt")
    pc_exp.add_argument("--output", default="", help="Destination file path.")

    # rules
    sub.add_parser("rules", help="Display all explainable detection rules and limitations.")

    # profiles
    p_prof = sub.add_parser("profile", help="Inspect analysis profiles.")
    prof_sub = p_prof.add_subparsers(dest="prof_cmd", required=True)
    prof_sub.add_parser("list", help="List available analysis profiles.")
    pp_show = prof_sub.add_parser("show", help="Show details of a profile.")
    pp_show.add_argument("name")

    # endpoint notebook labels
    p_lbl = sub.add_parser("label", help="Manage manual Endpoint Notebook labels.")
    lbl_sub = p_lbl.add_subparsers(dest="lbl_cmd", required=True)
    pl_set = lbl_sub.add_parser("set", help="Assign a manual label to an IP address.")
    pl_set.add_argument("ip")
    pl_set.add_argument("label")
    pl_set.add_argument("--category", default="host")
    pl_set.add_argument("--notes", default="")
    lbl_sub.add_parser("list", help="List manual endpoint labels.")
    pl_del = lbl_sub.add_parser("delete", help="Remove a manual endpoint label.")
    pl_del.add_argument("ip")

    # saved baselines
    p_base = sub.add_parser("baseline", help="Manage saved baseline PCAP references.")
    base_sub = p_base.add_subparsers(dest="base_cmd", required=True)
    pb_save = base_sub.add_parser("save", help="Save a reference baseline PCAP.")
    pb_save.add_argument("name")
    pb_save.add_argument("pcap")
    pb_save.add_argument("--notes", default="")
    base_sub.add_parser("list", help="List saved baselines.")

    # bookmarks
    p_bm = sub.add_parser("bookmark", help="Manage investigation bookmarks.")
    bm_sub = p_bm.add_subparsers(dest="bm_cmd", required=True)
    pbm_add = bm_sub.add_parser("add", help="Bookmark an evidence object.")
    pbm_add.add_argument("target_type", choices=["packet", "flow", "endpoint", "dns", "finding", "timeline", "diff"])
    pbm_add.add_argument("target_id")
    pbm_add.add_argument("summary")
    pbm_add.add_argument("--note", default="")
    pbm_add.add_argument("--case-id", default=None)
    pbm_list = bm_sub.add_parser("list", help="List bookmarks.")
    pbm_list.add_argument("--case-id", default=None)

    # verify manifest
    p_ver = sub.add_parser("verify-manifest", help="Verify a tamper-evident exported manifest JSON.")
    p_ver.add_argument("manifest_path")

    # demo
    sub.add_parser("demo", help="Generate synthetic baseline/incident PCAPs and run a real comparison demo.")

    # tui
    sub.add_parser("tui", help="Launch the interactive 12-workspace Textual workbench.")

    return parser


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = build_npa_doctor_report()
    if args.as_json:
        payload = [
            {"name": r.name, "status": r.status.value, "version": r.version, "path": r.path, "message": r.message}
            for r in report.results
        ]
        print(json.dumps(payload, indent=2))
    else:
        format_doctor_report(report, no_color=args.no_color)
    _ok, missing, _warn = report.summary()
    return 0 if missing == 0 else 1


def _cmd_live(args: argparse.Namespace) -> int:
    if args.list:
        ifaces = list_interfaces()
        if not ifaces:
            print("No network interfaces detected.")
            return 1
        for iface in ifaces:
            desc = f" — {iface.description}" if iface.description else ""
            print(f"{iface.index or '-'}. {iface.name}{desc}")
        return 0

    if not args.interface:
        print("Error: --interface is required (or pass --list to view interfaces).", file=sys.stderr)
        return 2

    session = LiveCaptureSession(
        interface=args.interface,
        display_filter=args.filter,
        output_pcap=args.output or None,
        packet_limit=args.count,
    )
    stop_flag = False

    def _handle_sig(_sig: int, _frame: object) -> None:
        nonlocal stop_flag
        stop_flag = True

    old_int = signal.signal(signal.SIGINT, _handle_sig)
    try:
        session.start()
        print(f"Passive capture started on '{args.interface}' (Ctrl+C to stop)...")
        seen = 0
        while not stop_flag and session.is_running:
            pkts, stats = session.snapshot()
            if len(pkts) > seen:
                for p in pkts[seen:]:
                    sport = f":{p.src_port}" if p.src_port is not None else ""
                    dport = f":{p.dst_port}" if p.dst_port is not None else ""
                    print(f"#{p.packet_number} {p.protocol:<6} {p.src_ip}{sport} -> {p.dst_ip}{dport} {p.info}")
                seen = len(pkts)
            time.sleep(0.25)
        pkts, stats = session.snapshot()
        print(f"\nStopped. Captured {stats.packets_captured} packets ({stats.bytes_captured} bytes).")
        if stats.last_error:
            print(f"Note: {stats.last_error}", file=sys.stderr)
            return 1
        return 0
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    finally:
        session.stop()
        signal.signal(signal.SIGINT, old_int)


def _cmd_analyze(args: argparse.Namespace) -> int:
    mgr = CasebookManager()
    need_case = bool(args.save_case or args.export)
    case_id, result = mgr.open_analysis_case(
        pcap_path=args.pcap,
        title=args.title or None,
        profile_name=args.profile or None,
        backend_pref=args.backend,
        display_filter=args.filter,
        max_packets=args.max_packets,
        save_case=need_case,
    )
    if args.export and case_id:
        exported = mgr.export_case(case_id, output_path=args.export, fmt=args.export_fmt)
        out_stream = sys.stderr if args.as_json else sys.stdout
        print(f"Exported report:   {exported['report_path']}", file=out_stream)
        print(f"Exported manifest: {exported['manifest_path']} (sha256:{exported['manifest_digest']})", file=out_stream)

    if args.as_json:
        payload = result.to_dict()
        if case_id:
            payload["case_id"] = case_id
        print(json.dumps(payload, indent=2, default=str))
    else:
        format_analysis_result(result, case_id=case_id if args.save_case else None, no_color=args.no_color)
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    mgr = CasebookManager()
    need_case = bool(args.save_case or args.export)
    case_id, comp, _base, _inv = mgr.open_comparison_case(
        baseline_path=args.baseline,
        incident_path=args.incident,
        title=args.title or None,
        profile_name=args.profile or None,
        backend_pref=args.backend,
        display_filter=args.filter,
        max_packets=args.max_packets,
        save_case=need_case,
    )
    if args.export and case_id:
        exported = mgr.export_case(case_id, output_path=args.export, fmt=args.export_fmt)
        out_stream = sys.stderr if args.as_json else sys.stdout
        print(f"Exported report:   {exported['report_path']}", file=out_stream)
        print(f"Exported manifest: {exported['manifest_path']} (sha256:{exported['manifest_digest']})", file=out_stream)

    if args.as_json:
        payload = comp.to_dict()
        if case_id:
            payload["case_id"] = case_id
        print(json.dumps(payload, indent=2, default=str))
    else:
        format_comparison_result(comp, case_id=case_id if args.save_case else None, no_color=args.no_color)
    return 0


def _cmd_case(args: argparse.Namespace) -> int:
    mgr = CasebookManager()
    cmd = args.case_cmd
    if cmd == "open":
        cid, res = mgr.open_analysis_case(
            pcap_path=args.pcap,
            title=args.title or None,
            profile_name=args.profile or None,
            backend_pref=args.backend,
            save_case=True,
        )
        print(f"Opened case {cid} ({res.metadata.filename}, {len(res.findings)} findings).")
        return 0
    if cmd == "list":
        cases = mgr.db.list_cases()
        if not cases:
            print("No saved investigation cases yet.")
            return 0
        for c in cases:
            print(f"{c['case_id']}  [{c['status']:<10}]  {c['updated_at']}  {c['title']}")
        return 0
    if cmd == "show":
        format_case_detail(mgr.load_case_full(args.case_id))
        return 0
    if cmd == "evidence":
        print(json.dumps(mgr.inspect_evidence(args.case_id, args.item_id), indent=2, default=str))
        return 0
    if cmd == "note":
        note = mgr.add_note(args.case_id, args.content, args.target_type, args.target_id)
        print(f"Added note {note['note_id']} to {args.case_id}.")
        return 0
    if cmd == "hypothesis":
        norm = {"accept": "accepted", "reject": "rejected"}.get(args.state, args.state)
        dec = mgr.set_hypothesis(args.case_id, args.item_id, norm)
        print(f"Updated {dec['item_id']} hypothesis_state={dec['hypothesis_state']}.")
        return 0
    if cmd == "status":
        dec = mgr.set_finding_status(args.case_id, args.item_id, args.status)
        print(f"Updated {dec['item_id']} status={dec['status']}.")
        return 0
    if cmd == "export":
        exported = mgr.export_case(
            args.case_id,
            output_path=args.output or None,
            fmt=args.export_fmt,
        )
        print(f"Report:   {exported['report_path']}")
        print(f"Manifest: {exported['manifest_path']}")
        print(f"Digest:   sha256:{exported['manifest_digest']}")
        return 0
    return 2


def _cmd_rules() -> int:
    print(f"Detection Ruleset v{__ruleset_version__}\n")
    for spec in list_rule_specs():
        print(f"[{spec.rule_id}] {spec.rule_name}")
        print(f"  Logic:       {spec.logic}")
        print(f"  Thresholds:  {', '.join(spec.threshold_keys)}")
        print(f"  Limitations: {'; '.join(spec.limitations)}")
        print(f"  False Pos.:  {'; '.join(spec.false_positives)}\n")
    return 0


def _cmd_profile(args: argparse.Namespace) -> int:
    db = WorkspaceDB()
    profiles = db.list_profiles()
    if args.prof_cmd == "list":
        for name, p in sorted(profiles.items()):
            print(f"{name:<22} rules={len(p.enabled_rules)}  max_pkts={p.max_packets or 'all'}  {p.description}")
        return 0
    p = resolve_profile(args.name, custom_profiles=profiles)
    print(json.dumps(p.to_dict(), indent=2))
    return 0


def _cmd_label(args: argparse.Namespace) -> int:
    db = WorkspaceDB()
    if args.lbl_cmd == "set":
        row = db.set_endpoint_label(args.ip, args.label, args.category, args.notes)
        print(f"Saved manual label: {row['ip']} -> {row['label']} [{row['category']}]")
        return 0
    if args.lbl_cmd == "list":
        rows = db.get_endpoint_labels()
        if not rows:
            print("No manual endpoint labels saved.")
            return 0
        for ip, r in rows.items():
            print(f"{ip:<18} -> {r['label']} [{r['category']}] (manual) {r['notes']}")
        return 0
    if args.lbl_cmd == "delete":
        db.delete_endpoint_label(args.ip)
        print(f"Removed label for {args.ip}.")
        return 0
    return 2


def _cmd_baseline(args: argparse.Namespace) -> int:
    db = WorkspaceDB()
    if args.base_cmd == "save":
        path = Path(args.pcap).expanduser()
        if not path.is_file():
            print(f"Error: Baseline file not found: {path}", file=sys.stderr)
            return 1
        digest = sha256_file(path)
        db.save_baseline(args.name, str(path), digest, args.notes)
        print(f"Saved baseline '{args.name}': {path} (sha256:{digest[:16]}...)")
        return 0
    rows = db.list_baselines()
    if not rows:
        print("No saved baselines.")
        return 0
    for r in rows:
        print(f"{r['name']:<20} {r['pcap_path']} (sha256:{r['sha256'][:12]}...)")
    return 0


def _cmd_bookmark(args: argparse.Namespace) -> int:
    db = WorkspaceDB()
    if args.bm_cmd == "add":
        bm = db.add_bookmark(args.target_type, args.target_id, args.summary, args.note, args.case_id)
        print(f"Added bookmark {bm['bookmark_id']} -> {bm['target_type']}:{bm['target_id']}")
        return 0
    rows = db.list_bookmarks(case_id=args.case_id)
    if not rows:
        print("No bookmarks saved.")
        return 0
    for b in rows:
        print(f"{b['bookmark_id']}  {b['target_type']}:{b['target_id']}  {b['summary']}")
    return 0


def _cmd_verify_manifest(args: argparse.Namespace) -> int:
    path = Path(args.manifest_path).expanduser()
    data = json.loads(path.read_text(encoding="utf-8"))
    ok, errors = verify_manifest(data)
    if ok:
        print(f"VALID manifest: sha256:{data.get('manifest_digest')}")
        return 0
    print("INVALID manifest:")
    for err in errors:
        print(f"  - {err}")
    return 1


def _cmd_demo(args: argparse.Namespace) -> int:
    from src.config.paths import get_captures_dir
    from src.utils.demo_fixtures import ensure_demo_pcaps

    base_p, inc_p = ensure_demo_pcaps(get_captures_dir())
    mgr = CasebookManager()
    cid, comp, _b, _i = mgr.open_comparison_case(
        base_p,
        inc_p,
        title="[SYNTHETIC DEMO] Baseline vs Incident",
        profile_name="deep-investigation",
        save_case=True,
    )
    print(f"[SYNTHETIC DEMO] Generated {base_p} and {inc_p}")
    format_comparison_result(comp, case_id=cid, no_color=args.no_color)
    return 0


def _cmd_tui() -> int:
    try:
        import textual  # noqa: F401
    except ImportError:
        print(
            "Textual is not installed. The headless CLI remains fully functional.\n"
            "To enable the interactive 12-workspace TUI, run:\n"
            "  pip install -e '.[tui]'\n"
            "or:\n"
            "  pip install textual rich",
            file=sys.stderr,
        )
        return 1
    from src.ui.tui.app import NpaWorkbenchApp

    app = NpaWorkbenchApp()
    app.run()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    configure_logging(level=args.log_level, stderr=(args.command != "tui"))

    try:
        if args.command == "doctor":
            return _cmd_doctor(args)
        if args.command == "live":
            return _cmd_live(args)
        if args.command == "analyze":
            return _cmd_analyze(args)
        if args.command == "compare":
            return _cmd_compare(args)
        if args.command == "case":
            return _cmd_case(args)
        if args.command == "rules":
            return _cmd_rules()
        if args.command == "profile":
            return _cmd_profile(args)
        if args.command == "label":
            return _cmd_label(args)
        if args.command == "baseline":
            return _cmd_baseline(args)
        if args.command == "bookmark":
            return _cmd_bookmark(args)
        if args.command == "verify-manifest":
            return _cmd_verify_manifest(args)
        if args.command == "demo":
            return _cmd_demo(args)
        if args.command == "tui":
            return _cmd_tui()
    except (FileNotFoundError, KeyError, OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
