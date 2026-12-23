"""htop-style Textual cybersecurity terminal workbench for Network Packet Analyzer."""

from __future__ import annotations

import os
import shlex
from typing import Any

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.events import Key
from textual.widgets import Button, Input, Static, TextArea

from src import __author__, __version__
from src.capture.interfaces import list_interfaces
from src.casebook.manager import CasebookManager
from src.config.settings import WORKSPACE_IDS, WorkbenchPreferences
from src.storage.workspace_db import WorkspaceDB
from src.ui.tui.meters import render_meter_rows
from src.ui.tui.modals import DetailModal, HelpModal, NoteEditorModal
from src.ui.tui.palette import CommandPaletteModal
from src.ui.tui.screens import WORKSPACE_CLASSES
from src.ui.tui.screens.base import BaseWorkspace
from src.ui.tui.state import WorkbenchContext
from src.utils.demo_fixtures import ensure_demo_pcaps

_SHORT_NAV_LABELS: tuple[tuple[str, str, str], ...] = (
    ("home", "1", "Home"),
    ("live", "2", "Live"),
    ("pcap_lab", "3", "Lab"),
    ("compare", "4", "Diff"),
    ("flows", "5", "Flows"),
    ("findings", "6", "Find"),
    ("dns", "7", "DNS"),
    ("endpoints", "8", "Hosts"),
    ("timeline", "9", "Time"),
    ("casebook", "0", "Cases"),
    ("reports", "-", "Rpts"),
    ("preferences", "=", "Prefs"),
)

_FKEY_ITEMS: tuple[tuple[str, str], ...] = (
    ("f1", "F1Help"),
    ("f2", "F2Live"),
    ("f3", "F3Filt"),
    ("f4", "F4Diff"),
    ("f5", "F5Flow"),
    ("f6", "F6Find"),
    ("f7", "F7DNS"),
    ("f8", "F8Host"),
    ("f9", "F9Note"),
    ("f10", "F10Quit"),
)


class NpaWorkbenchApp(App[None]):
    """htop-inspired, keyboard-driven 12-workspace terminal workbench by Periyaraja P.M."""

    CSS_PATH = "styles.tcss"
    TITLE = f"npa v{__version__} — Network Behaviour Casebook"
    SUB_TITLE = __author__

    BINDINGS = [
        Binding("ctrl+p", "command_palette", "Palette", priority=True),
        Binding("ctrl+q", "quit_workbench", "Quit", priority=True),
        Binding("f1", "help", "Help", priority=True),
        Binding("f2", "go_live", "Live", priority=True),
        Binding("f3", "search", "Filter", priority=True),
        Binding("f4", "go_compare", "Diff", priority=True),
        Binding("f5", "go_flows", "Flows", priority=True),
        Binding("f6", "go_findings", "Findings", priority=True),
        Binding("f7", "go_dns", "DNS", priority=True),
        Binding("f8", "go_endpoints", "Hosts", priority=True),
        Binding("f9", "note", "Note", priority=True),
        Binding("f10", "quit_workbench", "Quit", priority=True),
    ]

    def __init__(self, db: WorkspaceDB | None = None) -> None:
        super().__init__()
        self.db = db if db is not None else WorkspaceDB()
        self.casebook = CasebookManager(self.db)
        self.prefs: WorkbenchPreferences = self.db.get_preferences()
        if os.environ.get("NO_COLOR"):
            self.prefs.color_mode = "none"
        self.ctx = WorkbenchContext(
            active_workspace=self.prefs.default_workspace,
            status_message="Ready — press : to run commands (:demo, :live <nic>, :analyze <pcap>, :compare <b> <i>) or F1/Ctrl+P.",
        )
        self._current_widget: BaseWorkspace | None = None
        self._workspace_history: list[str] = []

    def compose(self) -> ComposeResult:
        with Vertical(id="header-block"):
            yield Static("", id="top-bar", markup=False)
            with Vertical(id="meters-box"):
                yield Static("", id="meter-1", classes="meter-line")
                yield Static("", id="meter-2", classes="meter-line")
                yield Static("", id="meter-3", classes="meter-line")
            with Horizontal(id="nav-bar"):
                for ws_id, key_lbl, short in _SHORT_NAV_LABELS:
                    yield Static(f"[{key_lbl}]{short}", id=f"nav-{ws_id}", classes="nav-item", markup=False)
        yield Vertical(id="workspace-host")
        with Vertical(id="footer-block"):
            yield Static("", id="status-bar", markup=False)
            with Horizontal(id="cmd-row"):
                yield Static(": ", id="cmd-prompt-lbl")
                yield Input(
                    "",
                    placeholder="command (demo | live <nic> | stop | analyze <p> | compare <b> <i> | filter <x> | note <t> | doctor | help | q)",
                    id="cmd-input",
                )
            with Horizontal(id="fkey-bar"):
                for key_id, label in _FKEY_ITEMS:
                    btn = Button(label, id=f"fkey-{key_id}", classes="fkey-btn")
                    btn.can_focus = False
                    yield btn

    def on_mount(self) -> None:
        self.apply_display_preferences()
        recent = self.db.list_cases(limit=1)
        if recent:
            try:
                self.load_case_into_context(recent[0]["case_id"], refresh=False)
            except Exception:
                pass
        self.switch_workspace(self.prefs.default_workspace, record_history=False)
        self.set_focus(None)
        self.set_interval(1.0, self._refresh_meters)

    def apply_display_preferences(self) -> None:
        screen = self.screen
        if self.prefs.color_mode == "none":
            screen.add_class("nocolor")
        else:
            screen.remove_class("nocolor")
        if self.prefs.compact_tables:
            screen.add_class("compact")
        else:
            screen.remove_class("compact")
        self._update_bars()

    def _refresh_meters(self) -> None:
        live_stats = None
        if self.ctx.live_session is not None:
            _pkts, live_stats = self.ctx.live_session.snapshot()
        r1, r2, r3 = render_meter_rows(
            analysis=self.ctx.active_analysis,
            comparison=self.ctx.active_comparison,
            live_stats=live_stats,
            nocolor=(self.prefs.color_mode == "none"),
        )
        try:
            self.query_one("#meter-1", Static).update(r1)
            self.query_one("#meter-2", Static).update(r2)
            self.query_one("#meter-3", Static).update(r3)
        except Exception:
            pass

    def _update_bars(self) -> None:
        live = self.ctx.live_session
        live_tag = "IDLE"
        if live and live.is_running:
            live_tag = f"LIVE:{live.interface}{'(PAUSED)' if live.ui_paused else ''}"
        case_tag = self.ctx.active_case_id or "NO-CASE"
        self.query_one("#top-bar", Static).update(
            f"npa v{__version__} PASSIVE  |  {__author__}  |  {self.ctx.workspace_title()}  |  "
            f"CASE:{case_tag}  |  PROFILE:{self.prefs.active_profile}  |  {live_tag}"
        )
        self.query_one("#status-bar", Static).update(self.ctx.status_message)
        for ws_id, _k, _s in _SHORT_NAV_LABELS:
            item = self.query_one(f"#nav-{ws_id}", Static)
            if ws_id == self.ctx.active_workspace:
                item.add_class("active")
            else:
                item.remove_class("active")
        self._refresh_meters()

    def set_status(self, message: str) -> None:
        self.ctx.status_message = message
        try:
            self.query_one("#status-bar", Static).update(message)
        except Exception:
            pass

    def switch_workspace(self, workspace_id: str, record_history: bool = True) -> None:
        if workspace_id not in WORKSPACE_CLASSES:
            return
        if record_history and self.ctx.active_workspace != workspace_id:
            self._workspace_history.append(self.ctx.active_workspace)
            self._workspace_history = self._workspace_history[-20:]
        self.ctx.active_workspace = workspace_id
        host = self.query_one("#workspace-host", Vertical)
        host.remove_children()
        ws_cls = WORKSPACE_CLASSES[workspace_id]
        widget = ws_cls()
        self._current_widget = widget
        host.mount(widget)
        self._update_bars()
        # Focus the primary DataTable (htop arrow-key navigation) or clear focus so
        # newly mounted Input fields never silently hijack 1-9 / shortcut keys.
        def _set_initial_focus() -> None:
            try:
                from textual.widgets import DataTable
                tables = list(widget.query(DataTable))
                if tables:
                    tables[0].focus()
                else:
                    self.set_focus(None)
            except Exception:
                self.set_focus(None)
        self.call_after_refresh(_set_initial_focus)

    def load_case_into_context(self, case_id: str, refresh: bool = True) -> None:
        payload = self.casebook.load_case_full(case_id)
        self.ctx.active_case_id = case_id
        self.ctx.active_case_title = payload["title"]
        self.ctx.active_analysis = payload.get("analysis")
        self.ctx.active_comparison = payload.get("comparison")
        self.ctx.decisions = payload.get("decisions", {})
        self.set_status(f"Loaded {case_id} — {payload['title']}")
        self._update_bars()
        if refresh and self._current_widget is not None:
            self._current_widget.refresh_workspace()

    def _is_typing_context(self) -> bool:
        return isinstance(self.focused, (Input, TextArea))

    def _action_for_key(self, key: str) -> str | None:
        norm = key.lower()
        for action, bound in self.prefs.keybindings.items():
            if bound.lower() == norm:
                return action
        char_aliases = {
            "?": "question_mark",
            "/": "slash",
            "-": "minus",
            "=": "equals_sign",
            " ": "space",
        }
        mapped = char_aliases.get(key)
        if mapped:
            for action, bound in self.prefs.keybindings.items():
                if bound.lower() == mapped:
                    return action
        return None

    def on_key(self, event: Key) -> None:
        if len(self.screen_stack) > 1:
            return
        if event.key == "escape":
            if self._is_typing_context():
                self.set_focus(None)
                event.stop()
                return
            if self._workspace_history:
                prev = self._workspace_history.pop()
                self.switch_workspace(prev, record_history=False)
                event.stop()
            return
        if self._is_typing_context():
            return

        if event.character == ":" or event.key == "colon":
            self.query_one("#cmd-input", Input).focus()
            event.stop()
            return

        action = self._action_for_key(event.key) or (
            self._action_for_key(event.character) if event.character else None
        )
        if not action:
            return

        event.stop()
        if action.startswith("ws_"):
            self.switch_workspace(action[3:])
            return
        dispatch = {
            "command_palette": self.action_command_palette,
            "help": self.action_help,
            "search": self.action_search,
            "bookmark": self.action_bookmark,
            "note": self.action_note,
            "compare_baseline": self.action_compare_baseline,
            "generate_report": self.action_generate_report,
            "toggle_pause_ui": self.action_toggle_pause_ui,
        }
        handler = dispatch.get(action)
        if handler:
            handler()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "cmd-input":
            raw = event.value.strip()
            event.input.value = ""
            self.set_focus(None)
            if raw:
                self._run_command(raw)

    def _run_command(self, raw: str) -> None:
        try:
            parts = shlex.split(raw)
        except ValueError as exc:
            self.set_status(f"Command parse error: {exc}")
            return
        if not parts:
            return
        cmd = parts[0].lstrip(":").lower()
        args = parts[1:]

        if cmd in ("q", "quit", "exit"):
            self.exit()
            return
        if cmd in ("help", "h"):
            self.action_help()
            return
        if cmd == "demo":
            self.run_demo_session()
            return
        if cmd == "iface":
            ifaces = [f"{i.name}({i.description})" for i in list_interfaces(include_extcap=False)]
            self.set_status(f"Real NICs: {', '.join(ifaces) if ifaces else 'none'}")
            return
        if cmd == "live":
            self.switch_workspace("live")
            iface = args[0] if args else None
            flt = " ".join(args[1:]) if len(args) > 1 else None
            self.call_after_refresh(lambda: getattr(self._current_widget, "start_capture", lambda *_a: None)(iface, flt))
            return
        if cmd == "stop":
            if self.ctx.live_session is not None:
                self.ctx.live_session.stop()
                self._update_bars()
                self.set_status("Live capture stopped.")
            else:
                self.set_status("No active live capture.")
            return
        if cmd == "pause":
            self.action_toggle_pause_ui()
            return
        if cmd == "analyze" and args:
            prof = args[1] if len(args) > 1 else self.prefs.active_profile
            try:
                cid, res = self.casebook.open_analysis_case(args[0], profile_name=prof, save_case=True)
                if cid:
                    self.load_case_into_context(cid, refresh=False)
                self.switch_workspace("findings")
                self.set_status(f"Analyzed {res.metadata.filename}: {res.metadata.ip_packet_count} pkts, {len(res.findings)} findings.")
            except Exception as exc:
                self.set_status(f"Analyze failed: {exc}")
            return
        if cmd == "compare" and len(args) >= 2:
            try:
                cid, comp, _b, _i = self.casebook.open_comparison_case(args[0], args[1], profile_name=self.prefs.active_profile, save_case=True)
                if cid:
                    self.load_case_into_context(cid, refresh=False)
                self.switch_workspace("compare")
                self.set_status(f"Comparison complete: {len(comp.diffs)} diff(s) | {comp.compatibility_summary}")
            except Exception as exc:
                self.set_status(f"Compare failed: {exc}")
            return
        if cmd == "filter":
            self.ctx.active_filter = " ".join(args)
            self.switch_workspace("flows")
            self.set_status(f"Filter set: '{self.ctx.active_filter}'")
            return
        if cmd == "clear":
            self.ctx.active_filter = ""
            if self._current_widget:
                self._current_widget.refresh_workspace()
            self.set_status("Filter cleared.")
            return
        if cmd == "note" and args:
            note_text = " ".join(args)
            sel = self.ctx.selected
            note = self.casebook.add_note(
                case_id=self.ctx.active_case_id,
                content=note_text,
                target_type=sel.target_type if sel.is_set else "case",
                target_id=sel.target_id if sel.is_set else (self.ctx.active_case_id or "general"),
            )
            self.set_status(f"Saved note {note['note_id']}.")
            return
        if cmd == "label" and len(args) >= 2:
            ip, label = args[0], args[1]
            cat = args[2] if len(args) > 2 else "host"
            self.db.set_endpoint_label(ip, label, cat)
            if self._current_widget:
                self._current_widget.refresh_workspace()
            self.set_status(f"Manual label saved: {ip} -> {label} [{cat}]")
            return
        if cmd == "baseline" and len(args) >= 2:
            from pathlib import Path
            from src.utils.hashing import sha256_file
            try:
                p = Path(args[1]).expanduser()
                d = sha256_file(p)
                self.db.save_baseline(args[0], str(p), d, "Saved from command bar")
                self.set_status(f"Baseline '{args[0]}' saved ({p.name}).")
            except Exception as exc:
                self.set_status(f"Baseline save failed: {exc}")
            return
        if cmd == "export":
            fmt = args[0] if args else "markdown"
            out = args[1] if len(args) > 1 else None
            if not self.ctx.active_case_id:
                self.set_status("No active case to export.")
                return
            try:
                exp = self.casebook.export_case(self.ctx.active_case_id, output_path=out, fmt=fmt)
                self.set_status(f"Exported {exp['report_path']} (sha256:{exp['manifest_digest'][:12]}...)")
            except Exception as exc:
                self.set_status(f"Export failed: {exc}")
            return
        if cmd == "profile" and args:
            self.prefs.active_profile = args[0]
            self.db.save_preferences(self.prefs)
            self._update_bars()
            self.set_status(f"Active profile set to '{args[0]}'.")
            return
        if cmd == "bookmark":
            self.action_bookmark()
            return
        if cmd == "doctor":
            from src.utils.dependency_check_efficient import build_npa_doctor_report
            rep = build_npa_doctor_report()
            payload = {r.name: {"status": r.status.value, "path_or_ver": r.path or r.version or "-", "note": r.message} for r in rep.results}
            self.push_screen(DetailModal("npa doctor — Capture & Environment Status", payload))
            return
        if cmd == "rules":
            from src.detection.engine import list_rule_specs
            payload = {s.rule_id: {"name": s.rule_name, "logic": s.logic, "limitations": list(s.limitations)} for s in list_rule_specs()}
            self.push_screen(DetailModal("Explainable Detection Ruleset", payload))
            return

        if cmd in WORKSPACE_CLASSES:
            self.switch_workspace(cmd)
            return

        self.set_status(f"Unknown command '{cmd}'. Try: demo, live <nic>, analyze <p>, compare <b> <i>, doctor, rules, help")

    def run_demo_session(self) -> None:
        """Generate clearly-labeled synthetic baseline/incident PCAPs and run real TShark comparison."""
        try:
            captures_dir = self.db.db_path.parent / "captures"
            base_p, inc_p = ensure_demo_pcaps(captures_dir)
            cid, comp, _b, _i = self.casebook.open_comparison_case(
                base_p,
                inc_p,
                title="[SYNTHETIC DEMO] Baseline vs Incident",
                profile_name="deep-investigation",
                save_case=True,
            )
            if cid:
                self.load_case_into_context(cid, refresh=False)
            self.switch_workspace("compare")
            self.set_status(
                f"SYNTHETIC DEMO loaded ({cid}): {len(comp.diffs)} diffs via {comp.investigation_meta.backend_name} — press 5 Flows, 6 Find, 7 DNS."
            )
        except Exception as exc:
            self.set_status(f"Demo failed: {exc}")

    def on_click(self, event: Any) -> None:
        widget = getattr(event, "widget", None)
        wid = getattr(widget, "id", "") or ""
        if wid.startswith("nav-"):
            target = wid[4:]
            if target in WORKSPACE_IDS:
                self.switch_workspace(target)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if not bid.startswith("fkey-"):
            return
        fkey = bid[5:]
        mapping = {
            "f1": self.action_help,
            "f2": self.action_go_live,
            "f3": self.action_search,
            "f4": self.action_go_compare,
            "f5": self.action_go_flows,
            "f6": self.action_go_findings,
            "f7": self.action_go_dns,
            "f8": self.action_go_endpoints,
            "f9": self.action_note,
            "f10": self.action_quit_workbench,
        }
        fn = mapping.get(fkey)
        if fn:
            fn()

    # --- Navigation shortcut actions ---
    def action_go_live(self) -> None:
        self.switch_workspace("live")

    def action_go_compare(self) -> None:
        self.switch_workspace("compare")

    def action_go_flows(self) -> None:
        self.switch_workspace("flows")

    def action_go_findings(self) -> None:
        self.switch_workspace("findings")

    def action_go_dns(self) -> None:
        self.switch_workspace("dns")

    def action_go_endpoints(self) -> None:
        self.switch_workspace("endpoints")

    # --- Global actions ---

    def action_command_palette(self) -> None:
        def _after(action_id: str | None) -> None:
            if not action_id:
                return
            self._execute_palette_action(action_id)

        self.push_screen(CommandPaletteModal(), _after)

    def _execute_palette_action(self, action_id: str) -> None:
        if action_id == "nav:compare_prev":
            cases = self.db.list_cases(limit=20)
            for c in cases:
                loaded = self.db.get_case(c["case_id"])
                if loaded and loaded.get("comparison"):
                    self.load_case_into_context(c["case_id"], refresh=False)
                    break
            self.switch_workspace("compare")
            return
        if action_id.startswith("nav:"):
            self.switch_workspace(action_id[4:])
            return
        if action_id == "action:compare_baseline":
            self.action_compare_baseline()
        elif action_id == "action:show_dns_findings":
            self.open_dns_findings()
        elif action_id == "action:filter_dns":
            self.filter_dns_flows()
        elif action_id == "action:dns_stats":
            self.switch_workspace("dns")
        elif action_id == "action:note":
            self.action_note()
        elif action_id == "action:bookmark":
            self.action_bookmark()
        elif action_id == "action:report":
            self.action_generate_report()
        elif action_id == "action:pause_ui":
            self.action_toggle_pause_ui()
        elif action_id == "action:label_endpoint":
            self.switch_workspace("endpoints")
        elif action_id == "action:toggle_color":
            self.prefs.color_mode = "none" if self.prefs.color_mode == "dark" else "dark"
            self.db.save_preferences(self.prefs)
            self.apply_display_preferences()
            self.set_status(f"Color mode: {self.prefs.color_mode}")
        elif action_id == "action:toggle_compact":
            self.action_toggle_compact()
        elif action_id == "action:help":
            self.action_help()

    def open_dns_findings(self) -> None:
        self.switch_workspace("findings")
        self.call_after_refresh(lambda: getattr(self._current_widget, "set_filter", lambda _v: None)("DNS"))

    def filter_dns_flows(self) -> None:
        self.ctx.active_filter = "DNS"
        self.switch_workspace("flows")

    def action_help(self) -> None:
        self.push_screen(HelpModal(self.prefs.keybindings))

    def action_search(self) -> None:
        if self._current_widget is not None:
            focused = self._current_widget.focus_search()
            if not focused:
                self.query_one("#cmd-input", Input).focus()

    def action_bookmark(self) -> None:
        sel = self.ctx.selected
        if not sel.is_set:
            self.set_status("Select a flow, finding, diff, DNS domain, endpoint, or timeline row first.")
            return
        bm = self.db.add_bookmark(
            target_type=sel.target_type,
            target_id=sel.target_id,
            summary=sel.summary,
            case_id=self.ctx.active_case_id,
        )
        self.set_status(f"Bookmarked {bm['target_type']}:{bm['target_id']} ({bm['bookmark_id']}).")
        if self._current_widget is not None and self.ctx.active_workspace == "casebook":
            self._current_widget.refresh_workspace()

    def action_note(self) -> None:
        sel = self.ctx.selected
        target_type = sel.target_type if sel.is_set else "case"
        target_id = sel.target_id if sel.is_set else (self.ctx.active_case_id or "general")
        ctx_lbl = f"{target_type}:{target_id}"

        def _after(text: str | None) -> None:
            if not text:
                return
            note = self.casebook.add_note(
                case_id=self.ctx.active_case_id,
                content=text,
                target_type=target_type,
                target_id=target_id,
            )
            self.set_status(f"Saved note {note['note_id']} on {ctx_lbl}.")
            if self._current_widget is not None and self.ctx.active_workspace == "casebook":
                self._current_widget.refresh_workspace()

        self.push_screen(NoteEditorModal(context_label=ctx_lbl), _after)

    def action_compare_baseline(self) -> None:
        self.switch_workspace("compare")
        latest = self.db.get_latest_baseline()
        if latest:
            self.set_status(f"Ready to compare against saved baseline '{latest['name']}'.")
            self.call_after_refresh(lambda: self._prefill_baseline(latest["pcap_path"]))
        else:
            self.set_status("No saved baseline yet. Use :baseline <name> <pcap> or :demo.")

    def _prefill_baseline(self, path: str) -> None:
        try:
            self.query_one("#cmp-base", Input).value = path
        except Exception:
            pass

    def action_generate_report(self) -> None:
        if not self.ctx.active_case_id:
            self.switch_workspace("reports")
            self.set_status("No active saved case to export yet.")
            return
        try:
            exported = self.casebook.export_case(self.ctx.active_case_id, fmt="markdown")
            self.set_status(f"Report exported: {exported['report_path']}")
            if self.ctx.active_workspace == "reports" and self._current_widget is not None:
                self._current_widget.refresh_workspace()
        except Exception as exc:
            self.set_status(f"Report export failed: {exc}")

    def action_toggle_pause_ui(self) -> None:
        if self.ctx.live_session is None:
            self.set_status("No active live capture to pause view.")
            return
        paused = self.ctx.live_session.toggle_ui_paused()
        self.set_status(
            "Live VIEW paused — packet acquisition continues in background."
            if paused
            else "Live VIEW resumed."
        )
        self._update_bars()

    def action_toggle_compact(self) -> None:
        self.prefs.compact_tables = not self.prefs.compact_tables
        self.db.save_preferences(self.prefs)
        self.apply_display_preferences()
        self.set_status(f"Tables set to {'compact' if self.prefs.compact_tables else 'detailed'}.")

    def action_quit_workbench(self) -> None:
        self.exit()

    def on_unmount(self) -> None:
        if self.ctx.live_session is not None:
            try:
                self.ctx.live_session.stop()
            except Exception:
                pass
