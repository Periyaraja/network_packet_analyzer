"""Workspace 2: Passive Live Capture Monitor (compact htop/tcpdump-style feed)."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Input, Static

from src.capture.interfaces import check_capture_permission, list_interfaces
from src.capture.live_capture import LiveCaptureSession
from src.config.paths import get_captures_dir
from src.ui.tui.screens.base import BaseWorkspace
from src.utils.time_utils import format_bytes, format_duration


class LiveCaptureWorkspace(BaseWorkspace):
    workspace_id = "live"

    def compose(self) -> ComposeResult:
        with Horizontal(classes="toolbar"):
            yield Static("IF:", classes="muted-text")
            yield Input("", placeholder="wlp0s20f3", id="live-iface")
            yield Static("FLT:", classes="muted-text")
            yield Input("", placeholder="display filter (e.g. dns)", id="live-filter")
            yield Button("Start", variant="success", id="live-start")
            yield Button("Pause", id="live-pause")
            yield Button("Stop", variant="error", id="live-stop")
        yield Static("", id="live-perm-banner", classes="err-bar", markup=False)
        yield Static("idle", id="live-status-line", classes="sub-bar", markup=False)
        yield DataTable(id="live-table", cursor_type="row", zebra_stripes=True)

    def on_mount(self) -> None:
        tbl = self.query_one("#live-table", DataTable)
        tbl.add_columns("#", "PROTO", "SRC", "DST", "LEN", "FLAGS/INFO")
        self.set_interval(0.75, self._poll_live)
        self.refresh_workspace()

    def refresh_workspace(self) -> None:
        ifaces = list_interfaces(include_extcap=False)
        names = [i.name for i in ifaces]
        iface_input = self.query_one("#live-iface", Input)
        if not iface_input.value and names:
            iface_input.value = names[0]

        perm_ok, perm_detail, perm_hint = check_capture_permission()
        banner = self.query_one("#live-perm-banner", Static)
        if perm_ok:
            banner.display = False
            banner.update("")
        else:
            banner.display = True
            banner.update(
                f"! LIVE CAPTURE LOCKED: {perm_detail}  |  {perm_hint}  (or type :demo for synthetic TShark walkthrough)"
            )
        self._poll_live()

    def _poll_live(self) -> None:
        session = self.wb_app.ctx.live_session
        status_w = self.query_one("#live-status-line", Static)
        ifaces = [i.name for i in list_interfaces(include_extcap=False)]
        if_list = ",".join(ifaces[:6]) if ifaces else "none"

        if session is None:
            status_w.update(
                f"IDLE  NICs:[{if_list}]  |  Type :live <nic> or click Start  |  Space=PauseView (acquisition keeps running)"
            )
            return

        pkts, st = session.snapshot()
        state = "RUNNING" if st.running else "STOPPED"
        view_state = "VIEW:PAUSED" if st.ui_paused else "VIEW:LIVE"
        err = f"  |  ERR: {st.last_error}" if st.last_error else ""
        if st.error_hint:
            banner = self.query_one("#live-perm-banner", Static)
            banner.display = True
            banner.update(f"! {st.last_error}  |  {st.error_hint}")
        status_w.update(
            f"{state}  IF:{st.interface}  {view_state}  PKT:{st.packets_captured}  "
            f"BYTES:{format_bytes(st.bytes_captured)}  RATE:{st.pkt_rate:.1f}/s  "
            f"ELAPSED:{format_duration(st.elapsed_seconds)}{err}"
        )
        self.query_one("#live-pause", Button).label = "Resume" if st.ui_paused else "Pause"
        tbl = self.query_one("#live-table", DataTable)
        tbl.clear()
        for p in pkts[-250:]:
            sp = f":{p.src_port}" if p.src_port is not None else ""
            dp = f":{p.dst_port}" if p.dst_port is not None else ""
            tbl.add_row(
                str(p.packet_number),
                p.protocol,
                f"{p.src_ip}{sp}",
                f"{p.dst_ip}{dp}",
                str(p.wire_length),
                p.info,
            )

    def focus_search(self) -> bool:
        self.query_one("#live-filter", Input).focus()
        return True

    def start_capture(self, iface: str | None = None, flt: str | None = None) -> None:
        app = self.wb_app
        target_if = (iface or self.query_one("#live-iface", Input).value).strip()
        target_flt = (flt if flt is not None else self.query_one("#live-filter", Input).value).strip()
        if not target_if:
            app.set_status("Specify a network interface (e.g. :live wlp0s20f3).")
            return
        self.query_one("#live-iface", Input).value = target_if
        self.query_one("#live-filter", Input).value = target_flt
        if app.ctx.live_session and app.ctx.live_session.is_running:
            app.set_status("Capture already running. Use :stop or Stop first.")
            return
        out_pcap = get_captures_dir() / f"live_{target_if}.pcap"
        session = LiveCaptureSession(interface=target_if, display_filter=target_flt, output_pcap=out_pcap)
        try:
            session.start()
        except (RuntimeError, ValueError, OSError) as exc:
            banner = self.query_one("#live-perm-banner", Static)
            banner.display = True
            banner.update(f"! {exc}")
            app.set_status(f"Capture blocked: {exc}")
            return
        app.ctx.live_session = session
        app.set_status(f"Passive capture running on {target_if} -> {out_pcap.name}")
        self._poll_live()

    def stop_capture(self) -> None:
        app = self.wb_app
        if app.ctx.live_session is not None:
            app.ctx.live_session.stop()
            app.set_status("Live capture stopped cleanly.")
            self._poll_live()
        else:
            app.set_status("No live capture is running.")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "live-start":
            self.start_capture()
        elif event.button.id == "live-pause":
            self.wb_app.action_toggle_pause_ui()
            self._poll_live()
        elif event.button.id == "live-stop":
            self.stop_capture()
