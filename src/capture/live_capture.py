"""Passive live capture session manager.

Design guarantees:
- Strictly passive: never injects packets or performs active scanning.
- Uses `tshark` (preferred) with argv list (no shell=True) and `-n` (no DNS lookups).
- Separates UI view pause from acquisition: calling `pause_ui()` only freezes
  consumer snapshot updates; underlying capture and optional PCAP recording continue.
- Surfaces actionable permission / extcap errors immediately instead of silently stopping.
- Cleanly terminates the child capture process on `stop()` or context exit.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from src.capture.interfaces import EXTCAP_NAMES, check_capture_permission
from src.models import PacketRecord
from src.parsing.tshark_backend import build_tshark_field_args, parse_tshark_line
from src.utils.logging_setup import get_logger

logger = get_logger("npa.capture.live")
_SAFE_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]+$")


def validate_interface_name(interface: str) -> str:
    """Validate interface name against option injection and path traversal."""
    cleaned = interface.strip()
    if not cleaned:
        raise ValueError("Interface name must not be empty.")
    if cleaned.startswith("-") or ".." in cleaned or not _SAFE_IFACE_RE.match(cleaned):
        raise ValueError(f"Invalid interface name '{cleaned}'.")
    return cleaned


@dataclass
class LiveCaptureStats:
    interface: str
    running: bool = False
    ui_paused: bool = False
    packets_captured: int = 0
    bytes_captured: int = 0
    dropped_or_malformed: int = 0
    started_at: float | None = None
    output_pcap: str | None = None
    last_error: str = ""
    error_hint: str = ""
    protocol_counts: dict[str, int] = field(default_factory=dict)
    pkt_rate: float = 0.0
    byte_rate: float = 0.0

    @property
    def elapsed_seconds(self) -> float:
        if self.started_at is None:
            return 0.0
        return max(0.0, time.monotonic() - self.started_at)


class LiveCaptureSession:
    """Background passive capture backed by `tshark` (plus optional raw PCAP dump)."""

    def __init__(
        self,
        interface: str,
        display_filter: str = "",
        output_pcap: Path | str | None = None,
        packet_limit: int = 0,
        buffer_size: int = 2000,
    ) -> None:
        self.interface = validate_interface_name(interface)
        self.display_filter = display_filter.strip()
        self.output_pcap = Path(output_pcap) if output_pcap else None
        self.packet_limit = max(0, packet_limit)
        self._ring: deque[PacketRecord] = deque(maxlen=buffer_size)
        self._ui_snapshot: list[PacketRecord] = []
        self._recent_ts: deque[tuple[float, int]] = deque(maxlen=500)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._ui_paused = False
        self._proc: subprocess.Popen[str] | None = None
        self._dump_proc: subprocess.Popen[bytes] | None = None
        self._thread: threading.Thread | None = None
        self.stats = LiveCaptureStats(
            interface=self.interface,
            output_pcap=str(self.output_pcap) if self.output_pcap else None,
        )

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self.stats.running

    @property
    def ui_paused(self) -> bool:
        with self._lock:
            return self._ui_paused

    def set_ui_paused(self, paused: bool) -> None:
        """Pause or resume UI snapshot updates WITHOUT stopping packet acquisition."""
        with self._lock:
            self._ui_paused = paused
            self.stats.ui_paused = paused
            if not paused:
                self._ui_snapshot = list(self._ring)

    def toggle_ui_paused(self) -> bool:
        with self._lock:
            self._ui_paused = not self._ui_paused
            self.stats.ui_paused = self._ui_paused
            if not self._ui_paused:
                self._ui_snapshot = list(self._ring)
            return self._ui_paused

    def start(self) -> None:
        if self.is_running:
            return
        if self.interface.lower() in EXTCAP_NAMES:
            err = (
                f"'{self.interface}' is a Wireshark remote extcap plugin, not a local NIC. "
                "Choose a real interface (e.g. wlp0s20f3, enp0s31f6, lo)."
            )
            self.stats.last_error = err
            raise RuntimeError(err)

        perm_ok, perm_detail, perm_hint = check_capture_permission()
        if not perm_ok:
            self.stats.last_error = perm_detail
            self.stats.error_hint = perm_hint
            raise RuntimeError(f"{perm_detail} | {perm_hint}" if perm_hint else perm_detail)

        tshark_bin = shutil.which("tshark")
        if not tshark_bin:
            raise RuntimeError(
                "Live capture requires TShark in PATH.\n"
                "Fedora: sudo dnf install wireshark-cli | Debian/Ubuntu: sudo apt install tshark"
            )

        extra = ["-l", "-i", self.interface]
        if self.display_filter:
            extra.extend(["-Y", self.display_filter])
        if self.packet_limit > 0:
            extra.extend(["-c", str(self.packet_limit)])

        cmd = build_tshark_field_args(extra)
        cmd[0] = tshark_bin

        # Optional parallel raw capture file preservation via dumpcap (preferred)
        dumpcap_bin = shutil.which("dumpcap")
        if self.output_pcap is not None and dumpcap_bin:
            self.output_pcap.parent.mkdir(parents=True, exist_ok=True)
            writer_cmd = [dumpcap_bin, "-i", self.interface, "-w", str(self.output_pcap)]
            if self.packet_limit > 0:
                writer_cmd.extend(["-c", str(self.packet_limit)])
            try:
                self._dump_proc = subprocess.Popen(
                    writer_cmd,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except OSError as exc:
                self.stats.last_error = f"Could not start dumpcap writer: {exc}"

        self._stop_event.clear()
        self._proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        with self._lock:
            self.stats.running = True
            self.stats.started_at = time.monotonic()
            self.stats.last_error = ""
            self.stats.error_hint = ""

        self._thread = threading.Thread(target=self._reader_loop, name="npa-live-capture", daemon=True)
        self._thread.start()

    def _reader_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            for line in proc.stdout:
                if self._stop_event.is_set():
                    break
                if not line.strip():
                    continue
                pkt = parse_tshark_line(line)
                if pkt is None:
                    with self._lock:
                        self.stats.dropped_or_malformed += 1
                    continue
                now = time.monotonic()
                with self._lock:
                    self.stats.packets_captured += 1
                    self.stats.bytes_captured += pkt.wire_length
                    proto = pkt.protocol or "OTHER"
                    self.stats.protocol_counts[proto] = self.stats.protocol_counts.get(proto, 0) + 1
                    self._recent_ts.append((now, pkt.wire_length))
                    self._ring.append(pkt)
                    if not self._ui_paused:
                        self._ui_snapshot = list(self._ring)
        except Exception as exc:
            logger.warning("Live capture stream error: %s", exc)
            with self._lock:
                self.stats.last_error = str(exc)
        finally:
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                pass
            stderr_msg = ""
            if proc.stderr is not None:
                try:
                    stderr_msg = proc.stderr.read().strip()
                except Exception:
                    stderr_msg = ""
            if stderr_msg and not self._stop_event.is_set():
                lines = [
                    ln.strip()
                    for ln in stderr_msg.splitlines()
                    if ln.strip()
                    and not ln.strip().startswith("Capturing on ")
                    and "packets captured" not in ln.lower()
                ]
                if lines:
                    msg = " | ".join(lines[:3])[:260]
                    hint = ""
                    if "permission denied" in msg.lower() or "wireshark" in msg.lower():
                        hint = "Run: sudo usermod -aG wireshark $USER  (then log out/in or run: newgrp wireshark)"
                    with self._lock:
                        if not self.stats.last_error:
                            self.stats.last_error = msg
                        if hint and not self.stats.error_hint:
                            self.stats.error_hint = hint
            with self._lock:
                self.stats.running = False

    def snapshot(self) -> tuple[list[PacketRecord], LiveCaptureStats]:
        """Return UI-safe packet list and stats copy (respects `ui_paused` freeze)."""
        now = time.monotonic()
        cutoff = now - 5.0
        with self._lock:
            recent = [(t, b) for t, b in self._recent_ts if t >= cutoff]
            window = max(1.0, min(5.0, self.stats.elapsed_seconds or 1.0))
            pkt_rate = len(recent) / window
            byte_rate = sum(b for _, b in recent) / window
            stats_copy = LiveCaptureStats(
                interface=self.stats.interface,
                running=self.stats.running,
                ui_paused=self._ui_paused,
                packets_captured=self.stats.packets_captured,
                bytes_captured=self.stats.bytes_captured,
                dropped_or_malformed=self.stats.dropped_or_malformed,
                started_at=self.stats.started_at,
                output_pcap=self.stats.output_pcap,
                last_error=self.stats.last_error,
                error_hint=self.stats.error_hint,
                protocol_counts=dict(self.stats.protocol_counts),
                pkt_rate=pkt_rate,
                byte_rate=byte_rate,
            )
            return list(self._ui_snapshot), stats_copy

    def stop(self) -> None:
        """Stop capture subprocesses and join reader thread cleanly."""
        self._stop_event.set()
        for proc in (self._proc, self._dump_proc):
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except OSError:
                    pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        for proc in (self._proc, self._dump_proc):
            if proc is not None:
                for stream in (proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except Exception:
                            pass
        self._proc = None
        self._dump_proc = None
        with self._lock:
            self.stats.running = False

    def __enter__(self) -> "LiveCaptureSession":
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.stop()
