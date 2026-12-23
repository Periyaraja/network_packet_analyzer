"""Backend selection and PCAP metadata provenance loader."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

from src.models import CaptureMetadata, PacketRecord
from src.parsing.base import BackendReadStats, PacketBackend
from src.parsing.pyshark_backend import PySharkBackend
from src.parsing.stdlib_pcap_backend import StdlibPcapBackend
from src.parsing.tshark_backend import TSharkBackend
from src.utils.hashing import sha256_file


def select_backend(preference: str = "auto") -> PacketBackend:
    """Choose packet parsing backend honestly.

    - `tshark`: authoritative Wireshark dissection backend (preferred).
    - `pyshark`: optional PyShark adapter.
    - `basic`: minimal stdlib fallback (Eth/IPv4/IPv6/TCP/UDP/ICMP/DNS only).
    - `auto`: TShark if installed, otherwise explicitly-labeled stdlib fallback.
    """
    pref = preference.strip().lower()
    tshark = TSharkBackend()
    pyshark = PySharkBackend()
    basic = StdlibPcapBackend()

    if pref == "tshark":
        if not tshark.is_available():
            raise RuntimeError(
                "TShark backend requested but `tshark` was not found in PATH. "
                "Install wireshark-cli / Wireshark or use --backend basic for limited parsing."
            )
        return tshark
    if pref == "pyshark":
        if not pyshark.is_available():
            raise RuntimeError(
                "PyShark backend requested but `pyshark` and/or `tshark` are unavailable."
            )
        return pyshark
    if pref in ("basic", "stdlib", "fallback"):
        return basic
    if pref == "auto":
        return tshark if tshark.is_available() else basic
    raise ValueError(f"Unknown backend '{preference}'. Choose from: auto, tshark, pyshark, basic.")


def open_capture_stream(
    pcap_path: Path | str,
    backend_pref: str = "auto",
    display_filter: str | None = None,
    max_packets: int = 0,
) -> tuple[CaptureMetadata, Iterator[PacketRecord], BackendReadStats]:
    """Validate path, compute SHA-256 without loading PCAP into RAM, and return stream."""
    path = Path(pcap_path).expanduser()
    if not path.exists():
        raise FileNotFoundError(f"Capture file not found: {path}")
    if not path.is_file():
        raise ValueError(f"Capture path is not a file: {path}")

    size_bytes = path.stat().st_size
    if size_bytes == 0:
        raise ValueError(f"Capture file is empty (0 bytes): {path}")

    backend = select_backend(backend_pref)
    digest = sha256_file(path)
    stats = BackendReadStats()

    meta = CaptureMetadata(
        path=str(path.resolve()),
        filename=path.name,
        sha256=digest,
        size_bytes=size_bytes,
        backend_name=backend.name,
        backend_is_limited=backend.is_limited,
        display_filter=display_filter or None,
        packet_limit_applied=max_packets if max_packets > 0 else None,
    )

    stream = backend.iter_packets(
        path,
        display_filter=display_filter,
        max_packets=max_packets,
        stats=stats,
    )
    return meta, stream, stats
