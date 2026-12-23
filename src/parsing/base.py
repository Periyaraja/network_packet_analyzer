"""Packet parsing backend interface shared across TShark, PyShark, and fallback reader."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator, Protocol

from src.models import PacketRecord


@dataclass
class BackendReadStats:
    """Mutable stats populated by a backend while streaming a capture file."""

    link_type: int | None = None
    snaplen: int | None = None
    total_frames_seen: int = 0
    malformed_count: int = 0
    truncated_packets: int = 0
    non_ip_count: int = 0
    warnings: list[str] = field(default_factory=list)


class PacketBackend(Protocol):
    """Streaming interface for packet dissection backends."""

    name: str
    is_limited: bool

    def is_available(self) -> bool:
        ...

    def iter_packets(
        self,
        pcap_path: Path,
        display_filter: str | None = None,
        max_packets: int = 0,
        stats: BackendReadStats | None = None,
    ) -> Iterator[PacketRecord]:
        ...
