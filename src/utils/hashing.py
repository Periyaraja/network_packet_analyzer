"""SHA-256 hashing and canonical digest helpers for evidence integrity."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming reads for large PCAPs


def sha256_file(path: Path | str) -> str:
    """Compute the lowercase hex SHA-256 digest of a file without loading it into RAM."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Compute the lowercase hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_json(data: Any) -> str:
    """Serialize data deterministically for hashing and tamper-evident manifests."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_json(data: Any) -> str:
    """Compute SHA-256 over the canonical JSON encoding of data."""
    return sha256_bytes(canonical_json(data).encode("utf-8"))
