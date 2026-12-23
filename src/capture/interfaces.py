"""Passive network interface discovery and capture-permission checks (Linux & Windows)."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

EXTCAP_NAMES: frozenset[str] = frozenset(
    {
        "ciscodump",
        "dpauxmon",
        "etwdump",
        "randpktdump",
        "sdjournal",
        "sshdump",
        "udpdump",
        "wifidump",
    }
)


@dataclass
class NetworkInterface:
    name: str
    description: str = ""
    index: str = ""
    is_extcap: bool = False
    is_loopback: bool = False


def _interface_sort_key(iface: NetworkInterface) -> tuple[int, int, int, str]:
    """Rank active (`up`) physical/wireless NICs ahead of down NICs, loopback, and extcap."""
    extcap_rank = 2 if iface.is_extcap else 0
    lo_rank = 1 if iface.is_loopback else 0
    up_rank = 0 if "(up)" in iface.description.lower() else 1
    return (extcap_rank, lo_rank, up_rank, iface.name)


def _linux_sysfs_interfaces() -> list[NetworkInterface]:
    net_dir = Path("/sys/class/net")
    if not net_dir.is_dir():
        return []
    result: list[NetworkInterface] = []
    for entry in sorted(net_dir.iterdir()):
        name = entry.name
        is_lo = name == "lo"
        operstate = ""
        state_file = entry / "operstate"
        if state_file.is_file():
            try:
                operstate = state_file.read_text(encoding="utf-8", errors="ignore").strip()
            except OSError:
                operstate = ""
        desc = f"Linux NIC ({operstate})" if operstate else "Linux network interface"
        result.append(NetworkInterface(name=name, description=desc, is_extcap=False, is_loopback=is_lo))
    return result


def user_in_wireshark_group() -> tuple[str, bool]:
    """Return `(username, in_etc_group)` using stdlib `pwd`/`grp` (Linux only)."""
    try:
        import grp
        import pwd

        user = pwd.getpwuid(os.getuid()).pw_name
        ws_grp = grp.getgrnam("wireshark")
        return user, (user in ws_grp.gr_mem or os.getgid() == ws_grp.gr_gid)
    except (ImportError, KeyError, OSError):
        return os.environ.get("USER", "$USER"), False


def check_capture_permission() -> tuple[bool, str, str]:
    """Check whether passive live capture is likely permitted for the current user.

    Returns `(ok, detail, fix_hint)`. Never escalates privileges.
    """
    tshark = shutil.which("tshark")
    if not tshark:
        hint = (
            "Fedora: sudo dnf install wireshark-cli"
            if platform.system() == "Linux"
            else "Install Wireshark (with TShark + Npcap) and add it to PATH."
        )
        return False, "TShark binary not found in PATH.", hint

    if platform.system() == "Linux":
        # Check common dumpcap locations even if mode 0750 hides it from shutil.which()
        dumpcap_candidates = [Path("/usr/bin/dumpcap"), Path("/usr/sbin/dumpcap")]
        which_dc = shutil.which("dumpcap")
        if which_dc:
            return True, f"dumpcap executable at {which_dc}", ""
        for cand in dumpcap_candidates:
            if cand.exists() and not os.access(cand, os.X_OK):
                user, in_group_file = user_in_wireshark_group()
                if in_group_file:
                    return (
                        False,
                        f"User '{user}' IS in 'wireshark' group, but this shell session hasn't reloaded groups yet.",
                        "Run: newgrp wireshark && source .venv/bin/activate && npa tui  (or log out and back in)",
                    )
                return (
                    False,
                    f"{cand} exists but current user lacks execute permission (not in 'wireshark' group).",
                    "Run: sudo usermod -aG wireshark $USER  (then log out/in or run: newgrp wireshark)",
                )
        # Fallback probe via tshark -D stderr
        try:
            proc = subprocess.run(
                [tshark, "-D"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
            err = (proc.stderr or "").strip()
            if "permission denied" in err.lower() or "wireshark" in err.lower():
                user, in_group_file = user_in_wireshark_group()
                if in_group_file:
                    return (
                        False,
                        f"User '{user}' IS in 'wireshark' group, but this shell session hasn't reloaded groups yet.",
                        "Run: newgrp wireshark && source .venv/bin/activate && npa tui  (or log out and back in)",
                    )
                return (
                    False,
                    err.splitlines()[0],
                    "Run: sudo usermod -aG wireshark $USER  (then log out/in or run: newgrp wireshark)",
                )
        except (OSError, subprocess.SubprocessError):
            pass

    return True, "Capture backend available.", ""


def list_interfaces(include_extcap: bool = False) -> list[NetworkInterface]:
    """Enumerate available capture interfaces without sending any packets.

    By default filters out remote extcap plugins (ciscodump, sshdump, etc.) and
    falls back to Linux `/sys/class/net` so real NICs are listed even when
    `dumpcap` lacks group permission.
    """
    interfaces: list[NetworkInterface] = []
    seen: set[str] = set()

    tshark = shutil.which("tshark")
    if tshark:
        try:
            proc = subprocess.run(
                [tshark, "-D"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            for line in proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                idx, rest = line.split(".", 1) if "." in line else ("", line)
                rest = rest.strip()
                if " (" in rest and rest.endswith(")"):
                    name, desc = rest.split(" (", 1)
                    desc = desc[:-1]
                else:
                    name, desc = rest, ""
                name = name.strip()
                is_extcap = name.lower() in EXTCAP_NAMES
                if is_extcap and not include_extcap:
                    continue
                if name and name not in seen:
                    seen.add(name)
                    interfaces.append(
                        NetworkInterface(
                            name=name,
                            description=desc.strip(),
                            index=idx.strip(),
                            is_extcap=is_extcap,
                            is_loopback=(name == "lo"),
                        )
                    )
        except (OSError, subprocess.SubprocessError):
            pass

    # Merge real Linux NICs from /sys/class/net when tshark -D returned none (e.g. permission denied)
    if platform.system() == "Linux":
        for iface in _linux_sysfs_interfaces():
            if iface.name not in seen:
                seen.add(iface.name)
                interfaces.append(iface)

    if not interfaces:
        try:
            import psutil

            for name in sorted(psutil.net_if_addrs().keys()):
                if name not in seen:
                    seen.add(name)
                    interfaces.append(
                        NetworkInterface(
                            name=name,
                            description="OS interface",
                            is_extcap=False,
                            is_loopback=(name == "lo"),
                        )
                    )
        except (ImportError, OSError):
            pass

    interfaces.sort(key=_interface_sort_key)
    for i, iface in enumerate(interfaces, start=1):
        iface.index = str(i)
    return interfaces
