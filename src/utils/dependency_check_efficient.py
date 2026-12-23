import shutil
import sys
import importlib
import platform
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


class Status(Enum):
    OK = "OK"
    MISSING = "MISSING"
    WARNING = "WARNING"


@dataclass
class DependencyResult:
    name: str
    status: Status
    version: Optional[str] = None
    path: Optional[str] = None
    message: str = ""


@dataclass
class DependencyReport:
    results: list[DependencyResult] = field(default_factory=list)

    def add(self, result: DependencyResult):
        self.results.append(result)

    def summary(self):
        ok = sum(1 for r in self.results if r.status == Status.OK)
        missing = sum(1 for r in self.results if r.status == Status.MISSING)
        warnings = sum(1 for r in self.results if r.status == Status.WARNING)
        return ok, missing, warnings

    def print_report(self):
        print("\n" + "=" * 60)
        print("DEPENDENCY CHECK REPORT")
        print("=" * 60)
        print(f"Platform: {platform.system()} {platform.release()}")
        print(f"Python: {sys.version}")
        print("=" * 60)

        for r in self.results:
            icon = {"OK": "[+]", "MISSING": "[-]", "WARNING": "[!]"}[r.status.value]
            version_str = f" v{r.version}" if r.version else ""
            print(f"{icon} {r.name}{version_str}")
            if r.path:
                print(f"    Path: {r.path}")
            if r.message:
                for line in r.message.split("\n"):
                    print(f"    {line}")

        print("=" * 60)
        ok, missing, warnings = self.summary()
        print(f"Summary: {ok} OK, {missing} Missing, {warnings} Warnings")
        print("=" * 60)

        return missing == 0


def check_python():
    result = DependencyResult(
        name="Python",
        status=Status.OK,
        version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    )
    if sys.version_info < (3, 10):
        result.status = Status.WARNING
        result.message = "Python 3.10+ recommended for best compatibility"
    return result


def check_executable(name: str, install_hint: str = "") -> DependencyResult:
    path = shutil.which(name)
    if path:
        return DependencyResult(name=name, status=Status.OK, path=path)
    msg = f"Not found in PATH.\n{install_hint}" if install_hint else "Not found in PATH."
    return DependencyResult(name=name, status=Status.MISSING, message=msg)


def check_tshark() -> DependencyResult:
    return check_executable(
        "tshark",
        "Install Wireshark: https://www.wireshark.org/download.html\n"
        "Ensure TShark is included during installation and added to PATH.",
    )


def check_dumpcap() -> DependencyResult:
    return check_executable(
        "dumpcap",
        "Part of Wireshark suite. Install Wireshark and ensure dumpcap is in PATH.",
    )


def check_editcap() -> DependencyResult:
    return check_executable(
        "editcap",
        "Part of Wireshark suite. Install Wireshark and ensure editcap is in PATH.",
    )


def check_mergecap() -> DependencyResult:
    return check_executable(
        "mergecap",
        "Part of Wireshark suite. Install Wireshark and ensure mergecap is in PATH.",
    )


def check_npcap() -> DependencyResult:
    if platform.system() != "Windows":
        return DependencyResult(
            name="Npcap",
            status=Status.WARNING,
            message="Npcap is Windows-only. On Linux, use libpcap.",
        )
    import os
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    npcap_dir = os.path.join(system_root, "System32", "Npcap")
    wpcap_dll = os.path.join(npcap_dir, "wpcap.dll")
    if os.path.exists(wpcap_dll):
        return DependencyResult(name="Npcap", status=Status.OK, path=wpcap_dll)
    path = shutil.which("npcap")
    if path:
        return DependencyResult(name="Npcap", status=Status.OK, path=path)
    return DependencyResult(
        name="Npcap",
        status=Status.WARNING,
        message="Npcap DLL (System32\\Npcap\\wpcap.dll) not detected.\n"
        "Download from https://npcap.com/ if capturing live traffic on Windows.",
    )


def check_libpcap() -> DependencyResult:
    if platform.system() == "Windows":
        return DependencyResult(
            name="libpcap",
            status=Status.WARNING,
            message="libpcap is Linux/macOS-only. On Windows, use Npcap.",
        )
    path = shutil.which("dumpcap") or shutil.which("tcpdump")
    if path:
        return DependencyResult(name="libpcap", status=Status.OK, path=path)
    return DependencyResult(
        name="libpcap",
        status=Status.WARNING,
        message="libpcap/dumpcap not found. Install via your package manager.",
    )


def check_package(import_name: str, display_name: str, required: bool = True) -> DependencyResult:
    from importlib import metadata as importlib_metadata

    try:
        mod = importlib.import_module(import_name)
        version = getattr(mod, "__version__", None)
        if not version:
            dist_name = import_name.split(".", 1)[0].replace("_", "-")
            try:
                version = importlib_metadata.version(dist_name)
            except importlib_metadata.PackageNotFoundError:
                version = None
        if not version and import_name == "sqlite3":
            import sqlite3
            version = sqlite3.sqlite_version
        return DependencyResult(name=display_name, status=Status.OK, version=version)
    except ImportError:
        status = Status.MISSING if required else Status.WARNING
        msg = f"pip install {import_name}" if required else f"Optional: pip install {import_name}"
        return DependencyResult(name=display_name, status=status, message=msg)


def check_core_packages() -> list[DependencyResult]:
    core = [
        ("pyshark", "PyShark", True),
        ("streamlit", "Streamlit", True),
        ("pandas", "Pandas", True),
        ("numpy", "NumPy", True),
        ("requests", "Requests", True),
        ("python_dotenv", "python-dotenv", True),
    ]
    return [check_package(n, d, r) for n, d, r in core]


def check_visualization_packages() -> list[DependencyResult]:
    viz = [
        ("plotly", "Plotly", True),
        ("altair", "Altair", True),
        ("pillow", "Pillow", False),
    ]
    return [check_package(n, d, r) for n, d, r in viz]


def check_ai_packages() -> list[DependencyResult]:
    ai = [
        ("google.genai", "Google GenAI", False),
        ("httpx", "HTTPX", False),
    ]
    return [check_package(n, d, r) for n, d, r in ai]


def check_network_packages() -> list[DependencyResult]:
    net = [
        ("cryptography", "Cryptography", False),
        ("lxml", "lxml", False),
        ("pyasn1", "pyasn1", False),
        ("pyasn1_modules", "pyasn1-modules", False),
    ]
    return [check_package(n, d, r) for n, d, r in net]


def check_api_keys():
    results = []
    import os
    dotenv_path = os.path.join(os.getcwd(), ".env")
    has_dotenv_file = os.path.exists(dotenv_path)

    if has_dotenv_file:
        results.append(DependencyResult(name=".env file", status=Status.OK))
    else:
        results.append(DependencyResult(
            name=".env file",
            status=Status.WARNING,
            message="No .env file found. AI features may not work.",
        ))

    gemini_key = os.environ.get("GEMINI_API_KEY", "")
    if gemini_key:
        results.append(DependencyResult(name="GEMINI_API_KEY", status=Status.OK))
    else:
        results.append(DependencyResult(
            name="GEMINI_API_KEY",
            status=Status.WARNING,
            message="Not set. AI analysis features will be disabled.",
        ))

    return results


def check_optional_tools() -> list[DependencyResult]:
    tools = [
        ("tcpdump", "Optional passive capture tool (install via OS package manager)."),
        ("nmap", "Optional external tool (not used by npa; npa remains strictly passive)."),
    ]
    results = []
    for name, hint in tools:
        res = check_executable(name, hint)
        if res.status == Status.MISSING:
            res.status = Status.WARNING
        results.append(res)
    return results


def check_terminal_packages() -> list[DependencyResult]:
    """Check optional terminal-first UI packages used by `npa` CLI and TUI."""
    pkgs = [
        ("rich", "Rich", False),
        ("textual", "Textual", False),
        ("pytest", "pytest", False),
    ]
    return [check_package(n, d, r) for n, d, r in pkgs]


def build_npa_doctor_report() -> DependencyReport:
    """Build a dependency report tailored to the terminal-first `npa` workbench."""
    report = DependencyReport()
    report.add(check_python())
    tshark_res = check_tshark()
    if tshark_res.status == Status.MISSING:
        if platform.system() == "Linux":
            tshark_res.message += "\nFedora: sudo dnf install wireshark-cli | Debian/Ubuntu: sudo apt install tshark"
        elif platform.system() == "Windows":
            tshark_res.message += "\nWindows: install Wireshark with TShark and add it to PATH."
        tshark_res.message += (
            "\nNote: Without TShark, npa falls back to its limited stdlib PCAP reader "
            "(Eth/IPv4/IPv6/TCP/UDP/ICMP/DNS only) when --backend basic or auto fallback is used."
        )
    report.add(tshark_res)
    dumpcap_res = check_dumpcap()
    if dumpcap_res.status == Status.MISSING:
        # Check whether dumpcap exists with restricted permissions (e.g. root:wireshark 0750)
        import os
        from pathlib import Path
        restricted = next((p for p in (Path("/usr/bin/dumpcap"), Path("/usr/sbin/dumpcap")) if p.exists() and not os.access(p, os.X_OK)), None)
        if restricted is not None:
            from src.capture.interfaces import user_in_wireshark_group
            user, in_group_file = user_in_wireshark_group()
            dumpcap_res.status = Status.WARNING
            dumpcap_res.path = str(restricted)
            if in_group_file:
                dumpcap_res.message = (
                    f"User '{user}' IS in 'wireshark' group, but this shell session hasn't reloaded groups yet. "
                    "Run: newgrp wireshark && source .venv/bin/activate && npa tui  (or log out and back in)."
                )
            else:
                dumpcap_res.message = (
                    f"Exists at {restricted} but current user lacks execute permission (not in 'wireshark' group). "
                    "Fix for live capture: sudo usermod -aG wireshark $USER  (then log out/in or run: newgrp wireshark)."
                )
        else:
            dumpcap_res.status = Status.WARNING
    report.add(dumpcap_res)
    capinfos_res = check_executable(
        "capinfos",
        "Optional Wireshark metadata helper (included with wireshark-cli).",
    )
    if capinfos_res.status == Status.MISSING:
        capinfos_res.status = Status.WARNING
    report.add(capinfos_res)

    if platform.system() == "Windows":
        report.add(check_npcap())
    else:
        report.add(check_libpcap())

    report.results.extend(check_terminal_packages())
    report.add(check_package("pyshark", "PyShark (optional backend)", False))
    report.add(check_package("sqlite3", "SQLite3 (stdlib)", True))
    report.results.extend(check_optional_tools())
    return report


def all_dependency_check() -> bool:
    report = DependencyReport()

    report.add(check_python())
    report.add(check_tshark())
    report.add(check_dumpcap())
    report.add(check_editcap())
    report.add(check_mergecap())

    if platform.system() == "Windows":
        report.add(check_npcap())
    else:
        report.add(check_libpcap())

    report.results.extend(check_core_packages())
    report.results.extend(check_visualization_packages())
    report.results.extend(check_ai_packages())
    report.results.extend(check_network_packages())
    report.results.extend(check_api_keys())
    report.results.extend(check_optional_tools())

    return report.print_report()


if __name__ == "__main__":
    success = all_dependency_check()
    sys.exit(0 if success else 1)
