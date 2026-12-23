from src.ui.tui.screens.casebook import CasebookWorkspace
from src.ui.tui.screens.compare import CompareWorkspace
from src.ui.tui.screens.dns import DnsWorkspace
from src.ui.tui.screens.endpoints import EndpointsWorkspace
from src.ui.tui.screens.findings import FindingsWorkspace
from src.ui.tui.screens.flows import FlowExplorerWorkspace
from src.ui.tui.screens.home import HomeWorkspace
from src.ui.tui.screens.live import LiveCaptureWorkspace
from src.ui.tui.screens.pcap_lab import PcapLabWorkspace
from src.ui.tui.screens.preferences import PreferencesWorkspace
from src.ui.tui.screens.reports import ReportsWorkspace
from src.ui.tui.screens.timeline import TimelineWorkspace

WORKSPACE_CLASSES = {
    "home": HomeWorkspace,
    "live": LiveCaptureWorkspace,
    "pcap_lab": PcapLabWorkspace,
    "compare": CompareWorkspace,
    "flows": FlowExplorerWorkspace,
    "findings": FindingsWorkspace,
    "dns": DnsWorkspace,
    "endpoints": EndpointsWorkspace,
    "timeline": TimelineWorkspace,
    "casebook": CasebookWorkspace,
    "reports": ReportsWorkspace,
    "preferences": PreferencesWorkspace,
}

__all__ = ["WORKSPACE_CLASSES"]
