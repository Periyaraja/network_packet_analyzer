"""Workspace 7: DNS Investigation — domains, RCODEs, entropy, TTLs, query bursts."""

from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, DataTable, Input, Static

from src.ui.tui.modals import DetailModal
from src.ui.tui.screens.base import BaseWorkspace


class DnsWorkspace(BaseWorkspace):
    workspace_id = "dns"

    def compose(self) -> ComposeResult:
        yield Static("DNS Investigation Lab — Domains, RCODEs, TTLs & Entropy", classes="section-title")
        yield Static("No DNS summary loaded.", id="dns-kpi-line", classes="panel-box")
        with Horizontal(classes="toolbar"):
            yield Input("", placeholder="Filter domain, client IP, or resolved IP...", id="dns-filter")
            yield Button("Show DNS Findings", id="dns-show-findings")
            yield Button("Filter DNS Flows", id="dns-filter-flows")
        yield DataTable(id="dns-table", cursor_type="row")
        yield Static("Highlight a domain for RCODE counts, resolved IPs, and packet refs.", id="dns-detail", classes="detail-pane", markup=False)

    def on_mount(self) -> None:
        self.query_one("#dns-table", DataTable).add_columns(
            "Domain", "Queries", "Responses", "NXD", "SERVFAIL", "Avg TTL", "Entropy"
        )
        self.refresh_workspace()

    def _domains(self) -> list[dict]:
        an = self.wb_app.ctx.active_analysis or {}
        dns = an.get("dns_summary") or {}
        return list(dns.get("domains", []))

    def refresh_workspace(self) -> None:
        an = self.wb_app.ctx.active_analysis or {}
        dns = an.get("dns_summary") or {}
        kpi = self.query_one("#dns-kpi-line", Static)
        if not dns:
            kpi.update("No active analysis loaded. Open a PCAP in PCAP Lab [3].")
        else:
            lat = dns.get("avg_latency_ms")
            lat_s = f"{lat:.1f} ms" if isinstance(lat, (int, float)) else "n/a"
            kpi.update(
                f"Queries: {dns.get('total_queries', 0)}  |  Responses: {dns.get('total_responses', 0)}  |  "
                f"Unanswered: {dns.get('unanswered_queries', 0)}  |  Unique Domains: {dns.get('unique_domains', 0)}\n"
                f"NXDOMAIN: {dns.get('nxdomain_total', 0)} ({dns.get('nxdomain_ratio', 0.0):.1%})  |  "
                f"SERVFAIL: {dns.get('servfail_total', 0)}  |  Avg Latency: {lat_s}  |  "
                f"Servers: {', '.join(dns.get('dns_servers', [])[:5]) or 'none'}"
            )

        needle = self.query_one("#dns-filter", Input).value.strip().lower()
        tbl = self.query_one("#dns-table", DataTable)
        tbl.clear()
        for d in self._domains():
            hay = f"{d.get('domain')} {' '.join(d.get('clients', []))} {' '.join(d.get('resolved_ips', []))}".lower()
            if needle and needle not in hay:
                continue
            avg_ttl = d.get("avg_ttl")
            ttl_s = f"{avg_ttl:.0f}s" if isinstance(avg_ttl, (int, float)) else "-"
            tbl.add_row(
                d["domain"][:44],
                str(d["query_count"]),
                str(d["response_count"]),
                str(d["nxdomain_count"]),
                str(d["servfail_count"]),
                ttl_s,
                f"{d.get('shannon_entropy', 0.0):.2f}",
                key=d["domain"],
            )

    def focus_search(self) -> bool:
        self.query_one("#dns-filter", Input).focus()
        return True

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "dns-filter":
            self.refresh_workspace()

    def _get_domain(self, domain: str) -> dict | None:
        for d in self._domains():
            if d.get("domain") == domain:
                return d
        return None

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.data_table.id == "dns-table" and event.row_key.value:
            d = self._get_domain(str(event.row_key.value))
            if not d:
                return
            self.wb_app.ctx.set_selection("dns", d["domain"], f"DNS {d['domain']} ({d['query_count']}q)", d)
            self.query_one("#dns-detail", Static).update(
                f"Domain: {d['domain']}  |  Qtypes: {d.get('qtypes')}  |  RCODEs: {d.get('rcode_counts')}\n"
                f"Clients: {', '.join(d.get('clients', [])[:10])}\n"
                f"Resolved IPs: {', '.join(d.get('resolved_ips', [])[:10]) or 'none'}\n"
                f"Packet refs: {d.get('packet_numbers', [])[:20]}"
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "dns-table" and event.row_key.value:
            d = self._get_domain(str(event.row_key.value))
            if d:
                self.wb_app.push_screen(DetailModal(f"DNS {d['domain']}", d))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "dns-show-findings":
            self.wb_app.open_dns_findings()
        elif event.button.id == "dns-filter-flows":
            self.wb_app.filter_dns_flows()
