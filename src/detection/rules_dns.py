"""DNS anomaly and query-frequency detection rules."""

from __future__ import annotations

from src.detection.base import (
    DetectionContext,
    DetectionRule,
    RuleSpec,
    build_time_window,
    labels_for_ips,
    make_evidence,
    make_finding_id,
)
from src.models import StructuredFinding


class DnsAnomalyRule(DetectionRule):
    spec = RuleSpec(
        rule_id="DNS_ANOMALY",
        rule_name="DNS Anomaly (NXDOMAIN / SERVFAIL / High-Entropy Labels)",
        logic=(
            "Evaluates capture-wide NXDOMAIN ratio (when total DNS responses/queries >= "
            "dns_min_queries_for_ratio) and flags individual domains whose leftmost label length "
            ">= dns_min_label_length and Shannon entropy >= dns_entropy_threshold."
        ),
        required_observations=(
            "Parsed DNS queries and response RCODE fields",
            "Domain labels and source client IPs",
        ),
        threshold_keys=(
            "dns_nxdomain_ratio_threshold",
            "dns_min_queries_for_ratio",
            "dns_entropy_threshold",
            "dns_min_label_length",
        ),
        evidence_fields=("dns.qry.name", "dns.flags.rcode", "packet_numbers", "shannon_entropy"),
        limitations=(
            "Entropy alone cannot distinguish DGA/tunneling from CDN hashes, DKIM, or UUID subdomains.",
            "Encrypted DNS (DoH/DoT) is invisible to passive plaintext DNS inspection.",
        ),
        false_positives=(
            "Misconfigured software polling decommissioned or misspelled internal domains.",
            "Ad/tracker blockers returning NXDOMAIN, or cloud CDN/API hosts with hash/UUID labels.",
            "Email anti-spam DNSBL / DKIM lookups and browser pre-resolution checks.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        dns = ctx.dns_summary
        findings: list[StructuredFinding] = []

        sample_count = dns.total_responses or dns.total_queries
        if sample_count >= th.dns_min_queries_for_ratio and dns.nxdomain_ratio >= th.dns_nxdomain_ratio_threshold:
            nxd_domains = [d for d in dns.domains if d.nxdomain_count > 0]
            pkts = [p for d in nxd_domains[:10] for p in d.packet_numbers[:5]]
            times = [
                t
                for d in nxd_domains[:10]
                for t in (d.first_seen, d.last_seen)
                if t is not None
            ]
            clients = sorted({c for d in nxd_domains for c in d.clients})[:15]
            eps = clients + dns.dns_servers[:5]
            severity = "high" if dns.nxdomain_ratio >= 0.5 and dns.nxdomain_total >= 15 else "medium"
            conf = "medium" if sample_count >= 20 else "low"

            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f"nxdomain|{dns.nxdomain_total}"),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"Elevated DNS NXDOMAIN rate ({dns.nxdomain_total}/{sample_count}, {dns.nxdomain_ratio:.0%})",
                    severity=severity,
                    confidence=conf,
                    observation=(
                        f"{dns.nxdomain_total} of {sample_count} observed DNS transactions returned "
                        f"NXDOMAIN ({dns.nxdomain_ratio:.1%}) across {len(nxd_domains)} domain(s). "
                        f"Top examples: {[d.domain for d in nxd_domains[:5]]}."
                    ),
                    inference=(
                        "Elevated NXDOMAIN volume may indicate broken DNS configuration, stale service "
                        "references, aggressive enumeration, or algorithmically generated domain lookups."
                    ),
                    alternative_explanation=(
                        "Typoed hostnames, decommissioned SaaS/internal services, DNS search-domain "
                        "suffix probing, or sinkhole/blocklist policies commonly produce NXDOMAIN bursts."
                    ),
                    unknown=(
                        "Whether NXDOMAIN responses originated from legitimate internal policy or "
                        "upstream authority, and which client processes generated the failed queries."
                    ),
                    evidence=make_evidence(
                        pkts,
                        times,
                        [],
                        {
                            "nxdomain_total": dns.nxdomain_total,
                            "total_responses": dns.total_responses,
                            "nxdomain_ratio": round(dns.nxdomain_ratio, 3),
                            "top_nxdomain_domains": [d.domain for d in nxd_domains[:10]],
                        },
                    ),
                    related_endpoints=eps,
                    time_window=build_time_window(min(times) if times else None, max(times) if times else None),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={
                        "dns_nxdomain_ratio_threshold": th.dns_nxdomain_ratio_threshold,
                        "dns_min_queries_for_ratio": th.dns_min_queries_for_ratio,
                    },
                    manual_labels=labels_for_ips(eps, ctx.manual_labels),
                )
            )

        # High-entropy / long leftmost label check
        high_entropy_domains = [
            d
            for d in dns.domains
            if len(d.domain.split(".", 1)[0]) >= th.dns_min_label_length
            and d.shannon_entropy >= th.dns_entropy_threshold
        ]
        if high_entropy_domains:
            pkts = [p for d in high_entropy_domains[:10] for p in d.packet_numbers[:4]]
            times = [
                t
                for d in high_entropy_domains[:10]
                for t in (d.first_seen, d.last_seen)
                if t is not None
            ]
            clients = sorted({c for d in high_entropy_domains for c in d.clients})[:15]
            samples = [
                {"domain": d.domain, "entropy": d.shannon_entropy, "queries": d.query_count}
                for d in high_entropy_domains[:10]
            ]
            findings.append(
                StructuredFinding(
                    finding_id=make_finding_id(self.spec.rule_id, f"entropy|{len(high_entropy_domains)}"),
                    rule_id=self.spec.rule_id,
                    rule_name=self.spec.rule_name,
                    title=f"High-entropy long DNS labels observed ({len(high_entropy_domains)} domain(s))",
                    severity="low" if len(high_entropy_domains) < 5 else "medium",
                    confidence="low",
                    observation=(
                        f"{len(high_entropy_domains)} queried domain(s) had leftmost labels >= "
                        f"{th.dns_min_label_length} characters with Shannon entropy >= "
                        f"{th.dns_entropy_threshold:.2f} (sample: {[d.domain for d in high_entropy_domains[:3]]})."
                    ),
                    inference=(
                        "Long high-entropy DNS labels can be consistent with encoded payloads, "
                        "random subdomains, or cache-busting identifiers."
                    ),
                    alternative_explanation=(
                        "Many legitimate services use high-entropy labels (CDNs, UUID endpoints, "
                        "DKIM/TXT verification records, cloud load balancer names, telemetry tokens)."
                    ),
                    unknown=(
                        "Payload meaning, domain ownership, and whether the queried name belongs to "
                        "an approved third-party CDN or SaaS integration."
                    ),
                    evidence=make_evidence(
                        pkts,
                        times,
                        [],
                        {"high_entropy_samples": samples},
                    ),
                    related_endpoints=clients,
                    time_window=build_time_window(min(times) if times else None, max(times) if times else None),
                    limitations=list(self.spec.limitations),
                    false_positive_notes=list(self.spec.false_positives),
                    thresholds_used={
                        "dns_entropy_threshold": th.dns_entropy_threshold,
                        "dns_min_label_length": th.dns_min_label_length,
                    },
                    manual_labels=labels_for_ips(clients, ctx.manual_labels),
                )
            )
        return findings


class DnsQueryFrequencyRule(DetectionRule):
    spec = RuleSpec(
        rule_id="DNS_QUERY_FREQUENCY",
        rule_name="Unusual DNS Query Frequency",
        logic=(
            "Aggregates DNS queries per UTC minute bucket. Flags when any minute reaches "
            ">= dns_freq_per_minute queries and total DNS queries >= dns_freq_min_total."
        ),
        required_observations=("Timestamped DNS query packets", "Per-minute query counts"),
        threshold_keys=("dns_freq_per_minute", "dns_freq_min_total"),
        evidence_fields=("dns.qry.name", "per_minute_counts", "packet_numbers"),
        limitations=(
            "Fixed 1-minute UTC buckets can split a burst across a minute boundary.",
            "Normal DNS volume varies dramatically between a single laptop and a busy resolver.",
        ),
        false_positives=(
            "Web browsing loading asset-heavy pages, package updates, or container builds.",
            "Short TTLs forcing repeated resolution or DNS resolver failover retries.",
        ),
    )

    def evaluate(self, ctx: DetectionContext) -> list[StructuredFinding]:
        th = ctx.thresholds
        dns = ctx.dns_summary
        if dns.total_queries < th.dns_freq_min_total or not dns.per_minute_counts:
            return []

        spiky = {b: c for b, c in dns.per_minute_counts.items() if c >= th.dns_freq_per_minute}
        if not spiky:
            return []

        peak_bucket, peak_count = max(spiky.items(), key=lambda kv: kv[1])
        top_domains = dns.domains[:8]
        pkts = [p for d in top_domains for p in d.packet_numbers[:5]]
        clients = sorted({c for d in top_domains for c in d.clients})[:15]
        eps = clients + dns.dns_servers[:5]
        severity = "medium" if peak_count >= th.dns_freq_per_minute * 2 else "low"

        return [
            StructuredFinding(
                finding_id=make_finding_id(self.spec.rule_id, f"{peak_bucket}|{peak_count}"),
                rule_id=self.spec.rule_id,
                rule_name=self.spec.rule_name,
                title=f"High DNS query burst ({peak_count} queries in {peak_bucket})",
                severity=severity,
                confidence="medium",
                observation=(
                    f"Observed {len(spiky)} minute bucket(s) meeting >= {th.dns_freq_per_minute} "
                    f"DNS queries/min; peak was {peak_count} queries in {peak_bucket} "
                    f"(total queries in capture: {dns.total_queries})."
                ),
                inference=(
                    "Query burst may represent automated polling, retry loops, bulk asset loading, "
                    "or unusually chatty DNS activity."
                ),
                alternative_explanation=(
                    "Modern browsers, package managers, CI jobs, Kubernetes workloads, or an upstream "
                    "DNS outage triggering client retries regularly exceed this rate."
                ),
                unknown=(
                    "Whether the burst is normal for this host role without a matched baseline capture "
                    "and which OS process initiated the requests."
                ),
                evidence=make_evidence(
                    pkts,
                    [],
                    [],
                    {
                        "peak_minute_utc": peak_bucket,
                        "peak_queries": peak_count,
                        "elevated_minutes": dict(sorted(spiky.items())[:10]),
                        "top_domains": [
                            {"domain": d.domain, "queries": d.query_count} for d in top_domains[:5]
                        ],
                    },
                ),
                related_endpoints=eps,
                time_window=peak_bucket,
                limitations=list(self.spec.limitations),
                false_positive_notes=list(self.spec.false_positives),
                thresholds_used={
                    "dns_freq_per_minute": th.dns_freq_per_minute,
                    "dns_freq_min_total": th.dns_freq_min_total,
                },
                manual_labels=labels_for_ips(eps, ctx.manual_labels),
            )
        ]
