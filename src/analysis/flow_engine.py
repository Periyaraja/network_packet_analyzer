"""Bidirectional network flow reconstruction engine.

Algorithm summary:
- Canonical undirected 5-tuple key `(proto, min_ep, max_ep)` guarantees both
  directions map to the same flow regardless of packet arrival order.
- A session index increments when a new TCP SYN arrives after a finalized
  session or when idle/active timeouts expire, producing deterministic
  `FL-<12-hex>` flow identifiers consistent across the entire pipeline.
- Tracks observable TCP flag progression without over-claiming full endpoint
  kernel state when captures may start mid-stream or drop packets.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from src.models import (
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    FlowRecord,
    PacketRecord,
)


def make_canonical_key(
    protocol: str,
    src_ip: str,
    src_port: int | None,
    dst_ip: str,
    dst_port: int | None,
) -> tuple[str, tuple[str, int], tuple[str, int]]:
    proto = (protocol or "OTHER").upper()
    ep_a = (src_ip, src_port if src_port is not None else -1)
    ep_b = (dst_ip, dst_port if dst_port is not None else -1)
    if ep_a <= ep_b:
        return (proto, ep_a, ep_b)
    return (proto, ep_b, ep_a)


def make_flow_id(
    canonical_key: tuple[str, tuple[str, int], tuple[str, int]],
    session_index: int,
) -> str:
    proto, ep_a, ep_b = canonical_key
    raw = f"{proto}|{ep_a[0]}:{ep_a[1]}|{ep_b[0]}:{ep_b[1]}|{session_index}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()
    return f"FL-{digest}"


@dataclass
class _FlowState:
    record: FlowRecord
    seen_syn: bool = False
    seen_syn_ack: bool = False
    seen_established: bool = False
    fwd_fin: bool = False
    rev_fin: bool = False
    seen_rst: bool = False
    has_dns_query: bool = False
    has_dns_response: bool = False


class FlowEngine:
    """Streaming bidirectional flow reconstructor usable for both PCAP and live capture."""

    def __init__(
        self,
        idle_timeout_sec: float = 120.0,
        active_timeout_sec: float = 3600.0,
        max_packet_refs_per_flow: int = 200,
        manual_labels: dict[str, str] | None = None,
    ) -> None:
        self.idle_timeout_sec = idle_timeout_sec
        self.active_timeout_sec = active_timeout_sec
        self.max_packet_refs_per_flow = max(10, max_packet_refs_per_flow)
        self.manual_labels = dict(manual_labels or {})

        self._active: dict[tuple[str, tuple[str, int], tuple[str, int]], _FlowState] = {}
        self._session_counters: dict[tuple[str, tuple[str, int], tuple[str, int]], int] = {}
        self._completed: list[FlowRecord] = []

    def _append_state(self, state: _FlowState, label: str) -> None:
        if not state.record.state_progression or state.record.state_progression[-1] != label:
            state.record.state_progression.append(label)
        state.record.current_state = label

    def _finalize_state(self, state: _FlowState) -> FlowRecord:
        rec = state.record
        if rec.protocol == "TCP":
            if state.seen_rst:
                rec.terminated = True
                if not rec.termination_reason:
                    rec.termination_reason = "RST"
            elif state.fwd_fin and state.rev_fin:
                rec.terminated = True
                rec.termination_reason = "FIN_BOTH"
            elif state.fwd_fin or state.rev_fin:
                rec.terminated = False
                rec.termination_reason = "HALF_CLOSE"
            if state.seen_syn and rec.packets_rev == 0 and not state.seen_syn_ack:
                rec.unanswered_attempt = True
                rec.syn_only = (rec.tcp_flags_fwd & ~TCP_SYN) == 0
                if rec.current_state == "SYN_SENT":
                    self._append_state(state, "UNANSWERED_SYN")
            elif state.seen_syn and rec.packets_rev > 0 and state.seen_rst and not state.seen_established:
                rec.unanswered_attempt = True
        elif rec.protocol == "UDP":
            if state.has_dns_query and not state.has_dns_response:
                rec.unanswered_attempt = True
                self._append_state(state, "UNANSWERED_DNS")
            elif rec.packets_rev > 0:
                if rec.current_state != "BIDIRECTIONAL":
                    self._append_state(state, "BIDIRECTIONAL")
            else:
                if rec.current_state == "OBSERVED":
                    self._append_state(state, "ONE_WAY")
        else:
            if rec.packets_rev > 0 and rec.current_state == "OBSERVED":
                self._append_state(state, "BIDIRECTIONAL")
            elif rec.packets_rev == 0 and rec.current_state == "OBSERVED":
                self._append_state(state, "ONE_WAY")
        return rec

    def _start_new_state(
        self,
        key: tuple[str, tuple[str, int], tuple[str, int]],
        pkt: PacketRecord,
    ) -> _FlowState:
        session_idx = self._session_counters.get(key, 0)
        self._session_counters[key] = session_idx + 1
        l4_proto = key[0]
        rec = FlowRecord(
            flow_id=make_flow_id(key, session_idx),
            initiator_ip=pkt.src_ip,
            initiator_port=pkt.src_port,
            responder_ip=pkt.dst_ip,
            responder_port=pkt.dst_port,
            protocol=l4_proto,
            session_index=session_idx,
            first_seen=pkt.timestamp,
            last_seen=pkt.timestamp,
            initiator_label=self.manual_labels.get(pkt.src_ip),
            responder_label=self.manual_labels.get(pkt.dst_ip),
        )
        return _FlowState(record=rec)

    def _should_rollover(self, state: _FlowState, pkt: PacketRecord) -> bool:
        rec = state.record
        if pkt.timestamp - rec.last_seen > self.idle_timeout_sec:
            return True
        if pkt.timestamp - rec.first_seen > self.active_timeout_sec:
            return True
        if rec.protocol == "TCP":
            is_fresh_syn = bool(pkt.tcp_flags & TCP_SYN) and not bool(pkt.tcp_flags & TCP_ACK)
            if is_fresh_syn and (state.seen_rst or (state.fwd_fin and state.rev_fin)):
                return True
        return False

    def process_packet(self, pkt: PacketRecord) -> FlowRecord:
        """Ingest one normalized packet and return the updated FlowRecord."""
        l4_proto = (pkt.l4_protocol or pkt.protocol or "OTHER").upper()
        key = make_canonical_key(l4_proto, pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)

        state = self._active.get(key)
        if state is not None and self._should_rollover(state, pkt):
            self._completed.append(self._finalize_state(state))
            state = None

        if state is None:
            state = self._start_new_state(key, pkt)
            self._active[key] = state

        rec = state.record
        if pkt.timestamp < rec.first_seen:
            rec.first_seen = pkt.timestamp
        if pkt.timestamp > rec.last_seen:
            rec.last_seen = pkt.timestamp

        is_fwd = (pkt.src_ip == rec.initiator_ip and pkt.src_port == rec.initiator_port)
        if is_fwd:
            rec.packets_fwd += 1
            rec.bytes_fwd += pkt.wire_length
            rec.tcp_flags_fwd |= pkt.tcp_flags
        else:
            rec.packets_rev += 1
            rec.bytes_rev += pkt.wire_length
            rec.tcp_flags_rev |= pkt.tcp_flags

        if len(rec.packet_numbers) < self.max_packet_refs_per_flow:
            rec.packet_numbers.append(pkt.packet_number)
        else:
            rec.packet_refs_capped = True

        if pkt.app_protocol and pkt.app_protocol not in rec.app_protocols:
            rec.app_protocols.append(pkt.app_protocol)
        if pkt.dns_query and len(rec.dns_domains) < 50 and pkt.dns_query not in rec.dns_domains:
            rec.dns_domains.append(pkt.dns_query)
        if pkt.dns_query is not None:
            if pkt.dns_is_response:
                state.has_dns_response = True
            else:
                state.has_dns_query = True

        if l4_proto == "TCP":
            self._update_tcp_state(state, pkt.tcp_flags, is_fwd)
        elif rec.total_packets == 1:
            self._append_state(state, "OBSERVED")
        elif rec.packets_rev > 0 and rec.current_state in ("OBSERVED", "ONE_WAY"):
            self._append_state(state, "BIDIRECTIONAL")

        return rec

    def _update_tcp_state(self, state: _FlowState, flags: int, is_fwd: bool) -> None:
        syn = bool(flags & TCP_SYN)
        ack = bool(flags & TCP_ACK)
        fin = bool(flags & TCP_FIN)
        rst = bool(flags & TCP_RST)
        psh = bool(flags & TCP_PSH)

        if rst:
            state.seen_rst = True
            self._append_state(state, "RESET")
            state.record.terminated = True
            state.record.termination_reason = "RST"
            return

        if syn and not ack:
            state.seen_syn = True
            if not state.seen_established:
                self._append_state(state, "SYN_SENT")
        elif syn and ack:
            state.seen_syn_ack = True
            self._append_state(state, "SYN_ACK")
        elif ack and state.seen_syn and state.seen_syn_ack and not state.seen_established:
            state.seen_established = True
            self._append_state(state, "ESTABLISHED")
        elif not state.seen_syn and not state.seen_syn_ack and not state.seen_established:
            self._append_state(state, "MID_STREAM")

        if psh and (state.seen_established or state.record.current_state == "MID_STREAM"):
            self._append_state(state, "DATA")

        if fin:
            if is_fwd:
                state.fwd_fin = True
            else:
                state.rev_fin = True
            if state.fwd_fin and state.rev_fin:
                self._append_state(state, "CLOSED_FIN")
                state.record.terminated = True
                state.record.termination_reason = "FIN_BOTH"
            else:
                self._append_state(state, "FIN_WAIT")

    def finalize(self) -> list[FlowRecord]:
        """Finalize all active flows and return deterministic sorted list."""
        for state in self._active.values():
            self._completed.append(self._finalize_state(state))
        self._active.clear()
        self._completed.sort(key=lambda f: (f.first_seen, f.flow_id))
        return list(self._completed)
