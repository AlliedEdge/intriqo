"""Shared native F1-no-IAT projection for research and advisory inference."""

import math

from .flow_features import FlowFeatureRecord


def project_no_iat(
    record: FlowFeatureRecord,
) -> tuple[tuple[float, ...], tuple[float, ...]]:
    """Use validated v1 measurements; never synthesize an IAT scalar."""
    m = record.features
    n, b = m.packet_count, m.byte_count
    if n < 1 or n > 1 << 53 or b > 1 << 53 or b == 0:
        raise ValueError("native count outside research projection range")
    fwd_mean = m.fwd_byte_count / m.fwd_packet_count if m.fwd_packet_count else 0.0
    rev_mean = m.rev_byte_count / m.rev_packet_count if m.rev_packet_count else 0.0
    f0 = (
        m.duration_seconds,
        float(n),
        m.packets_per_second,
        min(m.fwd_packet_count, m.rev_packet_count) / n,
        m.bytes_per_packet,
        abs(m.fwd_byte_count - m.rev_byte_count) / b,
        m.syn_count / n,
        m.fin_count / n,
    )
    extra = (
        float(b),
        m.bytes_per_second,
        min(fwd_mean, rev_mean),
        max(fwd_mean, rev_mean),
        m.rst_count / n,
        m.initial_syn_count / n,
        m.syn_ack_count / n,
        m.ack_count / n,
        float(m.tcp_handshake_started),
        float(m.tcp_syn_ack_seen),
        float(m.tcp_handshake_completed),
    )
    f1 = (*f0, *extra)
    if (
        len(f0) != 8
        or len(f1) != 19
        or not all(math.isfinite(x) and x >= 0 for x in f1)
    ):
        raise ValueError("invalid no-IAT projection")
    if not 0 <= f1[10] <= f1[11] <= 65535:
        raise ValueError("directional mean outside IPv4 range")
    return f0, f1
