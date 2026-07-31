"""Entrypoint wiring sniffer -> detector -> mitigator into a running service.

Captures on INTERFACE (default eth0 -- the container's own interface, which
in the Docker testbed is the victim's real interface via network_mode:
service:victim), scores every completed flow, and auto-blocks + logs any
flow the model flags as an attack. Also blocks on the sniffer's separate
cross-flow port-scan heuristic (see ids/sniffer.py), since a scan isn't
always visible in any single flow's ML-scored shape.

Usage:
    python -m ids.run
"""

from __future__ import annotations

import logging
import os

from ids.detector import Detector
from ids.mitigator import Mitigator
from ids.sniffer import Sniffer

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("ids")

INTERFACE = os.environ.get("IDS_INTERFACE", "eth0")


def main() -> None:
    detector = Detector()
    mitigator = Mitigator()

    def on_flow_ready(flow_key, flow) -> None:
        result = detector.score(flow_key, flow)
        f = result.features
        feature_summary = (
            f"dur={f['flow_duration']:.1f} "
            f"fwd_pkts={f['total_fwd_packets']:.0f} bwd_pkts={f['total_bwd_packets']:.0f} "
            f"syn={f['syn_flag_count']:.0f} ack={f['ack_flag_count']:.0f} "
            f"rst={f['rst_flag_count']:.0f} fin={f['fin_flag_count']:.0f} "
            f"pkt_rate={f['flow_packets_per_sec']:.1f}"
        )
        if result.is_attack:
            record_id = mitigator.block(result)
            logger.warning(
                "BLOCKED (model) %s -> %s (confidence=%.4f, record_id=%s) [%s]",
                flow_key.src_ip,
                flow_key.dst_ip,
                result.confidence,
                record_id,
                feature_summary,
            )
        else:
            logger.info(
                "benign %s -> %s (confidence=%.4f) [%s]",
                flow_key.src_ip,
                flow_key.dst_ip,
                result.confidence,
                feature_summary,
            )

    def on_scan_detected(src_ip: str, distinct_port_count: int) -> None:
        record_id = mitigator.block_for_scan(src_ip, distinct_port_count)
        logger.warning(
            "BLOCKED (port-scan heuristic) %s contacted %d distinct ports (record_id=%s)",
            src_ip,
            distinct_port_count,
            record_id,
        )

    logger.info("Starting IDS on interface=%s", INTERFACE)
    sniffer = Sniffer(
        interface=INTERFACE, on_flow_ready=on_flow_ready, on_scan_detected=on_scan_detected
    )
    sniffer.start()


if __name__ == "__main__":
    main()
