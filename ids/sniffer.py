"""Live packet capture and flow aggregation.

Captures packets on a network interface (promiscuous mode, via Scapy),
groups them into flows keyed by the 5-tuple (src_ip, dst_ip, src_port,
dst_port, protocol), and calls on_flow_ready(key, flow) whenever a flow
closes (TCP FIN/RST) or goes idle past FLOW_TIMEOUT_SECONDS -- checked by a
periodic background sweep, since attacks like SYN floods and port scans
never send a polite FIN/RST.

Only TCP and UDP are tracked: ICMP and other protocols have no port concept
and aren't part of the CICIDS feature set this project trains on.

Also tracks a per-source-IP, rolling-window count of distinct destination
ports contacted (on_scan_detected). This exists because a port scan isn't
necessarily visible in any *single* flow's shape -- if the scanning tool
completes a full, graceful connection per port (rather than an abrupt
half-open probe), each individual flow can look statistically identical to
ordinary short-lived traffic. What actually marks it as a scan is that one
source touched many distinct ports in a short window; no single flow's
classifier can see that on its own, so it's tracked here instead.

Requires CAP_NET_RAW/CAP_NET_ADMIN (or root) to actually capture packets.
"""

from __future__ import annotations

import threading
import time
from typing import Callable

from scapy.all import IP, TCP, UDP, sniff

from ids.features import FlowAccumulator, FlowKey

FLOW_TIMEOUT_SECONDS = 30.0
SWEEP_INTERVAL_SECONDS = 5.0

SCAN_WINDOW_SECONDS = 5.0
SCAN_PORT_THRESHOLD = 20

TCP_PROTO = 6
UDP_PROTO = 17

OnFlowReady = Callable[[FlowKey, FlowAccumulator], None]
OnScanDetected = Callable[[str, int], None]


class Sniffer:
    def __init__(
        self,
        interface: str,
        on_flow_ready: OnFlowReady,
        on_scan_detected: OnScanDetected | None = None,
    ):
        self.interface = interface
        self.on_flow_ready = on_flow_ready
        self.on_scan_detected = on_scan_detected
        self._flows: dict[tuple, FlowAccumulator] = {}
        self._closed: set[tuple] = set()
        self._port_activity: dict[str, list[tuple[float, int]]] = {}
        self._flagged_scanners: set[str] = set()
        self._lock = threading.Lock()
        self._stop_event = threading.Event()

    def start(self) -> None:
        """Blocks the calling thread, capturing until stop() is called."""
        sweep_thread = threading.Thread(target=self._sweep_loop, daemon=True)
        sweep_thread.start()
        sniff(
            iface=self.interface,
            prn=self._handle_packet,
            store=False,
            stop_filter=lambda _: self._stop_event.is_set(),
        )

    def stop(self) -> None:
        self._stop_event.set()

    def _handle_packet(self, pkt) -> None:
        if IP not in pkt:
            return

        ip_layer = pkt[IP]
        if TCP in pkt:
            proto = TCP_PROTO
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            tcp_flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            proto = UDP_PROTO
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
            tcp_flags = ""
        else:
            return

        forward_key = (ip_layer.src, ip_layer.dst, sport, dport, proto)
        reverse_key = (ip_layer.dst, ip_layer.src, dport, sport, proto)
        timestamp = float(pkt.time)
        size = len(pkt)

        scan_alert: tuple[str, int] | None = None

        with self._lock:
            if forward_key in self._flows:
                key, is_forward = forward_key, True
            elif reverse_key in self._flows:
                key, is_forward = reverse_key, False
            else:
                key, is_forward = forward_key, True
                self._flows[key] = FlowAccumulator(key=FlowKey(*key), start_time=timestamp)
                scan_alert = self._record_new_flow_for_scan_detection(
                    ip_layer.src, dport, timestamp
                )

            self._flows[key].add_packet(timestamp, size, is_forward, tcp_flags)

            if "F" in tcp_flags or "R" in tcp_flags:
                self._closed.add(key)

        if scan_alert is not None and self.on_scan_detected is not None:
            self.on_scan_detected(*scan_alert)

    def _record_new_flow_for_scan_detection(
        self, src_ip: str, dst_port: int, timestamp: float
    ) -> tuple[str, int] | None:
        """Must be called with self._lock held. Returns (src_ip, distinct_port_count)
        the first time src_ip crosses SCAN_PORT_THRESHOLD within the rolling
        window, or None otherwise (including if already flagged, so a single
        ongoing scan only triggers one callback)."""
        history = self._port_activity.setdefault(src_ip, [])
        history.append((timestamp, dst_port))
        cutoff = timestamp - SCAN_WINDOW_SECONDS
        history[:] = [(t, p) for t, p in history if t >= cutoff]

        if src_ip in self._flagged_scanners:
            return None

        distinct_ports = {p for _, p in history}
        if len(distinct_ports) >= SCAN_PORT_THRESHOLD:
            self._flagged_scanners.add(src_ip)
            return src_ip, len(distinct_ports)
        return None

    def _sweep_loop(self) -> None:
        while not self._stop_event.is_set():
            time.sleep(SWEEP_INTERVAL_SECONDS)
            self._emit_ready_flows(now=time.time())

    def _emit_ready_flows(self, now: float) -> list[tuple[FlowKey, FlowAccumulator]]:
        ready = []
        with self._lock:
            for key, flow in list(self._flows.items()):
                idle = now - flow.last_time
                if key in self._closed or idle > FLOW_TIMEOUT_SECONDS:
                    ready.append((FlowKey(*key), flow))
                    del self._flows[key]
                    self._closed.discard(key)

        for flow_key, flow in ready:
            self.on_flow_ready(flow_key, flow)
        return ready
