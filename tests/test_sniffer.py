from scapy.all import IP, TCP, UDP

from ids.sniffer import SCAN_PORT_THRESHOLD, SCAN_WINDOW_SECONDS, Sniffer


def make_sniffer():
    ready = []
    scans = []
    sniffer = Sniffer(
        interface="lo",
        on_flow_ready=lambda key, flow: ready.append((key, flow)),
        on_scan_detected=lambda src_ip, count: scans.append((src_ip, count)),
    )
    return sniffer, ready, scans


def tcp_packet(src, dst, sport, dport, flags, t):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    pkt.time = t
    return pkt


def udp_packet(src, dst, sport, dport, t):
    pkt = IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
    pkt.time = t
    return pkt


def test_packets_in_same_direction_join_one_flow():
    sniffer, _, _ = make_sniffer()
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "S", 0.0))
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "A", 0.1))

    assert len(sniffer._flows) == 1
    flow = next(iter(sniffer._flows.values()))
    assert flow.syn_count == 1
    assert flow.ack_count == 1
    assert len(flow.fwd_sizes) == 2


def test_reply_packet_recognized_as_same_flow_reverse_direction():
    sniffer, _, _ = make_sniffer()
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "S", 0.0))
    sniffer._handle_packet(tcp_packet("10.0.0.2", "10.0.0.1", 80, 5000, "SA", 0.1))

    assert len(sniffer._flows) == 1
    flow = next(iter(sniffer._flows.values()))
    assert len(flow.fwd_sizes) == 1
    assert len(flow.bwd_sizes) == 1


def test_fin_marks_flow_closed_and_ready_for_next_sweep():
    sniffer, ready, _ = make_sniffer()
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "S", 0.0))
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "FA", 0.2))

    sniffer._emit_ready_flows(now=0.3)

    assert len(ready) == 1
    assert len(sniffer._flows) == 0


def test_idle_flow_emitted_after_timeout_even_without_fin():
    sniffer, ready, _ = make_sniffer()
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "S", 0.0))

    sniffer._emit_ready_flows(now=10.0)  # well under FLOW_TIMEOUT_SECONDS
    assert ready == []
    assert len(sniffer._flows) == 1

    sniffer._emit_ready_flows(now=100.0)  # past FLOW_TIMEOUT_SECONDS
    assert len(ready) == 1
    assert len(sniffer._flows) == 0


def test_udp_packets_are_tracked():
    sniffer, _, _ = make_sniffer()
    sniffer._handle_packet(udp_packet("10.0.0.1", "10.0.0.2", 5000, 53, 0.0))

    assert len(sniffer._flows) == 1


def test_non_tcp_udp_packets_are_ignored():
    sniffer, _, _ = make_sniffer()
    sniffer._handle_packet(IP(src="10.0.0.1", dst="10.0.0.2"))  # bare IP, no TCP/UDP layer

    assert len(sniffer._flows) == 0


def test_port_scan_detected_when_threshold_of_distinct_ports_crossed():
    sniffer, _, scans = make_sniffer()

    for port in range(SCAN_PORT_THRESHOLD):
        sniffer._handle_packet(tcp_packet("10.0.0.9", "10.0.0.2", 5000, port, "S", port * 0.001))

    assert scans == [("10.0.0.9", SCAN_PORT_THRESHOLD)]


def test_below_threshold_distinct_ports_does_not_trigger_scan_alert():
    sniffer, _, scans = make_sniffer()

    for port in range(SCAN_PORT_THRESHOLD - 1):
        sniffer._handle_packet(tcp_packet("10.0.0.9", "10.0.0.2", 5000, port, "S", port * 0.001))

    assert scans == []


def test_repeated_packets_to_the_same_port_do_not_count_as_new_distinct_ports():
    sniffer, _, scans = make_sniffer()

    # Same single port hit many times -- should never look like a scan.
    for i in range(SCAN_PORT_THRESHOLD + 10):
        sniffer._handle_packet(tcp_packet("10.0.0.9", "10.0.0.2", 5000, 80, "S", i * 0.001))
        sniffer._handle_packet(tcp_packet("10.0.0.2", "10.0.0.9", 80, 5000, "SA", i * 0.001 + 0.0005))

    assert scans == []


def test_scan_alert_fires_only_once_per_scanner():
    sniffer, _, scans = make_sniffer()

    for port in range(SCAN_PORT_THRESHOLD + 20):
        sniffer._handle_packet(tcp_packet("10.0.0.9", "10.0.0.2", 5000, port, "S", port * 0.001))

    assert len(scans) == 1


def test_ports_outside_the_rolling_window_do_not_count():
    sniffer, _, scans = make_sniffer()

    # Half the ports far in the past, half now -- neither batch alone
    # reaches the threshold within any single SCAN_WINDOW_SECONDS window.
    half = SCAN_PORT_THRESHOLD // 2
    for port in range(half):
        sniffer._handle_packet(tcp_packet("10.0.0.9", "10.0.0.2", 5000, port, "S", 0.0))

    later = SCAN_WINDOW_SECONDS + 100.0
    for port in range(half, SCAN_PORT_THRESHOLD):
        sniffer._handle_packet(tcp_packet("10.0.0.9", "10.0.0.2", 5000, port, "S", later))

    assert scans == []
