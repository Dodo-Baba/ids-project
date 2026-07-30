from scapy.all import IP, TCP, UDP

from ids.sniffer import Sniffer


def make_sniffer():
    ready = []
    sniffer = Sniffer(interface="lo", on_flow_ready=lambda key, flow: ready.append((key, flow)))
    return sniffer, ready


def tcp_packet(src, dst, sport, dport, flags, t):
    pkt = IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    pkt.time = t
    return pkt


def udp_packet(src, dst, sport, dport, t):
    pkt = IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
    pkt.time = t
    return pkt


def test_packets_in_same_direction_join_one_flow():
    sniffer, _ = make_sniffer()
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "S", 0.0))
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "A", 0.1))

    assert len(sniffer._flows) == 1
    flow = next(iter(sniffer._flows.values()))
    assert flow.syn_count == 1
    assert flow.ack_count == 1
    assert len(flow.fwd_sizes) == 2


def test_reply_packet_recognized_as_same_flow_reverse_direction():
    sniffer, _ = make_sniffer()
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "S", 0.0))
    sniffer._handle_packet(tcp_packet("10.0.0.2", "10.0.0.1", 80, 5000, "SA", 0.1))

    assert len(sniffer._flows) == 1
    flow = next(iter(sniffer._flows.values()))
    assert len(flow.fwd_sizes) == 1
    assert len(flow.bwd_sizes) == 1


def test_fin_marks_flow_closed_and_ready_for_next_sweep():
    sniffer, ready = make_sniffer()
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "S", 0.0))
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "FA", 0.2))

    sniffer._emit_ready_flows(now=0.3)

    assert len(ready) == 1
    assert len(sniffer._flows) == 0


def test_idle_flow_emitted_after_timeout_even_without_fin():
    sniffer, ready = make_sniffer()
    sniffer._handle_packet(tcp_packet("10.0.0.1", "10.0.0.2", 5000, 80, "S", 0.0))

    sniffer._emit_ready_flows(now=10.0)  # well under FLOW_TIMEOUT_SECONDS
    assert ready == []
    assert len(sniffer._flows) == 1

    sniffer._emit_ready_flows(now=100.0)  # past FLOW_TIMEOUT_SECONDS
    assert len(ready) == 1
    assert len(sniffer._flows) == 0


def test_udp_packets_are_tracked():
    sniffer, _ = make_sniffer()
    sniffer._handle_packet(udp_packet("10.0.0.1", "10.0.0.2", 5000, 53, 0.0))

    assert len(sniffer._flows) == 1


def test_non_tcp_udp_packets_are_ignored():
    sniffer, _ = make_sniffer()
    sniffer._handle_packet(IP(src="10.0.0.1", dst="10.0.0.2"))  # bare IP, no TCP/UDP layer

    assert len(sniffer._flows) == 0
