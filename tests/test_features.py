import numpy as np
import pytest

from ids.features import (
    CICIDS_COLUMN_MAP,
    FEATURE_NAMES,
    FlowAccumulator,
    FlowKey,
    extract_from_cicids_row,
)


def make_flow(start_time: float = 0.0) -> FlowAccumulator:
    return FlowAccumulator(
        key=FlowKey("10.0.0.1", "10.0.0.2", 5555, 80, 6),
        start_time=start_time,
    )


def test_vector_shape_and_order_matches_feature_names():
    flow = make_flow()
    flow.add_packet(timestamp=0.0, size=100, is_forward=True, tcp_flags="S")
    flow.add_packet(timestamp=0.1, size=60, is_forward=False, tcp_flags="SA")

    vector = flow.to_vector()

    assert vector.shape == (len(FEATURE_NAMES),)
    assert vector.dtype == np.float64


def test_packet_counts_and_bytes_split_by_direction():
    flow = make_flow()
    flow.add_packet(timestamp=0.0, size=100, is_forward=True)
    flow.add_packet(timestamp=0.1, size=200, is_forward=True)
    flow.add_packet(timestamp=0.2, size=50, is_forward=False)

    vector = flow.to_vector()
    as_dict = dict(zip(FEATURE_NAMES, vector))

    assert as_dict["total_fwd_packets"] == 2
    assert as_dict["total_bwd_packets"] == 1
    assert as_dict["total_fwd_bytes"] == 300
    assert as_dict["total_bwd_bytes"] == 50
    assert as_dict["fwd_packet_length_mean"] == 150
    assert as_dict["bwd_packet_length_mean"] == 50
    assert as_dict["down_up_ratio"] == pytest.approx(0.5)
    assert as_dict["avg_packet_size"] == pytest.approx(350 / 3)


def test_flag_counts():
    flow = make_flow()
    flow.add_packet(timestamp=0.0, size=40, is_forward=True, tcp_flags="S")
    flow.add_packet(timestamp=0.1, size=40, is_forward=False, tcp_flags="SA")
    flow.add_packet(timestamp=0.2, size=40, is_forward=True, tcp_flags="A")
    flow.add_packet(timestamp=0.3, size=40, is_forward=True, tcp_flags="FA")
    flow.add_packet(timestamp=0.4, size=40, is_forward=False, tcp_flags="R")

    as_dict = dict(zip(FEATURE_NAMES, flow.to_vector()))

    assert as_dict["syn_flag_count"] == 2
    assert as_dict["ack_flag_count"] == 3
    assert as_dict["fin_flag_count"] == 1
    assert as_dict["rst_flag_count"] == 1


def test_empty_direction_does_not_divide_by_zero():
    flow = make_flow()
    flow.add_packet(timestamp=0.0, size=100, is_forward=True)

    as_dict = dict(zip(FEATURE_NAMES, flow.to_vector()))

    assert as_dict["bwd_packet_length_mean"] == 0.0
    assert as_dict["down_up_ratio"] == 0.0


def test_extract_from_cicids_row_uses_column_map():
    row = {CICIDS_COLUMN_MAP[name]: i for i, name in enumerate(FEATURE_NAMES)}

    vector = extract_from_cicids_row(row)

    expected = np.arange(len(FEATURE_NAMES), dtype=np.float64)
    np.testing.assert_array_equal(vector, expected)


def test_all_feature_names_have_a_cicids_column_mapping():
    assert set(FEATURE_NAMES) == set(CICIDS_COLUMN_MAP.keys())
