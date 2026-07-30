import numpy as np

from ids.detector import Detector
from ids.features import FEATURE_NAMES, FlowAccumulator, FlowKey


class StubModel:
    """Fake model with a fixed confidence, so tests don't depend on the real
    (large, trained) xgboost_weighted.joblib file on disk."""

    def __init__(self, confidence: float):
        self.confidence = confidence

    def predict_proba(self, X):
        return np.array([[1 - self.confidence, self.confidence]])


def make_flow() -> tuple[FlowKey, FlowAccumulator]:
    key = FlowKey("10.0.0.1", "10.0.0.2", 5000, 80, 6)
    flow = FlowAccumulator(key=key, start_time=0.0)
    flow.add_packet(timestamp=0.0, size=100, is_forward=True, tcp_flags="S")
    return key, flow


def test_confidence_above_threshold_is_flagged_attack():
    detector = Detector(model=StubModel(confidence=0.9))
    key, flow = make_flow()

    result = detector.score(key, flow)

    assert result.is_attack is True
    assert result.confidence == 0.9


def test_confidence_below_threshold_is_not_flagged():
    detector = Detector(model=StubModel(confidence=0.2))
    key, flow = make_flow()

    result = detector.score(key, flow)

    assert result.is_attack is False


def test_confidence_exactly_at_threshold_is_flagged():
    detector = Detector(model=StubModel(confidence=0.5))
    key, flow = make_flow()

    result = detector.score(key, flow)

    assert result.is_attack is True


def test_result_carries_flow_key_and_feature_values():
    detector = Detector(model=StubModel(confidence=0.5))
    key, flow = make_flow()

    result = detector.score(key, flow)

    assert result.flow_key == key
    assert set(result.features.keys()) == set(FEATURE_NAMES)
    assert result.features["total_fwd_packets"] == 1.0


def test_custom_threshold_is_respected():
    detector = Detector(model=StubModel(confidence=0.6), threshold=0.8)
    key, flow = make_flow()

    result = detector.score(key, flow)

    assert result.is_attack is False
