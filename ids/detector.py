"""Scores completed flows against the trained winning model.

Loads the exported classical model (xgboost_weighted.joblib by default --
the winner from research/train_classical.py's comparison) once at startup,
and scores each completed flow's feature vector. The result carries enough
context (feature values, confidence, timestamp) for mitigator.py to log a
review record alongside the auto-block decision.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

# joblib.load below only ever loads models this same pipeline trained and
# saved locally (research/models/), never anything from an external or
# untrusted source.
import joblib

from ids.features import FEATURE_NAMES, FlowAccumulator, FlowKey

MODELS_DIR = Path(__file__).resolve().parent.parent / "research" / "models"
DEFAULT_MODEL_PATH = MODELS_DIR / "xgboost_weighted.joblib"
DECISION_THRESHOLD = 0.5


@dataclass
class DetectionResult:
    flow_key: FlowKey
    is_attack: bool
    confidence: float
    features: dict[str, float]
    timestamp: float = field(default_factory=time.time)


class Detector:
    def __init__(
        self,
        model_path: Path = DEFAULT_MODEL_PATH,
        threshold: float = DECISION_THRESHOLD,
        model=None,
    ):
        if model is not None:
            self.model = model
        else:
            # Defense in depth: even though model_path is never attacker- or
            # user-controlled today (it's a hardcoded constant), require any
            # path passed here to still resolve inside research/models/, so
            # a future change that lets this come from config/input doesn't
            # silently turn joblib.load into an arbitrary-file loader.
            resolved = Path(model_path).resolve()
            if MODELS_DIR not in resolved.parents:
                raise ValueError(f"model_path must be inside {MODELS_DIR}, got {resolved}")
            self.model = joblib.load(resolved)
        self.threshold = threshold

    def score(self, flow_key: FlowKey, flow: FlowAccumulator) -> DetectionResult:
        vector = flow.to_vector()
        confidence = float(self.model.predict_proba(vector.reshape(1, -1))[0, 1])
        features = dict(zip(FEATURE_NAMES, (float(v) for v in vector)))
        return DetectionResult(
            flow_key=flow_key,
            is_attack=confidence >= self.threshold,
            confidence=confidence,
            features=features,
        )
