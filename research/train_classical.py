"""Train and compare classical ML models on the CICIDS2017 flow features.

Loads the parquet files produced by eda_and_preprocessing.ipynb, trains
Random Forest, XGBoost, and SVM twice each (once with class weighting on the
unbalanced training set, once on the SMOTE-balanced set) plus an Isolation
Forest anomaly detector (trained on benign traffic only), evaluates every
variant on the same untouched test set, and saves each model to
research/models/.

SVM uses the pre-scaled train_scaled_for_svm.parquet / train_smote_scaled_for_svm.parquet
files and their matching saved StandardScalers (svm_scaler_weighted.joblib /
svm_scaler_smote.joblib) -- SVM is distance-based and features here differ by
orders of magnitude in scale, unlike the tree models which don't need scaling.

Memory-conscious by design: features are stored as float32, tree ensembles
use a bounded number of worker processes and a reduced training subsample
(RF/XGBoost don't need all 1.6-2.66M rows to learn 20 tabular features well),
and each model is evaluated, saved, and freed before the next one is trained
-- earlier versions of this script held all 7 fitted models in memory at
once, which was enough to exhaust 16GB of RAM.

Usage:
    python -m research.train_classical                       # train everything
    python -m research.train_classical --only svm_weighted svm_smote
"""

from __future__ import annotations

# joblib.dump/load below only ever touch files this same pipeline produced
# locally (models/scalers under research/), never anything from an external
# or untrusted source.
import argparse
import gc
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.svm import SVC
from xgboost import XGBClassifier

from ids.features import FEATURE_NAMES

PROCESSED_DIR = Path(__file__).resolve().parent / "data" / "processed"
MODELS_DIR = Path(__file__).resolve().parent / "models"

N_JOBS = 4
TREE_SUBSAMPLE_SIZE = 400_000
SVM_SUBSAMPLE_SIZE = 50_000

ALL_VARIANT_NAMES = [
    "random_forest_weighted",
    "random_forest_smote",
    "xgboost_weighted",
    "xgboost_smote",
    "svm_weighted",
    "svm_smote",
    "isolation_forest",
]


def load_split(name: str) -> tuple[pd.DataFrame, pd.Series]:
    df = pd.read_parquet(PROCESSED_DIR / f"{name}.parquet")
    X = df[list(FEATURE_NAMES)].astype("float32")
    y = df["label"].astype("int8")
    return X, y


def stratified_subsample(X: pd.DataFrame, y: pd.Series, n: int, random_state: int = 42):
    if n >= len(X):
        return X, y
    X_sub, _, y_sub, _ = train_test_split(
        X, y, train_size=n, stratify=y, random_state=random_state
    )
    return X_sub, y_sub


def evaluate(y_true, y_pred, y_score) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "roc_auc": roc_auc_score(y_true, y_score),
        "false_positive_rate": fp / (fp + tn),
    }


def train_random_forest(X_train, y_train, *, balanced: bool) -> RandomForestClassifier:
    X_sub, y_sub = stratified_subsample(X_train, y_train, TREE_SUBSAMPLE_SIZE)
    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=15,
        n_jobs=N_JOBS,
        random_state=42,
        class_weight="balanced" if balanced else None,
    )
    model.fit(X_sub, y_sub)
    return model


def train_xgboost(X_train, y_train, *, balanced: bool) -> XGBClassifier:
    X_sub, y_sub = stratified_subsample(X_train, y_train, TREE_SUBSAMPLE_SIZE)
    scale_pos_weight = 1.0
    if balanced:
        scale_pos_weight = (y_sub == 0).sum() / (y_sub == 1).sum()
    model = XGBClassifier(
        n_estimators=150,
        max_depth=8,
        n_jobs=N_JOBS,
        random_state=42,
        eval_metric="logloss",
        scale_pos_weight=scale_pos_weight,
    )
    model.fit(X_sub, y_sub)
    return model


def train_svm(X_train_scaled, y_train, *, balanced: bool) -> SVC:
    X_sub, y_sub = stratified_subsample(X_train_scaled, y_train, SVM_SUBSAMPLE_SIZE)
    model = SVC(
        kernel="rbf",
        probability=True,
        class_weight="balanced" if balanced else None,
        random_state=42,
    )
    model.fit(X_sub, y_sub)
    return model


def train_isolation_forest(X_train_benign_only) -> IsolationForest:
    X_sub, _ = stratified_subsample(
        X_train_benign_only, pd.Series(0, index=X_train_benign_only.index), TREE_SUBSAMPLE_SIZE
    )
    model = IsolationForest(n_estimators=150, n_jobs=N_JOBS, random_state=42)
    model.fit(X_sub)
    return model


def evaluate_isolation_forest(model: IsolationForest, X_test, y_test) -> dict:
    # IsolationForest.predict() returns 1 (normal) / -1 (anomaly); map -1 -> attack (1).
    raw_pred = model.predict(X_test)
    y_pred = (raw_pred == -1).astype(int)
    # decision_function is higher for "more normal" points; negate so higher
    # score means "more anomalous", matching the other models' score direction.
    y_score = -model.decision_function(X_test)
    return evaluate(y_test, y_pred, y_score)


def run_variant(name, model, X_test, results) -> None:
    if isinstance(model, IsolationForest):
        results[name] = evaluate_isolation_forest(model, X_test, results["_y_test"])
    else:
        y_test = results["_y_test"]
        results[name] = evaluate(y_test, model.predict(X_test), model.predict_proba(X_test)[:, 1])
    joblib.dump(model, MODELS_DIR / f"{name}.joblib")
    del model
    gc.collect()
    print(f"  done -> f1={results[name]['f1']:.4f}  fpr={results[name]['false_positive_rate']:.4f}")


def load_existing_comparison() -> pd.DataFrame:
    path = MODELS_DIR / "classical_comparison.csv"
    if path.exists():
        return pd.read_csv(path, index_col=0)
    return pd.DataFrame()


def main(only: list[str] | None = None) -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    selected = set(only) if only else set(ALL_VARIANT_NAMES)

    results: dict[str, dict] = {}
    X_test, y_test = load_split("test")
    results["_y_test"] = y_test  # stashed for run_variant(); stripped out before saving

    if {"random_forest_weighted", "xgboost_weighted", "svm_weighted", "isolation_forest"} & selected:
        X_train, y_train = load_split("train")
    if {"random_forest_smote", "xgboost_smote", "svm_smote"} & selected:
        X_train_smote, y_train_smote = load_split("train_smote")

    if "random_forest_weighted" in selected:
        print("Training random_forest_weighted...")
        run_variant("random_forest_weighted", train_random_forest(X_train, y_train, balanced=True), X_test, results)

    if "random_forest_smote" in selected:
        print("Training random_forest_smote...")
        run_variant("random_forest_smote", train_random_forest(X_train_smote, y_train_smote, balanced=False), X_test, results)

    if "xgboost_weighted" in selected:
        print("Training xgboost_weighted...")
        run_variant("xgboost_weighted", train_xgboost(X_train, y_train, balanced=True), X_test, results)

    if "xgboost_smote" in selected:
        print("Training xgboost_smote...")
        run_variant("xgboost_smote", train_xgboost(X_train_smote, y_train_smote, balanced=False), X_test, results)

    if "svm_weighted" in selected:
        print("Training svm_weighted (scaled)...")
        X_train_svm_w, y_train_svm_w = load_split("train_scaled_for_svm")
        scaler_weighted = joblib.load(PROCESSED_DIR / "svm_scaler_weighted.joblib")
        X_test_scaled_w = pd.DataFrame(scaler_weighted.transform(X_test), columns=list(FEATURE_NAMES))
        run_variant("svm_weighted", train_svm(X_train_svm_w, y_train_svm_w, balanced=True), X_test_scaled_w, results)

    if "svm_smote" in selected:
        print("Training svm_smote (scaled)...")
        X_train_svm_s, y_train_svm_s = load_split("train_smote_scaled_for_svm")
        scaler_smote = joblib.load(PROCESSED_DIR / "svm_scaler_smote.joblib")
        X_test_scaled_s = pd.DataFrame(scaler_smote.transform(X_test), columns=list(FEATURE_NAMES))
        run_variant("svm_smote", train_svm(X_train_svm_s, y_train_svm_s, balanced=False), X_test_scaled_s, results)

    if "isolation_forest" in selected:
        print("Training isolation_forest...")
        benign_only = X_train[y_train == 0]
        run_variant("isolation_forest", train_isolation_forest(benign_only), X_test, results)

    del results["_y_test"]

    comparison = load_existing_comparison()
    for name, metrics in results.items():
        for metric, value in metrics.items():
            comparison.loc[name, metric] = value
    comparison = comparison.sort_values("f1", ascending=False)
    comparison.to_csv(MODELS_DIR / "classical_comparison.csv")

    print("\n=== Model comparison (sorted by F1) ===")
    print(comparison.to_string(float_format=lambda x: f"{x:.4f}"))
    print(f"\nBest model by F1: {comparison.index[0]}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", nargs="+", choices=ALL_VARIANT_NAMES, default=None)
    args = parser.parse_args()
    main(only=args.only)
