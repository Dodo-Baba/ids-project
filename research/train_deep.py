"""Train and compare deep learning models on the CICIDS2017 flow features.

Trains a feed-forward NN classifier (weighted vs. SMOTE, same comparison as
the classical models) and an Autoencoder anomaly detector (trained on benign
traffic only, same principle as Isolation Forest), evaluates both on the
same test set used by train_classical.py, appends the results to the shared
comparison table (research/models/classical_comparison.csv), and saves each
model under research/models/.

Both models are gradient-based and therefore scale-sensitive, like SVM --
they reuse the scaled parquet files and StandardScalers produced by
eda_and_preprocessing.ipynb rather than raw unscaled features.

Usage:
    python -m research.train_deep
"""

from __future__ import annotations

# joblib.dump/load below only ever touch files this same pipeline produced
# locally (models/scalers under research/), never anything from an external
# or untrusted source.
import gc
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import tensorflow as tf
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from ids.features import FEATURE_NAMES

PROCESSED_DIR = Path(__file__).resolve().parent / "data" / "processed"
MODELS_DIR = Path(__file__).resolve().parent / "models"

EPOCHS = 15
BATCH_SIZE = 2048


def load_split(name: str) -> tuple[pd.DataFrame, pd.Series | None]:
    df = pd.read_parquet(PROCESSED_DIR / f"{name}.parquet")
    X = df[list(FEATURE_NAMES)].astype("float32")
    y = df["label"].astype("int8") if "label" in df.columns else None
    return X, y


def evaluate(y_true, y_pred, y_score) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "roc_auc": roc_auc_score(y_true, y_score),
        "false_positive_rate": fp / (fp + tn),
    }


def build_ffnn(input_dim: int) -> tf.keras.Model:
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(input_dim,)),
        tf.keras.layers.Dense(64, activation="relu"),
        tf.keras.layers.Dense(32, activation="relu"),
        tf.keras.layers.Dense(1, activation="sigmoid"),
    ])
    model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
    return model


def train_ffnn(X_train, y_train, *, balanced: bool) -> tf.keras.Model:
    model = build_ffnn(X_train.shape[1])
    class_weight = None
    if balanced:
        n_benign = int((y_train == 0).sum())
        n_attack = int((y_train == 1).sum())
        total = n_benign + n_attack
        class_weight = {0: total / (2 * n_benign), 1: total / (2 * n_attack)}
    model.fit(
        X_train,
        y_train,
        epochs=EPOCHS,
        batch_size=BATCH_SIZE,
        class_weight=class_weight,
        verbose=2,
    )
    return model


def build_autoencoder(input_dim: int) -> tf.keras.Model:
    model = tf.keras.Sequential([
        tf.keras.layers.Input(shape=(input_dim,)),
        tf.keras.layers.Dense(16, activation="relu"),
        tf.keras.layers.Dense(8, activation="relu"),
        tf.keras.layers.Dense(16, activation="relu"),
        tf.keras.layers.Dense(input_dim, activation="linear"),
    ])
    model.compile(optimizer="adam", loss="mse")
    return model


def train_autoencoder(X_train_benign: pd.DataFrame) -> tuple[tf.keras.Model, float]:
    model = build_autoencoder(X_train_benign.shape[1])
    model.fit(
        X_train_benign, X_train_benign, epochs=EPOCHS, batch_size=BATCH_SIZE, verbose=2
    )
    # Threshold chosen from training (benign-only) reconstruction error, never
    # from test data: the 95th percentile means ~5% of benign flows would be
    # (falsely) flagged, an explicit, tunable anomaly-detection convention.
    train_reconstruction = model.predict(X_train_benign, verbose=0)
    train_error = np.mean((X_train_benign.values - train_reconstruction) ** 2, axis=1)
    threshold = float(np.percentile(train_error, 95))
    return model, threshold


def evaluate_autoencoder(model: tf.keras.Model, threshold: float, X_test, y_test) -> dict:
    reconstruction = model.predict(X_test, verbose=0)
    error = np.mean((X_test.values - reconstruction) ** 2, axis=1)
    y_pred = (error > threshold).astype(int)
    return evaluate(y_test, y_pred, error)


def load_existing_comparison() -> pd.DataFrame:
    path = MODELS_DIR / "classical_comparison.csv"
    if path.exists():
        return pd.read_csv(path, index_col=0)
    return pd.DataFrame()


def main() -> None:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict] = {}

    X_test_raw, y_test = load_split("test")

    print("Training ffnn_weighted...")
    X_train_w, y_train_w = load_split("train_scaled_for_svm")
    scaler_weighted = joblib.load(PROCESSED_DIR / "svm_scaler_weighted.joblib")
    X_test_scaled_w = pd.DataFrame(scaler_weighted.transform(X_test_raw), columns=list(FEATURE_NAMES))

    ffnn_weighted = train_ffnn(X_train_w, y_train_w, balanced=True)
    y_score = ffnn_weighted.predict(X_test_scaled_w, verbose=0).ravel()
    results["ffnn_weighted"] = evaluate(y_test, (y_score > 0.5).astype(int), y_score)
    ffnn_weighted.save(MODELS_DIR / "ffnn_weighted.keras")
    print(f"  done -> f1={results['ffnn_weighted']['f1']:.4f}  fpr={results['ffnn_weighted']['false_positive_rate']:.4f}")
    del ffnn_weighted, X_train_w, y_train_w
    gc.collect()

    print("Training ffnn_smote...")
    X_train_s, y_train_s = load_split("train_smote_scaled_for_svm")
    scaler_smote = joblib.load(PROCESSED_DIR / "svm_scaler_smote.joblib")
    X_test_scaled_s = pd.DataFrame(scaler_smote.transform(X_test_raw), columns=list(FEATURE_NAMES))

    ffnn_smote = train_ffnn(X_train_s, y_train_s, balanced=False)
    y_score = ffnn_smote.predict(X_test_scaled_s, verbose=0).ravel()
    results["ffnn_smote"] = evaluate(y_test, (y_score > 0.5).astype(int), y_score)
    ffnn_smote.save(MODELS_DIR / "ffnn_smote.keras")
    print(f"  done -> f1={results['ffnn_smote']['f1']:.4f}  fpr={results['ffnn_smote']['false_positive_rate']:.4f}")
    del ffnn_smote, X_train_s, y_train_s
    gc.collect()

    print("Training autoencoder...")
    X_train_benign, _ = load_split("train_benign_scaled_for_autoencoder")
    autoencoder_scaler = joblib.load(PROCESSED_DIR / "autoencoder_scaler.joblib")
    X_test_scaled_ae = pd.DataFrame(autoencoder_scaler.transform(X_test_raw), columns=list(FEATURE_NAMES))

    autoencoder, threshold = train_autoencoder(X_train_benign)
    results["autoencoder"] = evaluate_autoencoder(autoencoder, threshold, X_test_scaled_ae, y_test)
    autoencoder.save(MODELS_DIR / "autoencoder.keras")
    joblib.dump(threshold, MODELS_DIR / "autoencoder_threshold.joblib")
    print(f"  done -> f1={results['autoencoder']['f1']:.4f}  fpr={results['autoencoder']['false_positive_rate']:.4f}")
    del autoencoder
    gc.collect()

    comparison = load_existing_comparison()
    for name, metrics in results.items():
        for metric, value in metrics.items():
            comparison.loc[name, metric] = value
    comparison = comparison.sort_values("f1", ascending=False)
    comparison.to_csv(MODELS_DIR / "classical_comparison.csv")

    print("\n=== Full model comparison (sorted by F1) ===")
    print(comparison.to_string(float_format=lambda x: f"{x:.4f}"))
    print(f"\nBest model overall by F1: {comparison.index[0]}")


if __name__ == "__main__":
    main()
