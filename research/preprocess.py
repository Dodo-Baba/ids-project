"""Merge and clean the raw CICIDS2017 CSVs into a single processed dataset.

Reads every CSV in research/data/raw/, strips the stray leading/trailing
whitespace CICIDS is known to have in its column headers, selects the
reduced feature set shared with the live IDS (ids/features.py), encodes a
binary benign/attack label, and writes the result to
research/data/processed/dataset.parquet.

Usage:
    python research/preprocess.py
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from ids.features import CICIDS_COLUMN_MAP, FEATURE_NAMES

RAW_DIR = Path(__file__).resolve().parent / "data" / "raw"
PROCESSED_DIR = Path(__file__).resolve().parent / "data" / "processed"
OUTPUT_PATH = PROCESSED_DIR / "dataset.parquet"

LABEL_COLUMN = "Label"


def load_raw_dataset(raw_dir: Path = RAW_DIR) -> pd.DataFrame:
    csv_paths = sorted(raw_dir.glob("*.csv"))
    if not csv_paths:
        raise FileNotFoundError(
            f"No CSV files found in {raw_dir}. Run download_dataset.py first."
        )

    frames = []
    for path in csv_paths:
        df = pd.read_csv(path, low_memory=False)
        df.columns = df.columns.str.strip()
        frames.append(df)

    return pd.concat(frames, ignore_index=True)


def clean_and_select(df: pd.DataFrame) -> pd.DataFrame:
    feature_columns = [CICIDS_COLUMN_MAP[name] for name in FEATURE_NAMES]
    selected = df[feature_columns + [LABEL_COLUMN]].copy()
    selected.columns = list(FEATURE_NAMES) + ["label_raw"]

    # CICFlowMeter emits inf for Flow Bytes/s and Flow Packets/s when
    # duration rounds to 0; treat those (and any other non-finite value) as
    # missing, then drop rows that still have missing data afterward.
    selected[list(FEATURE_NAMES)] = selected[list(FEATURE_NAMES)].replace(
        [np.inf, -np.inf], np.nan
    )
    selected = selected.dropna()
    selected = selected.drop_duplicates()

    selected["label"] = (selected["label_raw"] != "BENIGN").astype(int)
    return selected.drop(columns=["label_raw"])


def preprocess(raw_dir: Path = RAW_DIR, output_path: Path = OUTPUT_PATH) -> pd.DataFrame:
    df = load_raw_dataset(raw_dir)
    processed = clean_and_select(df)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    processed.to_parquet(output_path, index=False)

    benign = (processed["label"] == 0).sum()
    attack = (processed["label"] == 1).sum()
    print(f"Processed {len(processed):,} rows -> {output_path}")
    print(f"  benign: {benign:,}  attack: {attack:,}")
    return processed


if __name__ == "__main__":
    preprocess()
