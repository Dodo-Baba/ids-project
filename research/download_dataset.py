"""Download the CICIDS2017 dataset from Kaggle into research/data/raw/.

Requires KAGGLE_USERNAME and KAGGLE_API_TOKEN in a .env file at the repo
root (see .env.example). The Kaggle API itself expects an env var named
KAGGLE_KEY, so this script maps our KAGGLE_API_TOKEN onto that at runtime
rather than requiring a second renamed copy of the same secret.

Usage:
    python research/download_dataset.py
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

DATASET = "chethuhn/network-intrusion-dataset"
DATA_DIR = Path(__file__).resolve().parent / "data" / "raw"


def _configure_kaggle_credentials() -> None:
    load_dotenv()
    username = os.environ.get("KAGGLE_USERNAME")
    token = os.environ.get("KAGGLE_API_TOKEN")
    if not username or not token:
        raise RuntimeError(
            "KAGGLE_USERNAME and KAGGLE_API_TOKEN must be set in .env "
            "(see .env.example) before downloading the dataset."
        )
    os.environ["KAGGLE_USERNAME"] = username
    os.environ["KAGGLE_KEY"] = token


def download(dataset: str = DATASET, target_dir: Path = DATA_DIR) -> None:
    _configure_kaggle_credentials()

    # Imported after credentials are set: kaggle's client reads env vars at
    # import time and raises if they're missing.
    from kaggle.api.kaggle_api_extended import KaggleApi

    target_dir.mkdir(parents=True, exist_ok=True)

    api = KaggleApi()
    api.authenticate()
    print(f"Downloading {dataset} into {target_dir} ...")
    api.dataset_download_files(dataset, path=str(target_dir), unzip=True)
    print("Done.")


if __name__ == "__main__":
    download()
