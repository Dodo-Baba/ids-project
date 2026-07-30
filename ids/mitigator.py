"""Applies and reviews IDS mitigation actions.

On detection, immediately applies an iptables block against the attacker's
source IP -- the ML model already made the call, there's no human in the
loop for the block itself -- and writes a review record to MongoDB with a
full evidence snapshot (confidence, feature values, timestamp) so a human
can review the decision later. Unblocking removes the iptables rule and
marks the record reviewed.

Both the iptables execution and the MongoDB collection are injectable so
this can be unit tested without root privileges or a real database
connection (see tests/test_mitigator.py). Real iptables execution requires
root/CAP_NET_ADMIN and is only exercised for real inside the Docker
testbed, never against the host machine directly.
"""

from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from dotenv import load_dotenv
from pymongo import MongoClient
from pymongo.collection import Collection

from ids.detector import DetectionResult

IptablesRunner = Callable[[list[str]], None]


def run_iptables(args: list[str]) -> None:
    subprocess.run(["iptables", *args], check=True, capture_output=True)


class Mitigator:
    def __init__(
        self,
        collection: Collection | None = None,
        iptables_runner: IptablesRunner = run_iptables,
        mongo_uri: str | None = None,
        db_name: str = "ids",
        collection_name: str = "detections",
    ):
        self.iptables_runner = iptables_runner
        if collection is not None:
            self.collection = collection
        else:
            client = MongoClient(mongo_uri or _load_mongo_uri())
            self.collection = client[db_name][collection_name]

    def block(self, result: DetectionResult):
        attacker_ip = result.flow_key.src_ip
        self.iptables_runner(["-I", "INPUT", "-s", attacker_ip, "-j", "DROP"])

        record = {
            "blocked_ip": attacker_ip,
            "flow_key": {
                "src_ip": result.flow_key.src_ip,
                "dst_ip": result.flow_key.dst_ip,
                "src_port": result.flow_key.src_port,
                "dst_port": result.flow_key.dst_port,
                "protocol": result.flow_key.protocol,
            },
            "confidence": result.confidence,
            "features": result.features,
            "detected_at": datetime.fromtimestamp(result.timestamp, tz=timezone.utc),
            "blocked": True,
            "reviewed": False,
            "llm_reasoning": None,  # reserved for a future automated-explanation feature
        }
        inserted = self.collection.insert_one(record)
        return inserted.inserted_id

    def unblock(self, record_id) -> bool:
        record = self.collection.find_one({"_id": record_id})
        if record is None or not record.get("blocked"):
            return False

        self.iptables_runner(["-D", "INPUT", "-s", record["blocked_ip"], "-j", "DROP"])
        self.collection.update_one(
            {"_id": record_id},
            {"$set": {"blocked": False, "reviewed": True}},
        )
        return True


def _load_mongo_uri() -> str:
    repo_root = Path(__file__).resolve().parent.parent
    load_dotenv(repo_root / ".env")
    uri = os.environ.get("MONGO_DB_URI")
    if not uri:
        raise RuntimeError("MONGO_DB_URI not set in .env")
    return uri
