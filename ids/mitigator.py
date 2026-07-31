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

import ipaddress
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from dotenv import load_dotenv
from pymongo import MongoClient
from pymongo.collection import Collection

from ids.detector import DetectionResult

IptablesRunner = Callable[[list[str]], subprocess.CompletedProcess]


def run_iptables(args: list[str]) -> subprocess.CompletedProcess:
    # No check=True: callers (e.g. the -C existence check) need to inspect
    # returncode themselves, since a non-zero exit there is an expected
    # "rule not present" result, not an error.
    return subprocess.run(["iptables", *args], capture_output=True, text=True)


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
        """Block based on a single flow's ML classification."""
        attacker_ip = self._validate_ip(result.flow_key.src_ip)
        return self._apply_block(
            attacker_ip,
            {
                "detection_type": "ml_model",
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
            },
        )

    def block_for_scan(self, src_ip: str, distinct_port_count: int):
        """Block based on the cross-flow port-scan heuristic (ids/sniffer.py's
        on_scan_detected) rather than a single flow's ML classification --
        a scan isn't always visible in any one flow's shape (see sniffer.py
        docstring), so this is a separate, rule-based detection path."""
        attacker_ip = self._validate_ip(src_ip)
        return self._apply_block(
            attacker_ip,
            {
                "detection_type": "port_scan_heuristic",
                "distinct_ports_contacted": distinct_port_count,
                "detected_at": datetime.now(timezone.utc),
            },
        )

    def _validate_ip(self, ip: str) -> str:
        # Guard against a malformed/spoofed-looking source IP driving a
        # privileged iptables call: reject anything that isn't a single,
        # well-formed host address before it ever reaches a shell-out. Note
        # this only catches malformed input (crashes, injection-adjacent
        # weirdness) -- it can't detect a *valid-looking* forged source IP,
        # which is a known, documented limitation of any IDS operating at
        # this layer (would need network-edge ingress filtering to fully
        # address, out of scope here).
        return str(ipaddress.ip_address(ip))

    def _apply_block(self, attacker_ip: str, record_fields: dict):
        already_blocked = self._is_blocked(attacker_ip)
        if not already_blocked:
            self.iptables_runner(["-I", "INPUT", "-s", attacker_ip, "-j", "DROP"])

        record = {
            "blocked_ip": attacker_ip,
            "blocked": True,
            "new_iptables_rule": not already_blocked,
            "reviewed": False,
            "llm_reasoning": None,  # reserved for a future automated-explanation feature
            **record_fields,
        }
        inserted = self.collection.insert_one(record)
        return inserted.inserted_id

    def _is_blocked(self, ip: str) -> bool:
        # -C ("check") returns exit code 0 if the rule already exists, 1 if
        # not -- used to keep repeated detections for the same IP from
        # growing the iptables table without bound.
        result = self.iptables_runner(["-C", "INPUT", "-s", ip, "-j", "DROP"])
        return result.returncode == 0

    def unblock(self, record_id) -> bool:
        record = self.collection.find_one({"_id": record_id})
        if record is None or not record.get("blocked"):
            return False

        result = self.iptables_runner(["-D", "INPUT", "-s", record["blocked_ip"], "-j", "DROP"])
        if result.returncode != 0:
            # Don't mark the record unblocked if the firewall rule is still
            # actually in place -- that would make Mongo lie about traffic
            # still being dropped.
            return False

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
