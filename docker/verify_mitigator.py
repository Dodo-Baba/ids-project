"""Manual real-environment check for ids/mitigator.py.

Runs inside the container built from docker/mitigator_test.Dockerfile,
which has real iptables and NET_ADMIN -- something we deliberately never
exercise on the host machine. Applies a real block, inspects the real
iptables rule table to confirm it actually landed, unblocks, and confirms
the rule is actually gone. MongoDB is the real Atlas connection (via
MONGO_DB_URI passed at `docker run` time, never baked into the image).
"""

from __future__ import annotations

import subprocess

from ids.detector import DetectionResult
from ids.features import FlowKey
from ids.mitigator import Mitigator

TEST_IP = "203.0.113.55"  # TEST-NET-3 (RFC 5737), never a real routable address


def current_drop_rules() -> str:
    return subprocess.run(
        ["iptables", "-L", "INPUT", "-n"], capture_output=True, text=True, check=True
    ).stdout


def main() -> None:
    mitigator = Mitigator()

    result = DetectionResult(
        flow_key=FlowKey(TEST_IP, "10.0.0.10", 51000, 80, 6),
        is_attack=True,
        confidence=0.97,
        features={"flow_duration": 42.0},
    )

    print(f"Rules before block:\n{current_drop_rules()}")

    record_id = mitigator.block(result)
    print(f"Blocked, record_id={record_id}")

    rules_after_block = current_drop_rules()
    print(f"Rules after block:\n{rules_after_block}")
    assert TEST_IP in rules_after_block, "iptables rule was NOT actually added!"

    doc = mitigator.collection.find_one({"_id": record_id})
    assert doc["blocked_ip"] == TEST_IP
    assert doc["blocked"] is True
    print("MongoDB record confirmed.")

    unblocked = mitigator.unblock(record_id)
    assert unblocked is True

    rules_after_unblock = current_drop_rules()
    print(f"Rules after unblock:\n{rules_after_unblock}")
    assert TEST_IP not in rules_after_unblock, "iptables rule was NOT actually removed!"

    doc_after = mitigator.collection.find_one({"_id": record_id})
    assert doc_after["blocked"] is False
    assert doc_after["reviewed"] is True

    mitigator.collection.delete_one({"_id": record_id})
    print("\nALL CHECKS PASSED -- real iptables block/unblock + real MongoDB verified.")


if __name__ == "__main__":
    main()
