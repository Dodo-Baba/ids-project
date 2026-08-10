import itertools
from dataclasses import dataclass

import pytest

from ids.detector import DetectionResult
from ids.features import FlowKey
from ids.mitigator import Mitigator


class FakeCollection:
    """Minimal in-memory stand-in for a pymongo Collection, supporting just
    the three operations Mitigator uses, so tests don't need a real
    MongoDB connection."""

    _ids = itertools.count(1)

    def __init__(self):
        self._docs: dict = {}

    def insert_one(self, doc):
        doc_id = next(self._ids)
        self._docs[doc_id] = {**doc, "_id": doc_id}
        return type("InsertResult", (), {"inserted_id": doc_id})()

    def find_one(self, query):
        return self._docs.get(query.get("_id"))

    def update_one(self, query, update):
        doc = self._docs.get(query.get("_id"))
        if doc is not None:
            doc.update(update["$set"])


@dataclass
class FakeCompletedProcess:
    returncode: int


class FakeIptables:
    """Tracks blocked IPs like a real iptables INPUT chain would, so -C
    (check) / -I (insert) / -D (delete) behave consistently -- needed since
    Mitigator now checks -C before deciding whether to -I or -D."""

    def __init__(self):
        self.calls: list[list[str]] = []
        self._blocked_ips: set[str] = set()

    def __call__(self, args: list[str]) -> FakeCompletedProcess:
        self.calls.append(args)
        action, ip = args[0], args[3]

        if action == "-C":
            return FakeCompletedProcess(returncode=0 if ip in self._blocked_ips else 1)
        if action == "-I":
            self._blocked_ips.add(ip)
            return FakeCompletedProcess(returncode=0)
        if action == "-D":
            if ip in self._blocked_ips:
                self._blocked_ips.discard(ip)
                return FakeCompletedProcess(returncode=0)
            return FakeCompletedProcess(returncode=1)
        raise ValueError(f"unexpected iptables action {action!r}")


def make_detection_result(confidence=0.9, src_ip="192.168.1.50") -> DetectionResult:
    return DetectionResult(
        flow_key=FlowKey(src_ip, "192.168.1.10", 51000, 80, 6),
        is_attack=True,
        confidence=confidence,
        features={"flow_duration": 123.0},
    )


def make_mitigator(protected_ips=frozenset()):
    iptables = FakeIptables()
    collection = FakeCollection()
    # protected_ips defaults to empty (not None) so tests stay deterministic
    # -- passing None triggers a real network route lookup to auto-detect
    # the host's own IP, which doesn't belong in an isolated unit test.
    mitigator = Mitigator(
        collection=collection, iptables_runner=iptables, protected_ips=set(protected_ips)
    )
    return mitigator, iptables, collection


def test_block_applies_iptables_drop_rule_for_attacker_ip():
    mitigator, iptables, _ = make_mitigator()
    result = make_detection_result(src_ip="10.0.0.99")

    mitigator.block(result)

    assert ["-I", "INPUT", "-s", "10.0.0.99", "-j", "DROP"] in iptables.calls


def test_block_writes_review_record_with_evidence():
    mitigator, _, collection = make_mitigator()
    result = make_detection_result(confidence=0.87)

    record_id = mitigator.block(result)

    doc = collection.find_one({"_id": record_id})
    assert doc["blocked_ip"] == "192.168.1.50"
    assert doc["confidence"] == 0.87
    assert doc["features"] == {"flow_duration": 123.0}
    assert doc["blocked"] is True
    assert doc["reviewed"] is False
    assert doc["llm_reasoning"] is None
    assert doc["new_iptables_rule"] is True


def test_block_rejects_malformed_source_ip():
    mitigator, iptables, _ = make_mitigator()
    result = make_detection_result(src_ip="not-an-ip; rm -rf /")

    with pytest.raises(ValueError):
        mitigator.block(result)

    # Must never reach the point of shelling out with bad input.
    assert iptables.calls == []


def test_repeated_detection_for_same_ip_does_not_duplicate_iptables_rule():
    mitigator, iptables, _ = make_mitigator()

    mitigator.block(make_detection_result(src_ip="10.0.0.7"))
    second_record_id = mitigator.block(make_detection_result(src_ip="10.0.0.7"))

    insert_calls = [c for c in iptables.calls if c[0] == "-I"]
    assert len(insert_calls) == 1

    mitigator.collection.find_one({"_id": second_record_id})["new_iptables_rule"] is False


def test_block_for_scan_applies_iptables_rule_and_records_heuristic_evidence():
    mitigator, iptables, collection = make_mitigator()

    record_id = mitigator.block_for_scan("10.0.0.42", distinct_port_count=37)

    assert ["-I", "INPUT", "-s", "10.0.0.42", "-j", "DROP"] in iptables.calls
    doc = collection.find_one({"_id": record_id})
    assert doc["blocked_ip"] == "10.0.0.42"
    assert doc["detection_type"] == "port_scan_heuristic"
    assert doc["distinct_ports_contacted"] == 37
    assert doc["blocked"] is True


def test_block_never_applies_iptables_rule_for_a_protected_ip():
    mitigator, iptables, collection = make_mitigator(protected_ips={"172.18.0.2"})
    result = make_detection_result(src_ip="172.18.0.2")

    record_id = mitigator.block(result)

    assert iptables.calls == []
    doc = collection.find_one({"_id": record_id})
    assert doc["blocked"] is False
    assert doc["self_block_skipped"] is True


def test_block_for_scan_never_applies_iptables_rule_for_a_protected_ip():
    mitigator, iptables, collection = make_mitigator(protected_ips={"172.18.0.2"})

    record_id = mitigator.block_for_scan("172.18.0.2", distinct_port_count=25)

    assert iptables.calls == []
    doc = collection.find_one({"_id": record_id})
    assert doc["blocked"] is False
    assert doc["self_block_skipped"] is True


def test_unblock_removes_iptables_rule_and_marks_reviewed():
    mitigator, iptables, collection = make_mitigator()
    record_id = mitigator.block(make_detection_result(src_ip="10.0.0.5"))

    unblocked = mitigator.unblock(record_id)

    assert unblocked is True
    assert iptables.calls[-1] == ["-D", "INPUT", "-s", "10.0.0.5", "-j", "DROP"]
    doc = collection.find_one({"_id": record_id})
    assert doc["blocked"] is False
    assert doc["reviewed"] is True


def test_unblock_on_unknown_record_returns_false():
    mitigator, iptables, _ = make_mitigator()

    unblocked = mitigator.unblock(record_id=999)

    assert unblocked is False
    assert iptables.calls == []


def test_unblock_twice_is_a_no_op_the_second_time():
    mitigator, iptables, _ = make_mitigator()
    record_id = mitigator.block(make_detection_result())

    assert mitigator.unblock(record_id) is True
    assert mitigator.unblock(record_id) is False
    # Only one -D call, not two, since the second unblock() found nothing to do.
    assert iptables.calls.count(["-D", "INPUT", "-s", "192.168.1.50", "-j", "DROP"]) == 1


def test_unblock_does_not_mark_reviewed_if_iptables_delete_fails():
    mitigator, iptables, collection = make_mitigator()
    record_id = mitigator.block(make_detection_result(src_ip="10.0.0.5"))
    # Simulate the rule having vanished from the firewall some other way.
    iptables._blocked_ips.discard("10.0.0.5")

    unblocked = mitigator.unblock(record_id)

    assert unblocked is False
    doc = collection.find_one({"_id": record_id})
    assert doc["blocked"] is True  # unchanged -- we didn't lie about the firewall state
