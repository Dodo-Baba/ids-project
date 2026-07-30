import itertools

from ids.detector import DetectionResult
from ids.mitigator import Mitigator
from ids.features import FlowKey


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


class RecordingIptables:
    def __init__(self):
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str]) -> None:
        self.calls.append(args)


def make_detection_result(confidence=0.9, src_ip="192.168.1.50") -> DetectionResult:
    return DetectionResult(
        flow_key=FlowKey(src_ip, "192.168.1.10", 51000, 80, 6),
        is_attack=True,
        confidence=confidence,
        features={"flow_duration": 123.0},
    )


def make_mitigator():
    iptables = RecordingIptables()
    collection = FakeCollection()
    mitigator = Mitigator(collection=collection, iptables_runner=iptables)
    return mitigator, iptables, collection


def test_block_applies_iptables_drop_rule_for_attacker_ip():
    mitigator, iptables, _ = make_mitigator()
    result = make_detection_result(src_ip="10.0.0.99")

    mitigator.block(result)

    assert iptables.calls == [["-I", "INPUT", "-s", "10.0.0.99", "-j", "DROP"]]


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
