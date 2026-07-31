"""FastAPI backend exposing the MongoDB detections/review-queue collection.

Endpoints:
    GET  /api/detections            list detections, newest first (optional ?blocked=true/false)
    GET  /api/detections/{id}       single detection record
    POST /api/detections/{id}/unblock   lift the iptables block, mark reviewed
    GET  /api/stats                 summary counts for the dashboard header

Runs inside the Docker testbed sharing the victim's network namespace (see
docker-compose.yml) so unblock() can issue real iptables commands -- this
must never run directly on the host machine's own firewall.
"""

from __future__ import annotations

from datetime import timezone

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from ids.mitigator import Mitigator

app = FastAPI(title="IDS Review API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # local prototype only; tighten before any real deployment
    allow_methods=["*"],
    allow_headers=["*"],
)

mitigator = Mitigator()


def serialize(doc: dict) -> dict:
    doc = dict(doc)
    doc["id"] = str(doc.pop("_id"))
    detected_at = doc.get("detected_at")
    if detected_at is not None:
        # pymongo returns naive datetimes on read even though the stored
        # value is UTC (mitigator.py always writes UTC-aware datetimes) --
        # without re-attaching tzinfo, isoformat() omits the offset and the
        # browser's Date parser silently treats it as local time instead.
        if detected_at.tzinfo is None:
            detected_at = detected_at.replace(tzinfo=timezone.utc)
        doc["detected_at"] = detected_at.isoformat()
    return doc


def parse_object_id(record_id: str) -> ObjectId:
    try:
        return ObjectId(record_id)
    except InvalidId:
        raise HTTPException(status_code=400, detail="Malformed record id")


@app.get("/api/detections")
def list_detections(blocked: bool | None = None):
    query = {} if blocked is None else {"blocked": blocked}
    docs = mitigator.collection.find(query).sort("detected_at", -1).limit(200)
    return [serialize(doc) for doc in docs]


@app.get("/api/detections/{record_id}")
def get_detection(record_id: str):
    doc = mitigator.collection.find_one({"_id": parse_object_id(record_id)})
    if doc is None:
        raise HTTPException(status_code=404, detail="Detection not found")
    return serialize(doc)


@app.post("/api/detections/{record_id}/unblock")
def unblock_detection(record_id: str):
    object_id = parse_object_id(record_id)
    unblocked = mitigator.unblock(object_id)
    if not unblocked:
        raise HTTPException(
            status_code=409, detail="Could not unblock (already unblocked, missing, or iptables failed)"
        )
    return serialize(mitigator.collection.find_one({"_id": object_id}))


@app.get("/api/stats")
def stats():
    return {
        "total": mitigator.collection.count_documents({}),
        "currently_blocked": mitigator.collection.count_documents({"blocked": True}),
        "reviewed": mitigator.collection.count_documents({"reviewed": True}),
    }
