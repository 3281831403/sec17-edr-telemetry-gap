"""Public acceptance tests for the EDR coverage exercise."""

from __future__ import annotations

import copy

import pytest

from edrgap import (
    STAGES,
    detect,
    ingest,
    merge,
    normalize,
    profile,
    report,
    run_coverage,
)

WINDOW = {"start": 0, "end": 1000, "min_gap": 60}
AGENTS = [
    {"id": "a1", "sensors": ["process", "network"], "online": 0, "heartbeat": 400},
    {"id": "a2", "sensors": ["process"], "online": 500, "heartbeat": 1000},
    {"id": "a3", "sensors": ["process"], "online": 100, "heartbeat": 200},
    {"id": "a4", "sensors": ["file"], "online": 300, "heartbeat": 500},
    {"id": "a5", "sensors": ["registry"], "online": 0, "heartbeat": 0},
    {"id": "a6", "sensors": [], "online": 0, "heartbeat": 1000},
]
EVENTS = [
    {"agent": "a1", "seq": 1, "ts": 100, "kind": "process", "offset": 0},
    {"agent": "a1", "seq": 2, "ts": 200, "kind": "network", "offset": 0},
    {"agent": "a1", "seq": 3, "ts": 3600, "kind": "process", "offset": 60},
    {"agent": "a1", "seq": 4, "ts": 500, "kind": "network", "offset": 0},
    {"agent": "a1", "seq": 4, "ts": 700, "kind": "network", "offset": 0},
    {"agent": "a2", "seq": 1, "ts": 600, "kind": "process", "offset": 0},
    {"agent": "a4", "seq": 1, "ts": 300, "kind": "file", "offset": 0},
    {"agent": "a5", "seq": 1, "ts": 0, "kind": "registry", "offset": 0},
]


def batch():
    return {"events": copy.deepcopy(EVENTS), "agents": copy.deepcopy(AGENTS), "window": dict(WINDOW)}


def test_profile_and_ingest():
    front = profile()
    assert front["stages"] == ["ingest", "normalize", "merge", "detect", "report"]
    assert front["kinds"] == ["process", "network", "file", "registry"]
    assert front["max_events"] == 64 and front["max_min_gap"] == 3600

    ingested = ingest(batch())
    assert ingested["stage"] == "ingest" and ingested["stages"] == ["ingest"]
    assert sorted(ingested["agents"]) == ["a1", "a2", "a3", "a4", "a5", "a6"]
    assert ingested["kinds"] == ["file", "network", "process", "registry"]
    assert len(ingested["events"]) == 8

    broken = batch()
    broken["events"][0]["agent"] = "zz"
    out = run_coverage(broken)
    assert out["state"] == "rejected" and out["stage"] == "ingest"
    assert out["reason"] == "malformed_batch"


def test_normalize_utc_and_duplicates():
    normalized = normalize(ingest(batch()))
    assert normalized["stage"] == "normalize"
    assert normalized["duplicates"] == 1
    utc = {(event["agent"], event["seq"]): event["utc"] for event in normalized["events"]}
    assert utc[("a1", 3)] == 0
    assert utc[("a1", 4)] == 500
    assert [event["seq"] for event in normalized["events"] if event["agent"] == "a1"] == [1, 2, 3, 4]


def test_merge_intervals():
    merged = merge(normalize(ingest(batch())))
    assert merged["stage"] == "merge"
    assert merged["intervals"]["process"] == [(0, 400), (500, 1000)]
    assert merged["intervals"]["network"] == [(0, 400)]
    assert merged["intervals"]["file"] == [(300, 500)]
    assert merged["intervals"]["registry"] == []


def test_detect_gaps_and_min_gap():
    detected = detect(merge(normalize(ingest(batch()))))
    assert detected["stage"] == "detect" and detected["stages"] == list(STAGES[:4])
    assert detected["gaps"]["process"] == [(400, 500)]
    assert detected["gaps"]["network"] == [(400, 1000)]
    assert detected["gaps"]["file"] == [(0, 300), (500, 1000)]
    assert detected["gaps"]["registry"] == [(0, 1000)]

    coarse = merge(normalize(ingest(dict(batch(), window={"start": 0, "end": 1000, "min_gap": 101}))))
    assert detect(coarse)["gaps"]["process"] == []


def test_pipeline_report():
    out = run_coverage(batch())
    assert out["state"] == "valid" and out["stage"] == "report"
    assert out["stages"] == list(STAGES)
    assert out["total"] == 2500
    assert out["audit"][0]["total_uncovered"] == 2500
    assert out["audit"][0]["duplicates"] == 1
    assert out["audit"][0]["first_event"] == 0
    assert out["audit"][0]["last_event"] == 600
