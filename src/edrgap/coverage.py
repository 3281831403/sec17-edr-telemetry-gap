"""EDR telemetry coverage: ingest, normalize, merge, detect, report."""

from __future__ import annotations

import re

ERROR = "invalid telemetry batch"
STAGES = ("ingest", "normalize", "merge", "detect", "report")
KINDS = ("process", "network", "file", "registry")
MAX_EVENTS = 64
MAX_AGENTS = 16
MAX_MIN_GAP = 3600
EVENT_KEYS = ("agent", "seq", "ts", "kind", "offset")
AGENT_KEYS = ("id", "sensors", "online", "heartbeat")
WINDOW_KEYS = ("start", "end", "min_gap")
BUNDLE_KEYS = ("events", "agents", "window")
AGENT_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,15}$")

__all__ = (
    "STAGES",
    "profile",
    "ingest",
    "normalize",
    "merge",
    "detect",
    "report",
    "run_coverage",
)


def _fail():
    raise ValueError(ERROR)


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "gaps": {},
        "audit": [],
    }


def profile():
    """Report the stage vocabulary and the batch budgets."""
    return {
        "stages": list(STAGES),
        "kinds": list(KINDS),
        "max_events": MAX_EVENTS,
        "max_agents": MAX_AGENTS,
        "max_min_gap": MAX_MIN_GAP,
        "offset_minutes": [-720, 840],
    }


def _window(window):
    if not isinstance(window, dict) or set(window) != set(WINDOW_KEYS):
        _fail()
    start = window["start"]
    end = window["end"]
    min_gap = window["min_gap"]
    for value in (start, end, min_gap):
        if not isinstance(value, int) or isinstance(value, bool):
            _fail()
    if start < 0 or end <= start or not 1 <= min_gap <= MAX_MIN_GAP:
        _fail()
    return {"start": start, "end": end, "min_gap": min_gap}


def ingest(bundle):
    """Validate the batch and translate the agent table."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        _fail()
    window = _window(bundle["window"])
    raw_agents = bundle["agents"]
    raw_events = bundle["events"]
    if not isinstance(raw_agents, list) or not 1 <= len(raw_agents) <= MAX_AGENTS:
        _fail()
    if not isinstance(raw_events, list) or not 1 <= len(raw_events) <= MAX_EVENTS:
        _fail()
    agents = {}
    for spec in raw_agents:
        if not isinstance(spec, dict) or set(spec) != set(AGENT_KEYS):
            _fail()
        agent_id = spec["id"]
        if not isinstance(agent_id, str) or not AGENT_ID.match(agent_id) or agent_id in agents:
            _fail()
        sensors = spec["sensors"]
        if not isinstance(sensors, list) or not all(item in KINDS for item in sensors):
            _fail()
        online = spec["online"]
        heartbeat = spec["heartbeat"]
        if not isinstance(online, int) or isinstance(online, bool):
            _fail()
        if not isinstance(heartbeat, int) or isinstance(heartbeat, bool):
            _fail()
        if heartbeat < online:
            _fail()
        agents[agent_id] = {
            "id": agent_id,
            "sensors": list(sensors),
            "online": online,
            "heartbeat": heartbeat,
        }
    events = []
    dropped = 0
    for spec in raw_events:
        if not isinstance(spec, dict) or set(spec) != set(EVENT_KEYS):
            _fail()
        agent_id = spec["agent"]
        if agent_id not in agents:
            dropped += 1
            continue
        seq = spec["seq"]
        ts = spec["ts"]
        kind = spec["kind"]
        offset = spec["offset"]
        if not isinstance(seq, int) or isinstance(seq, bool) or not 1 <= seq <= 1000000:
            _fail()
        if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
            _fail()
        if kind not in KINDS:
            _fail()
        if kind not in agents[agent_id]["sensors"]:
            dropped += 1
            continue
        if not isinstance(offset, int) or isinstance(offset, bool) or not -720 <= offset <= 840:
            _fail()
        events.append(
            {
                "agent": agent_id,
                "seq": seq,
                "ts": ts,
                "kind": kind,
                "offset": offset,
            }
        )
    kinds = sorted({event["kind"] for event in events})
    return {
        "state": "ingested",
        "stage": "ingest",
        "stages": list(STAGES[:1]),
        "agents": agents,
        "events": events,
        "kinds": kinds,
        "window": window,
        "dropped": dropped,
        "audit": [],
    }


def normalize(ingested):
    """Convert timestamps to UTC, drop duplicate sequence numbers, order events."""
    if ingested.get("stage") != "ingest":
        return ingested
    seen = set()
    kept = []
    duplicates = 0
    for event in reversed(ingested["events"]):
        key = (event["agent"], event["seq"])
        if key in seen:
            duplicates += 1
            continue
        seen.add(key)
        kept.append(
            {
                "agent": event["agent"],
                "seq": event["seq"],
                "utc": event["ts"] + event["offset"] * 60,
                "kind": event["kind"],
            }
        )
    kept.sort(key=lambda item: (item["agent"], item["seq"]))
    return {
        "state": "normalized",
        "stage": "normalize",
        "stages": list(STAGES[:2]),
        "agents": ingested["agents"],
        "events": kept,
        "kinds": ingested["kinds"],
        "window": ingested["window"],
        "duplicates": duplicates,
        "audit": [],
    }


def _merge(intervals):
    merged = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


def merge(normalized):
    """Build the per-sensor coverage intervals of every agent."""
    if normalized.get("stage") != "normalize":
        return normalized
    window = normalized["window"]
    intervals = {}
    for kind in normalized["kinds"]:
        spans = []
        for agent in normalized["agents"].values():
            if not agent["sensors"]:
                sensors = list(KINDS)
            if kind not in agent["sensors"]:
                continue
            start = window["start"]
            end = min(agent["heartbeat"], window["end"])
            if start < end:
                spans.append((start, end))
        intervals[kind] = _merge(spans)
    return {
        "state": "merged",
        "stage": "merge",
        "stages": list(STAGES[:3]),
        "agents": normalized["agents"],
        "events": normalized["events"],
        "kinds": normalized["kinds"],
        "window": window,
        "duplicates": normalized["duplicates"],
        "intervals": intervals,
        "audit": [],
    }


def _gaps(intervals, window):
    if not intervals:
        return []
    gaps = []
    cursor = window["start"]
    for start, end in intervals:
        if start > cursor:
            gaps.append((cursor, start))
        if end > cursor:
            cursor = end
    if cursor < window["end"]:
        gaps.append((cursor, window["end"]))
    return [(start, end) for start, end in gaps if end - start > window["min_gap"]]


def detect(merged):
    """Find the gaps wider than the minimum size for every sensor kind."""
    if merged.get("stage") != "merge":
        return merged
    window = merged["window"]
    gaps = {}
    total = 0
    for kind in merged["kinds"]:
        found = _gaps(merged["intervals"][kind], window)
        gaps[kind] = found
        for start, end in found:
            total += end - start + 1
    return {
        "state": "detected",
        "stage": "detect",
        "stages": list(STAGES[:4]),
        "kinds": merged["kinds"],
        "window": window,
        "intervals": merged["intervals"],
        "gaps": gaps,
        "total": total,
        "events": merged["events"],
        "duplicates": merged["duplicates"],
        "audit": [],
    }


def report(detected):
    """Emit the coverage audit record."""
    if detected.get("stage") != "detect":
        return detected
    events = detected["events"]
    state = dict(detected)
    state["state"] = "valid"
    state["stage"] = "report"
    state["stages"] = list(STAGES)
    state["audit"] = [
        {
            "gaps": {kind: [list(span) for span in spans] for kind, spans in detected["gaps"].items()},
            "total_uncovered": detected["total"],
            "duplicates": detected["duplicates"],
            "first_event": min((event["utc"] for event in events), default=None),
            "last_event": max((event["utc"] for event in events), default=None),
            "kinds": list(detected["kinds"]),
        }
    ]
    return state


def run_coverage(bundle):
    """Drive ingest, normalize, merge, detect and report with rollback."""
    try:
        ingested = ingest(bundle)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("ingest", "malformed_batch")
    try:
        normalized = normalize(ingested)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("normalize", "malformed_event")
    try:
        merged = merge(normalized)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("merge", "malformed_agent")
    try:
        detected = detect(merged)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("detect", "malformed_window")
    return report(detected)