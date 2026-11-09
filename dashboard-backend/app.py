"""SecureCloud dashboard backend.

Reads the security events stored by the collector in S3, groups them in 5-minute windows,
asks the private ML service to score each window, and serves the result to the dashboard.
"""
import json
import os
import time
from collections import Counter
from datetime import datetime, timedelta, timezone

import boto3
import httpx
from fastapi import FastAPI

EVENTS_BUCKET = os.getenv("EVENTS_BUCKET", "")
ML_URL = os.getenv("ML_URL", "")
REGION = os.getenv("AWS_REGION", "us-east-1")
WINDOW_MINUTES = int(os.getenv("WINDOW_MINUTES", "5"))
LOOKBACK_HOURS = int(os.getenv("LOOKBACK_HOURS", "6"))
MAX_EVENTS = int(os.getenv("MAX_EVENTS", "400"))
CACHE_SECONDS = int(os.getenv("CACHE_SECONDS", "10"))
SG_EVENTS = {"AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress",
             "CreateSecurityGroup", "DeleteSecurityGroup"}

app = FastAPI(title="SecureCloud dashboard backend")
_cache = {"t": 0.0, "events": []}


def _s3():
    return boto3.client("s3", region_name=REGION)


def _parse_time(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def load_events():
    """Return the recent events stored by the collector (cached a few seconds)."""
    if time.time() - _cache["t"] < CACHE_SECONDS:
        return _cache["events"]
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=LOOKBACK_HOURS)
    s3, keys = _s3(), []
    days = {now.date(), cutoff.date()}
    for day in sorted(days):
        prefix = f"raw/{day:%Y/%m/%d}/"
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=EVENTS_BUCKET, Prefix=prefix):
            for o in page.get("Contents", []):
                if o["LastModified"] >= cutoff:
                    keys.append((o["LastModified"], o["Key"]))
    keys.sort(reverse=True)
    events = []
    for _, key in keys[:MAX_EVENTS]:
        try:
            rec = json.loads(s3.get_object(Bucket=EVENTS_BUCKET, Key=key)["Body"].read())
        except Exception:
            continue
        t = _parse_time(rec.get("time"))
        if t is None:
            continue
        sev = rec.get("severity")
        events.append({"time": t, "source": rec.get("source") or "unknown",
                       "type": rec.get("type") or "", "event_name": rec.get("event_name") or "",
                       "severity": float(sev) if isinstance(sev, (int, float)) else None})
    events.sort(key=lambda e: e["time"], reverse=True)
    _cache.update(t=time.time(), events=events)
    return events


def build_windows(events):
    size = WINDOW_MINUTES * 60
    buckets = {}
    for e in events:
        start = int(e["time"].timestamp()) // size * size
        buckets.setdefault(start, []).append(e)
    windows = []
    for start, evs in sorted(buckets.items()):
        sev = [e["severity"] for e in evs if e["source"] == "aws.guardduty" and e["severity"] is not None]
        windows.append({
            "start": datetime.fromtimestamp(start, timezone.utc).isoformat(),
            "features": {
                "event_count": len(evs),
                "guardduty_count": sum(1 for e in evs if e["source"] == "aws.guardduty"),
                "max_severity": max(sev) if sev else 0.0,
                "mean_severity": round(sum(sev) / len(sev), 2) if sev else 0.0,
                "sg_change_count": sum(1 for e in evs if e["event_name"] in SG_EVENTS),
                "distinct_event_types": len({e["event_name"] or e["type"] for e in evs}),
            }})
    return windows


def score(windows):
    if not windows:
        return windows, None
    try:
        r = httpx.post(ML_URL.rstrip("/") + "/score/batch", timeout=10,
                       json={"windows": [w["features"] for w in windows]})
        r.raise_for_status()
        data = r.json()
        for w, res in zip(windows, data["results"]):
            w["ml"] = res
        return windows, data.get("model_version")
    except Exception as exc:
        for w in windows:
            w["ml"] = None
        return windows, "ML service unreachable: %s" % type(exc).__name__


@app.get("/dashboard-api/health")
def health():
    return {"status": "ok"}


@app.get("/dashboard-api/events")
def events(limit: int = 50):
    limit = max(1, min(limit, 200))
    return [{"time": e["time"].isoformat(), "source": e["source"], "type": e["type"],
             "event_name": e["event_name"], "severity": e["severity"]} for e in load_events()[:limit]]


@app.get("/dashboard-api/windows")
def windows():
    ws, version = score(build_windows(load_events()))
    return {"model_version": version, "window_minutes": WINDOW_MINUTES, "windows": list(reversed(ws))}


@app.get("/dashboard-api/summary")
def summary():
    evs = load_events()
    ws, version = score(build_windows(evs))
    anomalies = [w for w in ws if w.get("ml") and w["ml"]["is_anomaly"]]
    return {"events_total": len(evs), "lookback_hours": LOOKBACK_HOURS,
            "by_source": dict(Counter(e["source"] for e in evs)),
            "windows_total": len(ws), "anomalous_windows": len(anomalies),
            "max_risk": max([w["ml"]["risk"] for w in ws if w.get("ml")], default=0),
            "model_version": version,
            "last_event": evs[0]["time"].isoformat() if evs else None}
