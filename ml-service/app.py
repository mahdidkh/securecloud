"""SecureCloud ML service (private, inference only: no training in production).

The model is loaded ONCE at startup from the versioned S3 bucket (or from MODEL_PATH for local tests).
"""
import io
import math
import os
from contextlib import asynccontextmanager

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

MODEL_BUCKET = os.getenv("MODEL_BUCKET")
MODEL_KEY = os.getenv("MODEL_KEY", "model/model.joblib")
MODEL_PATH = os.getenv("MODEL_PATH")          # local file, for tests only
REGION = os.getenv("AWS_REGION", "us-east-1")

state = {"bundle": None, "version": None}


def load_model():
    if MODEL_PATH:
        state["bundle"], state["version"] = joblib.load(MODEL_PATH), "local"
        return
    if not MODEL_BUCKET:
        raise RuntimeError("Set MODEL_BUCKET (or MODEL_PATH for local tests)")
    import boto3
    obj = boto3.client("s3", region_name=REGION).get_object(Bucket=MODEL_BUCKET, Key=MODEL_KEY)
    state["version"] = obj.get("VersionId", "unversioned")      # S3 object version = model version
    state["bundle"] = joblib.load(io.BytesIO(obj["Body"].read()))


@asynccontextmanager
async def lifespan(app):
    load_model()
    yield


app = FastAPI(title="SecureCloud ML service", lifespan=lifespan)


class Window(BaseModel):
    event_count: float = Field(ge=0, le=100000)
    guardduty_count: float = Field(ge=0, le=100000)
    max_severity: float = Field(ge=0, le=10)
    mean_severity: float = Field(ge=0, le=10)
    sg_change_count: float = Field(ge=0, le=100000)
    distinct_event_types: float = Field(ge=0, le=1000)


class Batch(BaseModel):
    windows: list[Window] = Field(min_length=1, max_length=500)


def score_windows(windows):
    b = state["bundle"]
    if b is None:
        raise HTTPException(503, "model not loaded")
    X = np.array([[getattr(w, f) for f in b["features"]] for w in windows], dtype=float)
    raw = -b["model"].score_samples(X)                    # higher = more abnormal
    out = []
    for w, s in zip(windows, raw):
        reasons = []
        if s >= b["threshold"]:
            reasons.append("model: unusual combination of events")
        if w.max_severity >= b["high_severity_rule"]:
            reasons.append("rule: high-severity finding (>= %g)" % b["high_severity_rule"])
        z = (float(s) - b["threshold"]) / b["scale"]
        risk = 1.0 / (1.0 + math.exp(-max(min(z, 50), -50)))      # 0.5 at the alert threshold
        out.append({"anomaly_score": round(float(s), 5), "risk": round(risk, 4),
                    "is_anomaly": bool(reasons), "reasons": reasons})
    return out


@app.get("/health")
def health():
    ok = state["bundle"] is not None
    return {"status": "ok" if ok else "loading", "model_loaded": ok, "model_version": state["version"],
            "trained_at": state["bundle"]["trained_at"] if ok else None}


@app.get("/model")
def model_info():
    if state["bundle"] is None:
        raise HTTPException(503, "model not loaded")
    b = state["bundle"]
    return {"model_version": state["version"], "trained_at": b["trained_at"], "features": b["features"],
            "threshold": b["threshold"], "metrics": b["metrics"]}


@app.post("/score")
def score(w: Window):
    return {"model_version": state["version"], **score_windows([w])[0]}


@app.post("/score/batch")
def score_batch(batch: Batch):
    return {"model_version": state["version"], "results": score_windows(batch.windows)}
