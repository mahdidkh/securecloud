import os, sys
os.environ["MODEL_PATH"] = os.environ.get("MODEL_PATH", "model.joblib")
import importlib.util
from fastapi.testclient import TestClient

_spec = importlib.util.spec_from_file_location("ml_app", os.path.join(os.path.dirname(__file__), "..", "ml-service", "app.py"))
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
app = _mod.app

def test_service():
    with TestClient(app) as c:
        assert c.get("/health").json()["model_loaded"] is True
        normal = dict(event_count=3, guardduty_count=0, max_severity=0, mean_severity=0, sg_change_count=0, distinct_event_types=2)
        burst = dict(event_count=20, guardduty_count=14, max_severity=8.0, mean_severity=6.5, sg_change_count=1, distinct_event_types=3)
        single = dict(event_count=2, guardduty_count=1, max_severity=9.0, mean_severity=9.0, sg_change_count=0, distinct_event_types=1)
        assert c.post("/score", json=normal).json()["is_anomaly"] is False
        r = c.post("/score", json=burst).json(); assert r["is_anomaly"] and r["risk"] > 0.5
        r = c.post("/score", json=single).json(); assert r["is_anomaly"] and any("rule" in x for x in r["reasons"])
        assert c.post("/score", json={**normal, "max_severity": 99}).status_code == 422          # input validation
        b = c.post("/score/batch", json={"windows": [normal, burst]}).json()["results"]
        assert [x["is_anomaly"] for x in b] == [False, True]
        print("ML service tests: OK")

if __name__ == "__main__":
    test_service()
