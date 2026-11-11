"""End-to-end test: fake S3 (moto) with collector events + a real ML service process."""
import json, os, subprocess, sys, time, uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import boto3, httpx
from moto import mock_aws

HERE = os.path.dirname(__file__)
os.environ.update(AWS_ACCESS_KEY_ID="x", AWS_SECRET_ACCESS_KEY="x", AWS_DEFAULT_REGION="us-east-1",
                  EVENTS_BUCKET="events-bucket-test", ML_URL="http://127.0.0.1:8765", CACHE_SECONDS="0")
import importlib.util


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def put_event(s3, when, source, name="", severity=None, etype="x"):
    rec = {"id": str(uuid.uuid4()), "time": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "source": source,
           "type": etype, "severity": severity, "event_name": name, "detail": {}}
    s3.put_object(Bucket="events-bucket-test", Key=f"raw/{when:%Y/%m/%d}/{rec['id']}.json", Body=json.dumps(rec).encode())


def test_dashboard():
    env = dict(os.environ, MODEL_PATH=os.environ.get("MODEL_PATH", "model.joblib"))
    ml = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--port", "8765", "--app-dir",
                           os.path.join(HERE, "..", "ml-service")], env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(40):
            try:
                if httpx.get("http://127.0.0.1:8765/health").json()["model_loaded"]: break
            except Exception: time.sleep(0.5)
        with mock_aws():
            s3 = boto3.client("s3", region_name="us-east-1"); s3.create_bucket(Bucket="events-bucket-test")
            now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
            quiet = now - timedelta(minutes=40)
            for i in range(3): put_event(s3, quiet + timedelta(seconds=10 * i), "aws.ec2", "CreateTags")
            burst = now - timedelta(minutes=2)
            for i in range(12): put_event(s3, burst + timedelta(seconds=i), "aws.guardduty", "", 8.0, "GuardDuty Finding")
            from fastapi.testclient import TestClient
            app = load_module("dash_app", os.path.join(HERE, "..", "dashboard-backend", "app.py"))
            c = TestClient(app.app)
            assert c.get("/dashboard-api/health").json()["status"] == "ok"
            s = c.get("/dashboard-api/summary").json()
            assert s["events_total"] == 15 and s["anomalous_windows"] >= 1, s
            ws = c.get("/dashboard-api/windows").json()["windows"]
            assert any(w["ml"]["is_anomaly"] for w in ws) and any(not w["ml"]["is_anomaly"] for w in ws)
            assert len(c.get("/dashboard-api/events?limit=5").json()) == 5
            print("summary:", {k: s[k] for k in ("events_total", "windows_total", "anomalous_windows", "max_risk")})

            # Verify AI Attack Storytelling & Incident APIs
            inc_list = c.get("/dashboard-api/incidents").json()
            assert len(inc_list) >= 1
            inc_id = inc_list[0]["incident_id"]
            story = c.get(f"/dashboard-api/incidents/{inc_id}").json()
            assert "investigation_questions" in story
            assert "what_happened" in story["investigation_questions"]
            assert len(story["timeline"]["timeline"]) >= 1

            # Verify Analyst Status Workflow Update
            patch_res = c.patch(f"/dashboard-api/incidents/{inc_id}/status", json={"status": "INVESTIGATING", "note": "Triage in progress"}).json()
            assert patch_res["status"] == "INVESTIGATING"

            # Verify Analyst Audit Trail persisted in database
            trail = c.get(f"/dashboard-api/incidents/{inc_id}/audit-trail").json()
            assert len(trail) >= 1
            assert trail[0]["new_status"] == "INVESTIGATING"
            assert "Triage in progress" in trail[0]["note"]

            # Verify AI Attack Story generation endpoint (with graceful fallback when AI unavailable)
            with patch.object(app.AttackStoryGenerator, "generate_story", side_effect=app.GroqConfigurationError("No key")):
                ai_fallback_res = c.post(f"/dashboard-api/incidents/{inc_id}/ai-story?force_refresh=true").json()
                assert ai_fallback_res["is_ai_generated"] is False
                assert "ai_fallback_notice" in ai_fallback_res
                assert "what_happened" in ai_fallback_res["investigation_questions"]

                # Verify /api/incidents/{incident_id}/generate-story endpoint alias
                gen_res = c.post(f"/api/incidents/{inc_id}/generate-story?force_refresh=true").json()
                assert gen_res["is_ai_generated"] is False

            # Verify 404 on unknown incident
            assert c.post("/dashboard-api/incidents/unknown-id/ai-story").status_code == 404

            app.ML_URL = "http://127.0.0.1:1"                       # ML down: dashboard must keep working
            s2 = c.get("/dashboard-api/summary").json()
            assert s2["events_total"] == 15 and "unreachable" in s2["model_version"]
            print("Dashboard backend tests: OK")
    finally:
        ml.terminate()


if __name__ == "__main__":
    test_dashboard()
