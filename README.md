# SecureCloud AI - phase 2 (ML, services, dashboard, CI/CD)

Companion code for the "Lab guide part 2" PDF.

| Folder | Content |
|---|---|
| ml/ | Dataset generator and offline training with a quality gate |
| ml-service/ | Private inference API (loads the model from versioned S3 at startup) |
| dashboard-backend/ | Reads collector events from S3, builds windows, asks the ML service |
| dashboard-frontend/ | Static dashboard served by nginx under /dashboard/ |
| terraform/ | Overlay for the phase 1 project: HTTPS with ACM + ECS Fargate services + internal ALB |
| tools/ | Packaging, image build/push (run on the EC2 host), test event generator |
| iam/ | Least-privilege IAM roles as code (disabled in the lab) |
| tests/ | Automated tests (pytest) |
| .gitlab-ci.yml | DevSecOps pipeline |

Local test: `cd ml && pip install -r requirements.txt && python generate_dataset.py && python train.py`
then `MODEL_PATH=ml/model.joblib pytest tests -q`.
