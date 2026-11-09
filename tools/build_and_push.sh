#!/usr/bin/env bash
# Run ON the EC2 host (Session Manager), from the folder where services.zip was unzipped:
#   sudo bash build_and_push.sh
set -euo pipefail
REGION="${REGION:-us-east-1}"
PROJECT="${PROJECT:-secureapp}"
TAG="${TAG:-latest}"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
REGISTRY="${ACCOUNT}.dkr.ecr.${REGION}.amazonaws.com"

aws ecr get-login-password --region "$REGION" | docker login --username AWS --password-stdin "$REGISTRY"
for svc in ml-service dashboard-backend dashboard-frontend; do
  docker build -t "${REGISTRY}/${PROJECT}/${svc}:${TAG}" "$svc"
  docker push "${REGISTRY}/${PROJECT}/${svc}:${TAG}"
done
echo "All images pushed."
