#!/usr/bin/env bash
# Pack the three services in a small zip (a few KB). Upload it to S3, then build the images
# ON the EC2 host: the network inside AWS is fast, your home upload is not.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -f services.zip
find . -name __pycache__ -type d -prune -exec rm -rf {} +
python3 -m zipfile -c services.zip ml-service dashboard-backend dashboard-frontend tools/build_and_push.sh
ls -la services.zip
