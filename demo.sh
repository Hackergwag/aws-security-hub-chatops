#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"

echo "=== AWS Security Hub ChatOps Demo ==="

# Load local configuration
if [ -f .env ]; then
    set -a
    source .env
    set +a
fi

# Start LocalStack
docker start localstack >/dev/null 2>&1 || true

echo "[1/5] Waiting for LocalStack..."
until curl -sf http://localhost:4566/_localstack/health >/dev/null; do
    sleep 3
done

# Run tests
echo "[2/5] Running SOAR tests..."
.venv/bin/python tests/test_soar_engine.py

# Build Lambda package
echo "[3/5] Building Lambda package..."
rm -rf build/package build/soar-handler.zip
mkdir -p build/package

python3 -m pip install --quiet --target build/package requests
cp lambda/handler.py lambda/soar_engine.py build/package/

(cd build/package && zip -qr ../soar-handler.zip .)

# Deploy infrastructure
echo "[4/5] Deploying infrastructure..."
export AWS_PROFILE=localstack
export AWS_DEFAULT_REGION=eu-west-1

terraform -chdir=terraform init -input=false
terraform -chdir=terraform apply -auto-approve -input=false

# Configure Slack webhook if provided
if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then
    aws lambda update-function-configuration \
        --function-name security-hub-soar-remediator \
        --endpoint-url=http://localhost:4566 \
        --environment "Variables={LOCALSTACK_ENDPOINT=http://localhost:4566,AUDIT_BUCKET=bobby-security-logs-demo-2026,SLACK_WEBHOOK_URL=$SLACK_WEBHOOK_URL}" \
        >/dev/null
fi

echo "[5/5] Demo infrastructure deployed."
echo "Lambda: security-hub-soar-remediator"
echo "Event bus: security-hub-soar-event-bus"
echo "Audit bucket: bobby-security-logs-demo-2026"
echo "=== Demo setup complete ==="
