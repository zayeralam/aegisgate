#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${CIPHRA_BASE_URL:-http://127.0.0.1:8787}"
API_KEY="${CIPHRA_API_KEY:?Set CIPHRA_API_KEY to a cg_live_... key}"

echo "1) Health & Readiness"
curl -sS "$BASE_URL/api/health"
echo ""
curl -sS "$BASE_URL/api/ready"
echo ""

echo "2) DLP Redaction Request"
curl -sS -X POST "$BASE_URL/v1/chat/completions" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $API_KEY" \
  -d '{
    "model": "gpt-4o-mini",
    "messages": [{"role": "user", "content": "Customer AWS key AKIAIOSFODNN7EXAMPLE and PAN ABCDE1234F"}]
  }'
echo ""
