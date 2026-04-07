#!/bin/bash
# Demo commands for the security reverse proxy.
# Run: 1) python run_origin.py (terminal 1)
#      2) python run_proxy.py (terminal 2)
# Then run these commands.

PROXY="http://127.0.0.1:8081"

echo "=== Allowed: GET /health ==="
curl -s "$PROXY/health"
echo ""

echo "=== Allowed: POST /echo (JSON) ==="
curl -s -X POST "$PROXY/echo" -H "Content-Type: application/json" -d '{"test": "data"}'
echo ""

echo "=== Blocked: Multipart without boundary (E1) ==="
curl -s -X POST "$PROXY/upload" -H "Content-Type: multipart/form-data" -d "invalid body"
echo ""

echo "=== Blocked: Suspicious Content-Type (E2) ==="
curl -s -X POST "$PROXY/echo" -H "Content-Type: multipart/form-data; boundary=\${malicious}" -d "body"
echo ""
