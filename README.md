# Security Reverse Proxy

A Python reverse proxy with Equifax-inspired security rules. Every request is inspected before forwarding to the origin. The proxy can **ALLOW**, **BLOCK** (403), or **RATE_LIMIT** (429) requests based on configurable rules.

## Features

- **Pass-through proxy**: Forwards allowed requests to origin (GET, POST, multipart, etc.)
- **Multipart rules (E1–E4)**: Boundary validation, suspicious Content-Type detection, strict parsing, sensitive endpoint handling
- **Rate limiting (B1–B2)**: Per-IP, per-endpoint limits; temporary block after repeated violations
- **Structured JSON logs**: Every request logged with `decision`, `reasons`, `request_id`

## Project Structure

```
proxy_app/
  main.py         # FastAPI entry, catch-all route
  config.py       # Ports, origin URL, thresholds
  forwarder.py    # Forward requests to origin
  inspector.py    # Rule engine
  rules.py        # E1–E4 rule definitions
  ratelimit.py    # Per-IP counters, denylist
  logging_utils.py
  models.py       # Decision dataclass

origin_app/
  main.py         # Demo origin server (health, echo, upload)

tests/
  test_rules.py
  test_proxy_integration.py
```

## Requirements

- Python 3.11+
- Dependencies: `fastapi`, `uvicorn`, `httpx`, `starlette`, `pytest`, `pytest-asyncio`

## Setup

```bash
# Create virtual environment (recommended)
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux/Mac:
# source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

## How to Run

### 1. Start the origin server (Terminal 1)

```bash
python run_origin.py
```

Origin runs on `http://127.0.0.1:8001`.

### 2. Start the proxy (Terminal 2)

```bash
python run_proxy.py
```

Proxy runs on `http://127.0.0.1:8081`.

### 3. Send requests to the proxy (not to the origin)

All client traffic goes to `http://127.0.0.1:8081`. The proxy forwards allowed requests to the origin.

## Demo Commands

### Allowed requests

```bash
# Normal GET
curl http://127.0.0.1:8081/health

# JSON POST
curl -X POST http://127.0.0.1:8081/echo -H "Content-Type: application/json" -d '{"test": "data"}'

# Valid multipart upload
curl -X POST http://127.0.0.1:8081/upload \
  -F "file=@somefile.txt" \
  -F "field1=value1"
```

### Blocked requests

```bash
# Multipart without boundary (E1_BOUNDARY_MISSING)
curl -X POST http://127.0.0.1:8081/upload \
  -H "Content-Type: multipart/form-data" \
  -d "invalid body"

# Suspicious Content-Type (E2_SUSPICIOUS_CONTENT_TYPE)
curl -X POST http://127.0.0.1:8081/echo \
  -H "Content-Type: multipart/form-data; boundary=\${malicious}" \
  -d "body"
```

### Rate limiting

```bash
# Send many requests quickly (adjust REQUESTS_PER_MINUTE in config for faster demo)
for i in {1..70}; do curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8081/health; done
# After threshold: 429
```

## Configuration

Environment variables (optional):

| Variable | Default | Description |
|----------|---------|-------------|
| `PROXY_PORT` | 8081 | Proxy listen port |
| `ORIGIN_URL` | http://127.0.0.1:8001 | Origin server URL |
| `REQUESTS_PER_MINUTE` | 60 | Rate limit per IP/endpoint |
| `BLOCK_VIOLATIONS_THRESHOLD` | 5 | BLOCKs before temporary deny |
| `BLOCK_DURATION_SECONDS` | 300 | Temporary block duration |
| `BOUNDARY_MIN_LENGTH` | 10 | Min multipart boundary length |
| `BOUNDARY_MAX_LENGTH` | 200 | Max multipart boundary length |
| `CONTENT_TYPE_MAX_LENGTH` | 256 | Max Content-Type header length |

## Rule IDs

| ID | Description |
|----|-------------|
| E1_BOUNDARY_MISSING | Multipart without valid boundary or boundary not in body |
| E2_SUSPICIOUS_CONTENT_TYPE | Suspicious chars/patterns in Content-Type (e.g. `${`, `%{`) |
| E3_CONTENT_TYPE_PARSE_FAIL | Invalid Content-Type format |
| E4_STRICT_MODE_APPLIED | Sensitive endpoint (.action, .do) – stricter thresholds |
| B1_RATE_LIMIT_EXCEEDED | Too many requests per minute |
| B2_TEMPORARY_BLOCK | IP temporarily blocked due to repeated violations |

## Log Output

Each request produces a JSON log line:

```json
{
  "timestamp": "2025-02-20T12:00:00.000Z",
  "request_id": "550e8400-e29b-41d4-a716-446655440000",
  "client_ip": "127.0.0.1",
  "method": "POST",
  "path": "/upload",
  "content_type": "multipart/form-data",
  "content_length": 123,
  "decision": "BLOCK",
  "reasons": ["E1_BOUNDARY_MISSING"],
  "processing_time_ms": 0.5
}
```

## Tests

```bash
# Unit tests (no origin needed)
pytest tests/test_rules.py -v

# Integration tests (origin must be running on 8001)
pytest tests/test_proxy_integration.py -v -m integration
```

## License

Course project – educational use.
