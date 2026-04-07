# Demo commands for the security reverse proxy (PowerShell).
# Run: 1) python run_origin.py (terminal 1)
#      2) python run_proxy.py (terminal 2)
# Then run these commands.

$PROXY = "http://127.0.0.1:8081"

Write-Host "=== Allowed: GET /health ==="
Invoke-RestMethod -Uri "$PROXY/health" -Method Get

Write-Host "`n=== Allowed: POST /echo (JSON) ==="
Invoke-RestMethod -Uri "$PROXY/echo" -Method Post -ContentType "application/json" -Body '{"test": "data"}'

Write-Host "`n=== Blocked: Multipart without boundary (E1) ==="
try {
    Invoke-RestMethod -Uri "$PROXY/upload" -Method Post -ContentType "multipart/form-data" -Body "invalid body"
} catch {
    $_.Exception.Response.StatusCode.value__
    $_.ErrorDetails.Message
}

Write-Host "`n=== Blocked: Suspicious Content-Type (E2) ==="
try {
    Invoke-RestMethod -Uri "$PROXY/echo" -Method Post -Headers @{"Content-Type"="multipart/form-data; boundary=`${malicious}"} -Body "body"
} catch {
    $_.Exception.Response.StatusCode.value__
    $_.ErrorDetails.Message
}
