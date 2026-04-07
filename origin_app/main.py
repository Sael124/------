"""
Minimal origin server for local testing.
Responds to GET, JSON POST, and multipart upload endpoints.
"""

import traceback
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(title="Origin Demo Server")


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Return error details for debugging."""
    return JSONResponse(
        status_code=500,
        content={"error": str(exc), "traceback": traceback.format_exc()},
    )


@app.get("/", response_class=HTMLResponse)
async def root():
    """דף ראשי שמזהה שזה שרת Origin."""
    return """
    <!DOCTYPE html>
    <html>
    <head><meta charset="utf-8"><title>Origin</title></head>
    <body style="font-family: Arial; text-align: center; padding: 50px;">
        <h1>Origin</h1>
        <p>זהו שרת Origin (השרת המקורי)</p>
    </body>
    </html>
    """


@app.get("/health")
async def health():
    """Health check endpoint."""
    return "ok"


@app.post("/echo")
async def echo(request: Request):
    """Echo back request metadata and body size."""
    body = await request.body()
    return {
        "method": request.method,
        "path": request.url.path,
        "headers": dict(request.headers),
        "body_size": len(body),
    }


@app.post("/upload")
async def upload(request: Request):
    """Accept multipart upload and return field names and file info."""
    try:
        form_data = await request.form()
    except Exception as e:
        return {"error": "form_parse_failed", "detail": str(e)}
    result = {
        "field_names": list(form_data.keys()),
        "files": {},
        "fields": {},
    }
    try:
        for key, value in form_data.items():
            if hasattr(value, "filename") and value.filename:
                content = await value.read()
                result["files"][key] = {
                    "filename": value.filename,
                    "content_type": value.content_type or "application/octet-stream",
                    "size": len(content),
                }
            else:
                result["fields"][key] = str(value)
    except Exception as e:
        return {"error": "form_process_failed", "detail": str(e)}
    return result


def main():
    """Run the origin server."""
    uvicorn.run(app, host="127.0.0.1", port=8001)


if __name__ == "__main__":
    main()
