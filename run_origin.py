#!/usr/bin/env python3
"""Run the origin demo server on port 8001."""

import uvicorn

if __name__ == "__main__":
    uvicorn.run(
        "origin_app.main:app",
        host="127.0.0.1",
        port=8001,
        reload=False,
    )
