#!/usr/bin/env python3
"""Run the reverse proxy on port 8081."""

import uvicorn

if __name__ == "__main__":
    uvicorn.run(
        "proxy_app.main:app",
        host="0.0.0.0",
        port=8081,
        reload=False,
    )
