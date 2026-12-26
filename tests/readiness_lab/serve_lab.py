"""Run the packaged ASGI app unchanged, sampling its in-process admission counters."""

import asyncio
import json
import os
from pathlib import Path
import sys
import time

import uvicorn

sys.path.insert(0, "/app")
from app.main import SCAN_LIMITER, SCAN_REGISTRY, app


async def serve():
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8080, access_log=False))
    task = asyncio.create_task(server.serve())
    tmp = Path("/tmp/admission.new")
    while not task.done():
        tmp.write_text(json.dumps({
            "pid": os.getpid(), "at": time.monotonic(),
            "active": len(SCAN_LIMITER._active), "waiting": len(SCAN_LIMITER._waiting),
            "retained": len(SCAN_REGISTRY._jobs),
        }))
        tmp.replace("/tmp/admission.json")
        await asyncio.sleep(0.05)
    await task


if __name__ == "__main__":
    asyncio.run(serve())
