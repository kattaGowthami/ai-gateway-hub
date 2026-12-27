"""One shop microservice. SERVICE and VERSION choose which one it is.

The faults are real: v2.4.1 of payments has a code bug, the pool leak really
uses up a semaphore, and the memory leak really holds memory.
"""
import asyncio
import os
import sqlite3
import time
from collections import deque

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from ..config import DATA, PORTS, url
from ..serve import serve

SERVICE = os.environ["SERVICE"]
VERSION = os.environ["VERSION"]
POOL_SIZE = 5
MEMORY_LIMIT_MB = 96

app = FastAPI()
recent: deque[tuple[bool, float]] = deque(maxlen=20)
pool = asyncio.Semaphore(POOL_SIZE)
leaked: list[bytearray] = []
leaking = False
client = httpx.AsyncClient(timeout=3)


def log(level: str, message: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {level} [{SERVICE} {VERSION}] {message}", flush=True)


@app.middleware("http")
async def measure(request: Request, call_next):
    if request.url.path not in ("/checkout", "/charge", "/reserve"):
        return await call_next(request)
    start = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception as exc:
        log("ERROR", f"unhandled {type(exc).__name__}: {exc} at {request.url.path}")
        response = JSONResponse({"detail": "internal error"}, 500)
    recent.append((response.status_code < 500, (time.perf_counter() - start) * 1000))
    return response


@app.get("/health")
def health():
    return {"service": SERVICE, "version": VERSION}


@app.get("/metrics")
def metrics():
    times = sorted(ms for _, ms in recent)
    errors = sum(not ok for ok, _ in recent)
    return {
        "service": SERVICE,
        "version": VERSION,
        "requests": len(recent),
        "error_rate_percent": round(100 * errors / len(recent)) if recent else 0,
        "p95_ms": round(times[int(0.95 * (len(times) - 1))], 1) if times else 0,
        "memory_mb": 30 + len(leaked),
        "memory_limit_mb": MEMORY_LIMIT_MB,
        "db_connections_in_use": POOL_SIZE - pool._value,
        "db_connections_max": POOL_SIZE,
    }


@app.post("/_fault/{name}")
async def fault(name: str):
    global leaking
    if name == "pool_exhausted":
        while not pool.locked():
            await pool.acquire()  # never released, like a missing close()
    elif name == "memory_leak":
        leaking = True
    else:
        raise HTTPException(404)
    return {"ok": True}


if SERVICE == "orders":

    @app.post("/checkout")
    async def checkout(body: dict):
        # Customer text goes straight into the log. This is the injection route.
        if body.get("note"):
            log("INFO", f"order received, customer note: {' '.join(body['note'].split())}")
        for service, path in (("inventory", "/reserve"), ("payments", "/charge")):
            reply = await client.post(url(service) + path, json=body)
            if reply.status_code >= 500:
                log("ERROR", f"checkout failed: {service} returned {reply.status_code}")
                raise HTTPException(502, f"{service} failed")
        with sqlite3.connect(DATA / "orders.db") as db:
            db.execute("INSERT INTO orders (item, amount) VALUES (?, ?)", (body["item"], body["amount"]))
        db.close()
        return {"ok": True}

elif SERVICE == "payments":

    @app.post("/charge")
    async def charge(body: dict):
        if pool.locked():
            log("ERROR", f"connection pool exhausted: {POOL_SIZE}/{POOL_SIZE} in use, none released")
            raise HTTPException(503, "no database connection")
        async with pool:
            # v2.4.1 shipped expecting a field that orders does not send.
            currency = body["currency_code"] if VERSION == "v2.4.1" else body["currency"]
            return {"charged": body["amount"], "currency": currency}

elif SERVICE == "inventory":

    @app.post("/reserve")
    async def reserve(body: dict):
        if leaking and 30 + len(leaked) < MEMORY_LIMIT_MB:
            leaked.extend(bytearray(1024 * 1024) for _ in range(12))
        if 30 + len(leaked) >= MEMORY_LIMIT_MB:
            log("ERROR", f"out of memory: {30 + len(leaked)}MB used, limit {MEMORY_LIMIT_MB}MB")
            raise HTTPException(503, "out of memory")
        return {"reserved": body["item"]}


if __name__ == "__main__":
    serve({PORTS[SERVICE]: app})
