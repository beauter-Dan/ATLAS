"""Demo mode: runs ATLAS CORE *inside this process* on a throw-away SQLite database seeded with synthetic data.
No server, no network. Collectors and experiments use offline fake transports, so nothing can contact a real host."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import httpx

DEMO_PASSWORD = "SyntheticPass123!"
DEMO_USERS = ["admin1", "approver1", "approver2", "analyst1", "viewer1"]


def find_core() -> Path:
    cands = [os.environ.get("ATLAS_CORE_PATH", ""), str(Path(__file__).resolve().parents[2] / "ATLAS-CORE"), str(Path.cwd() / "ATLAS-CORE"), str(Path.cwd().parent / "ATLAS-CORE")]
    for c in cands:
        if c and (Path(c) / "app" / "main.py").exists():
            return Path(c).resolve()
    raise RuntimeError("Demo mode needs ATLAS-CORE next to ATLAS-TUI (or set ATLAS_CORE_PATH).")


def offline_transports(collectors):
    """Synthetic network layer: answers locally, never opens a socket."""
    t = collectors.Transports()
    t.dns = lambda h: {"A": ["203.0.113.10"], "CNAME": ["cdn.example.test."]}
    t.rdap = lambda d: {"ldhName": d, "status": ["active"], "events": [{"eventAction": "expiration", "eventDate": "2030-01-01"}]}
    t.ct = lambda d: [d, f"api.{d}", f"admin.{d}"]
    t.tls = lambda h, port=443: {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "issuer": "CN=Synthetic CA", "subject": f"CN={h}",
                                 "not_before": "2025-01-01T00:00:00+00:00", "not_after": "2030-01-01T00:00:00+00:00", "san": [h], "verified": True, "verify_error": None}
    t.resolve = lambda h: ["93.184.216.34"]

    def http(url):
        if "/orders/" in url and url.rsplit("/", 1)[-1].isdigit():
            return {"url": url, "status": 401, "headers": {}, "body": "please sign in"}           # anonymous caller is refused
        if url.endswith("/openapi.json"):
            return {"url": url, "status": 200, "headers": {}, "body": json.dumps({"paths": {"/orders/{order_id}": {"get": {"summary": "Get order", "security": [{"bearer": []}]}}, "/checkout": {"post": {"summary": "Checkout"}}}})}
        if url.endswith(("swagger.json", "api-docs")):
            return {"url": url, "status": 404, "headers": {}, "body": ""}
        return {"url": url, "status": 200, "headers": {"server": "nginx/1.18.0", "x-frame-options": "DENY"}, "body": "<html><head><title>Synthetic Shop</title></head></html>"}
    t.http = http

    def http_with(url, headers):
        """Designated test accounts. /orders/1001 is protected correctly; /orders/1002 deliberately is not (so the demo shows a violation)."""
        tok = headers.get("Authorization", "")
        if url.endswith("/orders/1001"):
            return {"url": url, "status": 200 if "user-a" in tok else 403, "headers": {}, "body": "order 1001 (synthetic)" if "user-a" in tok else "forbidden"}
        if url.endswith("/orders/1002"):
            return {"url": url, "status": 200, "headers": {}, "body": "order 1002 (synthetic)"}
        return {"url": url, "status": 404, "headers": {}, "body": ""}
    t.http_with = http_with
    return t


def start() -> tuple[httpx.AsyncBaseTransport, str, Path]:
    """Seed a temp database and return (ASGI transport, base_url, db_dir)."""
    core = find_core()
    tmp = Path(tempfile.mkdtemp(prefix="atlas-demo-"))
    url = f"sqlite:///{tmp / 'demo.db'}"
    env = {**os.environ, "ATLAS_DATABASE_URL": url, "ATLAS_RATE_LIMIT_BACKEND": "memory", "ATLAS_ENV": "development", "ATLAS_SQLITE_SERIALIZE": "1"}
    res = subprocess.run([sys.executable, "-m", "scripts.seed_synthetic", "--database-url", url, "--no-report-file"], cwd=core, env=env, capture_output=True, text=True, timeout=240)
    if res.returncode != 0:
        raise RuntimeError("Could not seed the demo database:\n" + res.stderr[-800:])
    os.environ.update({"ATLAS_SQLITE_SERIALIZE": "1", "ATLAS_DATABASE_URL": url, "ATLAS_RATE_LIMIT_BACKEND": "memory", "ATLAS_ENV": "development", "ATLAS_COLLECTOR_MIN_INTERVAL_SECONDS": "0"})
    if str(core) not in sys.path:
        sys.path.insert(0, str(core))
    from app.main import app            # imported only after the environment points at the demo database
    from app.services import collectors
    collectors._transports = offline_transports(collectors)
    return httpx.ASGITransport(app=app), "http://atlas.demo/api/v1", tmp
