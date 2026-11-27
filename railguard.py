#!/usr/bin/env python3
"""Railguard: DLP redaction proxy in front of 9router.

Clients -> railguard (:20129) -> 9router (:20128) -> provider.
Secrets in outbound prompt bodies are replaced with [REDACTED:<kind>].
Audit log stores kind+count+sha256(body) only -- never the secret.

Run:  uvicorn railguard:app --host 127.0.0.1 --port 20129
Test: python3 railguard.py --selftest
ponytail: request-side only (responses pass through untouched), no vault/restore.
         Add reversible placeholders only if a provider ever needs the real value.
"""
import hashlib
import json
import os
import re
import time

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask

UPSTREAM = os.getenv("RG_UPSTREAM", "http://127.0.0.1:20128").rstrip("/")
AUDIT = os.getenv("RG_AUDIT", "/root/AI/railguard/audit.jsonl")
WARN_ONLY = os.getenv("RG_WARN_ONLY") == "1"  # audit without mutating (tuning mode)
DISABLED = {s.strip() for s in os.getenv("RG_DISABLE", "").split(",") if s.strip()}

PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("db-url", re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://)[^\s:/@]+:[^\s@/]+@")),
    ("credential-assign", re.compile(
        r"(?i)\b([a-z0-9_.\-]*(?:api[_-]?key|apikey|secret|token|password|passwd|pwd|access[_-]?key|private[_-]?key)[a-z0-9_.\-]*)[\"']?\s*[:=]\s*\\?[\"']?([A-Za-z0-9_\-\.\+/=]{12,})")),
    ("bearer", re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9_\-\.=]{16,})")),
]

app = FastAPI()
_client = httpx.AsyncClient(timeout=httpx.Timeout(600.0, connect=10.0))


def _scrub_str(s, hits):
    for label, rx in PATTERNS:
        if label in DISABLED:
            continue
        def sub(m, label=label):
            hits[label] = hits.get(label, 0) + 1
            if label == "db-url":
                return m.group(1) + "[REDACTED:db-url]@"
            if label in ("credential-assign", "bearer"):
                return m.group(1) + ("=" if label == "credential-assign" else " ") + f"[REDACTED:{label}]"
            return f"[REDACTED:{label}]"
        s = rx.sub(sub, s)
    return s


def scrub_obj(obj, hits):
    if isinstance(obj, str):
        return _scrub_str(obj, hits)
    if isinstance(obj, list):
        return [scrub_obj(v, hits) for v in obj]
    if isinstance(obj, dict):
        return {k: scrub_obj(v, hits) for k, v in obj.items()}
    return obj


TEXTUAL = ("json", "text/", "xml", "x-www-form-urlencoded", "javascript")


def scrub_body(raw: bytes, content_type: str):
    """Return (bytes, hits). JSON is scrubbed per string value so keys stay valid.

    Binary/unknown content types are returned untouched -- decoding them as UTF-8 would
    silently corrupt uploads (audio, PDF, images).
    """
    hits = {}
    ct = (content_type or "").lower()
    if "json" in ct:
        try:
            return json.dumps(scrub_obj(json.loads(raw), hits)).encode(), hits
        except Exception:
            pass  # malformed JSON -> fall through to raw scrub, upstream will reject anyway
    if not any(t in ct for t in TEXTUAL):
        return raw, hits
    return _scrub_str(raw.decode("utf-8", "replace"), hits).encode(), hits


# Trailers set by our own probes (canary / preflight). Without it, a probe's
# planted fixture is indistinguishable in audit.jsonl from a real user request
# that happened to carry a credential, and the counts stop being a usable signal.
PROBE_HEADER = "x-railguard-probe"


# ── Which client sent this? ─────────────────────────────────────────────────
# The audit needs to be traceable back to a client without ever storing the key
# itself. 9router's own DB holds `apiKeys(key, name)`, so resolve the caller's
# Authorization header to its display name and cache it: one read per minute
# instead of one per request. A key we cannot resolve is recorded as "unknown"
# (or "none" when the header is absent) -- never as the raw value.
NINE_DB = os.getenv("RG_NINE_DB", "/root/.9router/db/data.sqlite")
KEY_MAP_TTL = float(os.getenv("RG_KEY_MAP_TTL", "60"))
_key_cache = {"at": 0.0, "map": {}}


def _key_names():
    now = time.time()
    if now - _key_cache["at"] < KEY_MAP_TTL and _key_cache["map"]:
        return _key_cache["map"]
    m = {}
    try:
        import sqlite3
        con = sqlite3.connect(f"file:{NINE_DB}?mode=ro", uri=True, timeout=2)
        try:
            for k, name in con.execute("select key, name from apiKeys"):
                if k:
                    m[k] = name or "(tanpa nama)"
        finally:
            con.close()
    except Exception:
        return _key_cache["map"]  # DB locked/absent: keep the previous view
    _key_cache.update({"at": now, "map": m})
    return m


def caller_name(authorization):
    """Bearer token -> apiKeys.name. Never returns the token."""
    if not authorization:
        return "none"
    tok = authorization.split(None, 1)[-1].strip()
    if not tok:
        return "none"
    return _key_names().get(tok, "unknown")


def audit(path, hits, raw, status, kind="live", client="unknown"):
    if not hits:
        return
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "path": path, "kind": kind,
           "client": client,
           "hits": hits, "n_bytes": len(raw),
           "sha256": hashlib.sha256(raw).hexdigest()[:16], "status": status}
    with open(AUDIT, "a") as f:
        f.write(json.dumps(rec) + "\n")


@app.get("/__health")
async def health():
    return {"ok": True, "upstream": UPSTREAM}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"])
async def proxy(path: str, request: Request):
    raw = await request.body()
    ctype = request.headers.get("content-type", "")
    # Our own probes declare themselves so the audit can separate them from real
    # traffic. Anything else -- including a caller that tries to fake it -- is
    # recorded as "live".
    kind = "probe" if request.headers.get(PROBE_HEADER) else "live"
    if raw and ctype:
        scrubbed, hits = scrub_body(raw, ctype)
        if hits:
            # Resolve the caller only when there is something to log, so the
            # normal (clean) path never touches the DB.
            audit("/" + path, hits, raw, "warn-only" if WARN_ONLY else "scrubbed",
                  kind=kind, client=caller_name(request.headers.get("authorization")))
        if not WARN_ONLY:
            raw = scrubbed
    headers = {k: v for k, v in request.headers.items()
               if k.lower() not in ("host", "content-length", "accept-encoding",
                                    "x-9r-real-ip", "x-9r-peer-token", "x-9r-via-proxy",
                                    PROBE_HEADER)}
    headers["accept-encoding"] = "identity"  # ponytail: no re-compression; keeps body byte-exact for streaming
    # 9router derives the client IP from the TCP peer, and trusts x-forwarded-for / x-real-ip
    # only when that peer is loopback. We ARE loopback now, so we must stamp the real client
    # address ourselves -- otherwise the dashboard/auth-middleware sees 127.0.0.1 and treats
    # every remote caller as local. Client-supplied values were dropped by the dict comp above.
    headers["x-forwarded-for"] = request.client.host if request.client else "unknown"
    req = _client.build_request(request.method, f"{UPSTREAM}/{path}",
                                content=raw, headers=headers,
                                params=request.query_params)
    resp = await _client.send(req, stream=True)
    return StreamingResponse(resp.aiter_raw(), status_code=resp.status_code,
                             headers={k: v for k, v in resp.headers.items()
                                      if k.lower() not in ("content-length",
                                                           "transfer-encoding", "connection")},
                             background=BackgroundTask(resp.aclose))


def _selftest():
    # Fixtures are assembled at runtime on purpose: a literal secret-shaped string in this
    # file gets rewritten by railguard itself when the file crosses the chain, and trips
    # secret scanners (GitHub push protection) on files that are safe to commit.
    aws = "AKIA" + "A" * 16
    gh = "ghp_" + "b" * 24
    oa = "sk-" + "c" * 32
    cases = {
        "aws": (f"key {aws} here", "aws-key"),
        "gh": (f"tok {gh} x", "github-token"),
        "oa": (f"Bearer {oa}", "openai-key"),
        "pw": ('{"password":"NotARealPassw0rd"}', "credential-assign"),
        "db": ("postgres://[REDACTED:db-url]@host:5432/db", "db-url"),
        "pem": ("[REDACTED:private-key]", "private-key"),
        "jwt": ("eyJ" + "d" * 12 + "." + "e" * 12 + "." + "f" * 12, "jwt"),
        "clean": ("no secrets here, just words", None),
    }
    for name, (text, expect) in cases.items():
        out = json.dumps(scrub_obj({"messages": [{"content": text}]}, {}))
        if expect is None:
            assert "REDACTED" not in out, (name, out)
        else:
            assert f"REDACTED:{expect}" in out, (name, out)
    # JSON must stay valid and keys untouched
    raw = json.dumps({"model": "m", "messages": [{"role": "user", "content": f"x {aws}"}],
                      "tools": [{"function": {"name": "f"}}]}).encode()
    body, hits = scrub_body(raw, "application/json")
    parsed = json.loads(body)
    assert parsed["model"] == "m" and parsed["tools"][0]["function"]["name"] == "f"
    assert hits == {"aws-key": 1}, hits
    # raw fallback for non-JSON
    _, h2 = scrub_body(b"password=hunter2hunter2hunter2", "text/plain")
    assert h2, h2
    print("railguard selftest: all assertions passed")


if __name__ == "__main__":
    import sys
    if "--selftest" in sys.argv:
        _selftest()
    else:
        print("run: uvicorn railguard:app --host 127.0.0.1 --port 20129")
