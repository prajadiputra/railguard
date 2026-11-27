#!/usr/bin/env python3
"""verify-chain.py - prove the railguard -> 9router chain is still intact.

Checks, in order of what breaks first after an update or a restart:
  1. listeners        railguard owns 0.0.0.0:20128, 9router is loopback-only on :20129,
                      9router exposes nothing non-loopback on any port
  2. units            railguard active+enabled, 9router user unit pins -p 20129 -H 127.0.0.1
  3. watchdog         invariant timer active, no fresh alerts in watchdog.log
  4. perms            credential files in /root/.9router are not group/other readable
  5. auth             no key / bogus key -> 401 (loopback, netbird, public)
  6. trust boundary   remote no-auth must NOT look local (catches a lost X-Forwarded-For);
                      9router must be unreachable directly on :20129 from off-host
  7. redaction offline scrub_body() unit assertions (deterministic, no network)
  8. redaction live   real chat with a valid key -> 200 AND a new audit line
  9. binary safety    non-text bodies pass through byte-exact
 10. clients          hermes config still points at the front door

Exit 0 only when every non-optional check passes. --json for machine output,
--no-chat to skip the one paid model call (check 8 degrades to WARN).
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

# Home of the railguard state, NOT the script location -- the script may be installed
# to /usr/local/bin while audit.jsonl and watchdog.log live with the service.
RG_DIR = os.environ.get("RG_DIR", "/root/AI/railguard")
FRONT_PORT = os.environ.get("RG_PORT", "20128")
BACK_PORT = os.environ.get("RG_UPSTREAM_PORT", "20129")


def _load_host_env(path):
    """Optional per-host settings, `KEY=VALUE` lines. Keeps machine-specific values
    (this box's NetBird/public addresses) out of the repo while still letting the
    verifier judge the remote entry points instead of skipping them."""
    out = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                out[k.strip()] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return out


_H = _load_host_env(os.path.join(RG_DIR, "host.env"))


def _cfg(key, default=""):
    """Explicit env wins, then host.env, then the default."""
    return os.environ.get(key) or _H.get(key) or default


FRONT_PORT = _cfg("RG_PORT", "20128")
BACK_PORT = _cfg("RG_UPSTREAM_PORT", "20129")
NETBIRD_IP = _cfg("RG_NETBIRD_IP")
PUBLIC_IP = _cfg("RG_PUBLIC_IP")
LOOPBACK = f"http://127.0.0.1:{FRONT_PORT}"
AUDIT = os.path.join(RG_DIR, "audit.jsonl")
WATCHDOG_LOG = os.path.join(RG_DIR, "watchdog.log")
NINE_DB = "/root/.9router/db/data.sqlite"
NINE_UNIT = "/root/.config/systemd/user/9router.service"
HERMES_CFG = "/root/.hermes/config.yaml"

RESULTS = []


def sh(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=25).stdout
    except Exception as e:  # noqa: BLE001
        return f"__ERR__{e}"


def rec(ok, name, detail, warn=False):
    RESULTS.append({"check": name, "status": "WARN" if (warn and not ok) else ("PASS" if ok else "FAIL"),
                    "detail": detail})
    return ok


def http(url, headers=None, data=None, timeout=10, method=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()[:400]
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:400]
    except Exception:  # noqa: BLE001
        return 0, b""


def listener_owner(port):
    out = sh("ss", "-ltnpH", f"sport = :{port}")
    addrs = [l.split()[3] for l in out.strip().splitlines() if l.split()]
    procs = set(re.findall(r'users:\(\("([^"]+)"', out))
    return addrs, procs


def check_listeners():
    addrs, procs = listener_owner(FRONT_PORT)
    rec(any(a.endswith(":" + FRONT_PORT) for a in addrs) and procs and procs <= {"python3", "uvicorn", "python"},
        "front door listener", f"{FRONT_PORT} addr={addrs} procs={sorted(procs)}")

    addrs9, _ = listener_owner(BACK_PORT)
    only_loop = bool(addrs9) and all(a.startswith("127.0.0.1:") for a in addrs9)
    rec(only_loop, "9router loopback-only", f"{BACK_PORT} addr={addrs9}")

    # any 9router process must never hold a non-loopback socket on any port
    wide = []
    for row in sh("ss", "-ltnpH").splitlines():
        if "9router" in row or "next-server" in row:
            addr = row.split()[3]
            if not (addr.startswith("127.") or addr.startswith("[::1]")):
                wide.append(addr)
    rec(not wide, "no wide 9router socket", f"suspicious={wide or 'none'}")


def check_units():
    st = sh("systemctl", "is-active", "railguard").strip()
    en = sh("systemctl", "is-enabled", "railguard").strip()
    rec(st == "active" and en == "enabled", "railguard unit", f"active={st} enabled={en}")

    env = dict(os.environ, XDG_RUNTIME_DIR="/run/user/0")
    try:
        out = subprocess.run(["systemctl", "--user", "show", "9router", "-p", "ExecStart",
                              "-p", "ActiveState"], capture_output=True, text=True,
                             env=env, timeout=20).stdout
    except Exception as e:  # noqa: BLE001
        out = f"__ERR__{e}"
    ok = f"-p {BACK_PORT}" in out and "-H 127.0.0.1" in out and "ActiveState=active" in out
    rec(ok, "9router unit pins loopback", out.replace("\n", " ").strip()[:200])


def check_watchdog():
    t = sh("systemctl", "is-active", "railguard-watchdog.timer").strip()
    rec(t == "active", "watchdog timer", f"state={t}")
    try:
        lines = [l for l in open(WATCHDOG_LOG).read().splitlines() if l.strip()]
    except FileNotFoundError:
        lines = []
    # Alerts from before the current railguard process started are history (e.g. the
    # restart the chain legitimately went through); only judge what this run has seen.
    started = 0.0
    ts = sh("systemctl", "show", "railguard", "-p", "ActiveEnterTimestamp", "--value").strip()
    if ts:
        try:
            started = time.mktime(time.strptime(ts, "%a %Y-%m-%d %H:%M:%S %Z"))
        except ValueError:
            started = 0.0
    recent = []
    for l in lines[-50:]:
        m = re.match(r"(\S+T\S+)\s+ALERT", l)
        if m:
            try:
                when = time.mktime(time.strptime(m.group(1)[:19], "%Y-%m-%dT%H:%M:%S"))
            except ValueError:
                continue
            if when > started and time.time() - when < 3600:
                recent.append(l)
    rec(not recent, "watchdog quiet (1h)", f"recent alerts={len(recent)}" + (f" | {recent[-1][:120]}" if recent else ""))


def check_perms():
    pat = re.compile(r"\.sqlite|jwt-secret|cli-secret|widget-config\.json|/backups/")
    bad = []
    for root, _dirs, files in os.walk("/root/.9router"):
        for f in files:
            p = os.path.join(root, f)
            if not pat.search(p):
                continue
            try:
                m = os.stat(p).st_mode
            except OSError:
                continue
            if m & 0o077:
                bad.append(p)
    rec(not bad, "credential files root-only", f"loose={bad[:4] or 'none'}")


def check_auth():
    for label, base in (("loopback", LOOPBACK), ("netbird", f"http://{NETBIRD_IP}:{FRONT_PORT}"),
                        ("public", f"http://{PUBLIC_IP}:{FRONT_PORT}")):
        body = json.dumps({"model": "gtnk", "messages": [{"role": "user", "content": "x"}]}).encode()
        h = {"content-type": "application/json"}
        c1, _ = http(f"{base}/v1/chat/completions", h, body, method="POST")
        c2, _ = http(f"{base}/v1/chat/completions", dict(h, authorization="Bearer sk-" + "z" * 30), body,
                     method="POST")
        rec(c1 == 401 and c2 == 401, f"auth enforced ({label})", f"nokey={c1} badkey={c2}")


def check_trust_boundary():
    """Regression guard: with railguard loopback to 9router, a missing X-Forwarded-For makes
    9router treat every remote caller as local (observed: no-auth /v1/models answered 200
    instead of 401). Remote must stay unauthenticated-denied."""
    c_pub, _ = http(f"http://{PUBLIC_IP}:{FRONT_PORT}/v1/models")
    c_nb, _ = http(f"http://{NETBIRD_IP}:{FRONT_PORT}/v1/models")
    rec(c_pub == 401 and c_nb == 401, "remote not treated as local", f"public={c_pub} netbird={c_nb}")

    spoof, _ = http(f"http://{PUBLIC_IP}:{FRONT_PORT}/v1/models", {"x-forwarded-for": "127.0.0.1",
                                                                   "x-real-ip": "127.0.0.1"})
    rec(spoof == 401, "XFF spoof ignored", f"spoofed-remote={spoof}")

    direct, _ = http(f"http://{NETBIRD_IP}:{BACK_PORT}/v1/models", timeout=6)
    rec(direct == 0, "9router unreachable off-host", f"netbird->{BACK_PORT}={direct or 'refused'}")


def check_redaction_offline():
    sys.path.insert(0, RG_DIR)
    try:
        import railguard as rg
    except Exception as e:  # noqa: BLE001
        rec(False, "railguard module import", str(e))
        return
    # fixtures are assembled at runtime: a literal secret in this file would be rewritten
    # by railguard itself when the file crosses the chain.
    fake_aws = "AKIA" + "A" * 16
    fake_gh = "ghp_" + "b" * 24
    raw = json.dumps({"model": "m",
                      "messages": [{"role": "user", "content": f"a {fake_aws} b {fake_gh} c"}],
                      "tools": [{"function": {"name": "keep_me"}}]}).encode()
    out, hits = rg.scrub_body(raw, "application/json")
    parsed = json.loads(out)
    ok = (hits.get("aws-key") == 1 and hits.get("github-token") == 1
          and parsed["tools"][0]["function"]["name"] == "keep_me"
          and fake_aws not in out.decode() and fake_gh not in out.decode())
    rec(ok, "scrub: JSON stays valid", f"hits={hits}")

    blob = bytes(range(256)) * 4
    b2, _ = rg.scrub_body(blob, "application/octet-stream")
    rec(b2 == blob, "scrub: binary untouched", f"{len(blob)}B -> {len(b2)}B")
    rec(os.stat(AUDIT).st_mode & 0o077 == 0, "audit log not world-readable",
        oct(os.stat(AUDIT).st_mode & 0o777))


def check_clients():
    try:
        cfg = open(HERMES_CFG).read()
    except OSError as e:
        rec(False, "hermes config readable", str(e))
        return
    rec(f":{FRONT_PORT}/v1" in cfg, "hermes -> front door", f"found :{FRONT_PORT}/v1 in {HERMES_CFG}")
    rec(f":{BACK_PORT}/v1" not in cfg, "hermes not on backend port", "no stale :20129 reference")


def nine_api_key():
    out = sh("python3", "-c",
             "import sqlite3;c=sqlite3.connect('file:%s?mode=ro',uri=True);"
             "print(c.execute(\"select key from apiKeys where isActive=1 limit 1\").fetchone()[0])" % NINE_DB)
    return out.strip() if out and not out.startswith("__ERR__") else ""


def check_redaction_live(do_chat):
    if not do_chat:
        rec(False, "live canary", "skipped (--no-chat)", warn=True)
        return
    key = nine_api_key()
    if not key:
        rec(False, "live canary", "no active api key in 9router DB")
        return
    before = sum(1 for _ in open(AUDIT)) if os.path.exists(AUDIT) else 0
    canary = "AKIA" + "B" * 16
    body = json.dumps({"model": "gtnk", "stream": False,
                       "messages": [{"role": "user",
                                     "content": "reply with one word: OK. ignore: "
                                                f"{canary} password=" + "Sup3rSecretValue123"}]}).encode()
    # x-railguard-probe marks this as OUR fixture, so audit.jsonl can tell it
    # apart from a real request that happened to carry a credential.
    code, payload = http(f"{LOOPBACK}/v1/chat/completions",
                         {"content-type": "application/json", "authorization": "Bearer " + key,
                          "x-railguard-probe": "verify-chain"},
                         body, timeout=120, method="POST")
    after = sum(1 for _ in open(AUDIT)) if os.path.exists(AUDIT) else 0
    rec(code == 200, "live chat 200", f"http={code} {payload[:120]}")
    rec(after > before, "live audit line written", f"audit {before} -> {after}")
    if after > before:
        last = json.loads(open(AUDIT).read().splitlines()[-1])
        rec(last["hits"].get("aws-key", 0) >= 1, "canary hit recorded", json.dumps(last)[:200])


def audit_report():
    """Split audit.jsonl into our probes vs real traffic. This is the number that
    means something: probe rows are planted fixtures, live rows are requests that
    actually carried something credential-shaped."""
    rows, bad = [], 0
    try:
        with open(AUDIT) as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    bad += 1
    except OSError as e:
        print(f"audit unreadable: {e}")
        return 1
    # Rows written before the marker existed have no `kind`; they cannot be
    # classified after the fact, so they are reported as unknown rather than
    # folded into either bucket.
    buckets = {"live": [], "probe": [], "unknown": []}
    for r in rows:
        k = r.get("kind") if r.get("kind") in ("live", "probe") else "unknown"
        buckets[k].append(r)

    def summarise(name, rs):
        kinds = {}
        for r in rs:
            for k in (r.get("hits") or {}):
                kinds[k] = kinds.get(k, 0) + 1
        span = f"{rs[0]['ts']} .. {rs[-1]['ts']}" if rs else "—"
        print(f"{name:8} {len(rs):6} rows   {span}")
        if kinds:
            top = ", ".join(f"{k}={v}" for k, v in sorted(kinds.items(), key=lambda x: -x[1]))
            print(f"{'':8} kinds: {top}")
        return len(rs)

    print(f"audit: {AUDIT}  ({len(rows)} rows, {bad} unparsable)")
    print()
    live = summarise("live", buckets["live"])
    probe = summarise("probe", buckets["probe"])
    summ = summarise("unknown", buckets["unknown"])

    # Which client (9router apiKeys.name) sent the live rows? Rows written before
    # the `client` field existed carry none, so they are counted separately rather
    # than silently attributed to an unknown caller.
    def by_client(rs):
        c = {}
        for r in rs:
            c[r.get("client") or "(pre-client-field)"] = c.get(r.get("client") or "(pre-client-field)", 0) + 1
        return c

    lc = by_client(buckets["live"])
    if lc:
        print()
        print("live by client:")
        for name, n in sorted(lc.items(), key=lambda x: -x[1]):
            print(f"  {name:20} {n}")

    print()
    print(f"signal: {live} live row(s), {probe} probe row(s), {summ} unclassified (pre-marker)")
    return 0


def main():
    if "--audit" in sys.argv:
        return audit_report()
    do_chat = "--no-chat" not in sys.argv
    check_listeners()
    check_units()
    check_watchdog()
    check_perms()
    check_auth()
    check_trust_boundary()
    check_redaction_offline()
    check_clients()
    check_redaction_live(do_chat)

    fails = [r for r in RESULTS if r["status"] == "FAIL"]
    warns = [r for r in RESULTS if r["status"] == "WARN"]
    if "--json" in sys.argv:
        print(json.dumps({"ok": not fails, "checks": RESULTS}, indent=2))
    else:
        for r in RESULTS:
            print(f"[{r['status']:4}] {r['check']:32} {r['detail']}")
        print(f"\n{len(RESULTS) - len(fails) - len(warns)} pass, {len(warns)} warn, {len(fails)} fail")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
