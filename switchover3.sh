#!/bin/bash
# Railguard switchover v3 -- accounts for the user systemd unit 9router.service (Restart=always, -p 20128).
#   before: 9router @ 0.0.0.0:20128 (public front door), respawned by user unit
#   after : railguard @ 0.0.0.0:20128 (only front door) -> 9router @ 127.0.0.1:20129 (user unit, loopback)
set -u
RG=/root/AI/railguard
LOG=$RG/switchover.log
RES=$RG/switchover3.json
AUDIT=$RG/audit.jsonl
UNIT=/root/.config/systemd/user/9router.service
SYSUNIT=/etc/systemd/system/railguard.service
exec >>"$LOG" 2>&1
echo "=== $(date -Is) switchover v3 start"
cd "$RG" || exit 1

PY=/usr/bin/python3
OLD=20128
NEW=20129
PRE=20131
SU() { XDG_RUNTIME_DIR=/run/user/0 systemctl --user "$@"; }

wait_http() {  # $1=url $2=secs
  for _ in $(seq 1 "$2"); do
    c=$(curl -s -o /dev/null -m 3 -w '%{http_code}' "$1" 2>/dev/null)
    [ "$c" != "000" ] && { echo "$c"; return 0; }
    sleep 1
  done
  echo "000"
}

wait_port_free() {  # $1=port
  for _ in $(seq 1 20); do
    ss -ltnH "sport = :$1" | grep -q . || return 0
    sleep 1
  done
  return 1
}

rollback() {
  echo "ROLLBACK: $1"
  SU stop 9router >/dev/null 2>&1
  cp -f "$RG/9router.service.orig" "$UNIT"
  SU daemon-reload >/dev/null 2>&1
  pkill -f "railguard:app" 2>/dev/null
  systemctl stop railguard >/dev/null 2>&1
  rm -f "$SYSUNIT"
  systemctl daemon-reload >/dev/null 2>&1
  SU start 9router >/dev/null 2>&1
  h=$(wait_http "http://127.0.0.1:$OLD/v1/models" 45)
  echo "rollback: 9router user unit on :$OLD -> $h"
  printf '{"result":"rolled_back","reason":"%s","ts":"%s","restored_http":"%s"}\n' "$1" "$(date -Is)" "$h" >"$RES"
  exit 1
}

CANARY="AKIA$(printf 'A%.0s' {1..16})"  # runtime-assembled: no secret-shaped literal in the repo
KEY=$($PY - <<'PYEOF'
import sqlite3
c = sqlite3.connect('file:/root/.9router/db/data.sqlite?mode=ro', uri=True)
print(c.execute("select key from apiKeys where name='HWIN'").fetchone()[0])
PYEOF
)
[ -n "$KEY" ] || rollback "cannot read api key from 9router DB"

# ---------- pre-flight: railguard boots + scrubs + audits (port $PRE, safe, nothing else touched) ----------
cd "$RG" || exit 1
RG_UPSTREAM="http://127.0.0.1:$NEW" RG_AUDIT="$AUDIT" \
  setsid nohup "$PY" -m uvicorn railguard:app --app-dir "$RG" --host 127.0.0.1 --port "$PRE" \
  --log-level warning >>"$RG/railguard-$PRE.log" 2>&1 &
pre=$(wait_http "http://127.0.0.1:$PRE/__health" 25)
if [ "$pre" != "200" ]; then
  pkill -f "railguard:app"
  echo "PREFLIGHT health=$pre"; sed -n '1,40p' "$RG/railguard-$PRE.log"
  rollback "railguard preflight failed (health $pre)"
fi
lb=$(wc -l <"$AUDIT" 2>/dev/null || echo 0)
curl -s -o /dev/null -m 15 -X POST "http://127.0.0.1:$PRE/v1/chat/completions" -H 'content-type: application/json' \
  -d '{"model":"x","messages":[{"role":"user","content":"preflight ${CANARY} password=PreflightSecret123456"}]}'
la=$(wc -l <"$AUDIT" 2>/dev/null || echo 0)
[ "$la" -gt "$lb" ] || { pkill -f "railguard:app"; rollback "preflight: scrub/audit did not fire"; }
echo "preflight ok: $(tail -1 "$AUDIT")"
pkill -f "railguard:app" 2>/dev/null
sleep 1

# ---------- 1. point the existing user unit at loopback:20129 and restart it ----------
cp -f "$UNIT" "$RG/9router.service.before-v3"
cp -f "$RG/9router.service" "$UNIT"
SU daemon-reload >/dev/null 2>&1 || rollback "systemctl --user daemon-reload failed"
SU restart 9router >/dev/null 2>&1 || rollback "systemctl --user restart 9router failed"
c9=$(wait_http "http://127.0.0.1:$NEW/v1/models" 60)
case "$c9" in 200|401) echo "9router internal :$NEW up (http $c9)";; *) echo "9router log:"; tail -20 "$RG/9router-$NEW.log" 2>/dev/null; SU status 9router --no-pager 2>&1 | head -20; rollback "9router not answering on :$NEW (http $c9)";; esac
bind9=$(ss -ltnH "sport = :$NEW" | awk '{print $4}' | tr '\n' ' ')
echo "9router bind: $bind9"
case "$bind9" in *0.0.0.0*|*'[::]'*) rollback "9router still bound wide ($bind9)";; esac
pkill -f "node-24 --dns-result-order=ipv4first /root/.local/lib/node_modules/9router/cli.js --tray --skip-update -p $OLD" 2>/dev/null
wait_port_free "$OLD" || rollback ":$OLD still occupied after stopping old 9router"

# ---------- 2. railguard becomes the public front door as a system service ----------
cp -f "$RG/railguard.service" "$SYSUNIT"
systemctl daemon-reload >/dev/null 2>&1
systemctl start railguard >/dev/null 2>&1 || { systemctl status railguard --no-pager 2>&1 | head -20; rollback "could not start railguard.service"; }
rg=$(wait_http "http://127.0.0.1:$OLD/v1/models" 30)
if [ "$rg" != "200" ]; then
  journalctl -u railguard --no-pager 2>/dev/null | tail -25
  rollback "railguard not serving :$OLD (http $rg)"
fi
echo "front door bind: $(ss -ltnH "sport = :$OLD" | awk '{print $4}' | tr '\n' ' ')"

# ---------- 3. canary: real chat through the chain ----------
b=$(wc -l <"$AUDIT" 2>/dev/null || echo 0)
canary=$(curl -s -m 90 -o "$RG/canary.out" -w '%{http_code}' \
  -X POST "http://127.0.0.1:$OLD/v1/chat/completions" \
  -H 'content-type: application/json' -H "authorization: Bearer $KEY" \
  -d '{"model":"gtnk","stream":false,"messages":[{"role":"user","content":"reply with one word: OK. data: ${CANARY} password=CanarySecret123456"}]}')
a=$(wc -l <"$AUDIT" 2>/dev/null || echo 0)
echo "canary http $canary, audit delta $((a-b))"
[ "$canary" = "200" ] || { echo "canary body:"; head -c 400 "$RG/canary.out"; rollback "canary chat failed (http $canary)"; }
[ "$a" -gt "$b" ] || rollback "canary produced no audit line"
echo "canary audit: $(tail -1 "$AUDIT")"

# ---------- 4. remote entry points ----------
nb=$(curl -s -o /dev/null -m 8 -w '%{http_code}' "http://100.66.15.76:$OLD/v1/models")
pub=$(curl -s -o /dev/null -m 8 -w '%{http_code}' "http://45.127.35.99:$OLD/v1/models")
echo "remote noauth: netbird=$nb public=$pub"
[ "$nb" = "000" ] && rollback "netbird entry not answering through railguard"
w9=$(curl -s -o /dev/null -m 5 -w '%{http_code}' "http://100.66.15.76:$NEW/v1/models")
echo "9router direct from netbird ip (expect 000, loopback-only): $w9"

printf '{"result":"ok","ts":"%s","front_door":"0.0.0.0:%s","9router":"127.0.0.1:%s","canary_http":"%s","audit_delta":%s,"netbird_noauth":"%s","public_noauth":"%s","9router_direct_netbird":"%s"}\n' \
  "$(date -Is)" "$OLD" "$NEW" "$canary" "$((a-b))" "$nb" "$pub" "$w9" >"$RES"
echo "=== $(date -Is) switchover v3 done"
