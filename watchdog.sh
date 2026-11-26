#!/bin/bash
# Railguard watchdog: keeps the invariant "9router is loopback-only on 20129,
# railguard owns 0.0.0.0:20128". An update or a stray CLI launch can break it.
set -u
RG=/root/AI/railguard
LOG=$RG/watchdog.log
SU() { XDG_RUNTIME_DIR=/run/user/0 systemctl --user "$@"; }
alert() { echo "$(date -Is) ALERT $*" >>"$LOG"; }

# 9router must not listen on anything but 127.0.0.1:20129
WIDE=$(ss -ltnH 'sport = :20129' | awk '{print $4}' | grep -v '^127\.0\.0\.1:20129$' | tr '\n' ' ')
if [ -n "$WIDE" ]; then
  alert "9router exposed on [$WIDE] — restarting with loopback bind"
  SU restart 9router >>"$LOG" 2>&1
  sleep 6
  WIDE2=$(ss -ltnH 'sport = :20129' | awk '{print $4}' | grep -v '^127\.0\.0\.1:20129$' | tr '\n' ' ')
  [ -n "$WIDE2" ] && alert "STILL exposed on [$WIDE2] — unit file checked? grep ExecStart ~/.config/systemd/user/9router.service"
fi

# 2. ANY listener owned by a 9router process must be loopback-only, on any port.
#    Catches a post-update feature (tunnel, MITM, extra API server) binding wide.
for pid in $(pgrep -f '9router/cli.js|9router/app|9router-runtime' 2>/dev/null); do
  for addr in $(ss -ltnpH 2>/dev/null | grep "pid=$pid," | awk '{print $4}'); do
    case "$addr" in
      127.*|'[::1]':*) : ;;
      *) alert "9router pid $pid listening on $addr (non-loopback) — review before trusting the chain" ;;
    esac
  done
done

# 3. someone else grabbing 20128 leaves clients talking to a bare 9router (or nothing)
who=$(ss -ltnpH 'sport = :20128' 2>/dev/null | grep -oE 'users:\(\("[^"]+",pid=[0-9]+' | head -1)
case "$who" in
  *python3*) : ;;                                   # railguard, as expected
  *next-server*|*node*)
    alert "9router grabbed the front door :20128 ($who) — killing it and restarting railguard"
    pid=$(echo "$who" | grep -oE 'pid=[0-9]+' | cut -d= -f2)
    [ -n "$pid" ] && kill -9 "$pid" 2>/dev/null
    sleep 2
    systemctl restart railguard >>"$LOG" 2>&1 ;;
esac

# 4. credential files must stay root-only (an update or a new backup file can reset this).
#    Only the secret-bearing paths -- 9router rewrites its own caches as 644 by design.
bad=$(find /root/.9router -maxdepth 2 \( -name '*.sqlite' -o -name '*.sqlite-*' -o -name 'jwt-secret' -o -name 'cli-secret' -o -name 'widget-config.json' -o -path '*/backups/*' \) \
      \( -perm /o+r -o -perm /g+r \) 2>/dev/null | head -5 | tr '\n' ' ')
if [ -n "$bad" ]; then
  alert "credential files readable by others: $bad — re-applying chmod"
  chmod -R go-rwx /root/.9router
fi

# railguard must be up and answering. Retry before alerting: a restart takes a few
# seconds, and a single-shot probe there produces noise instead of signal.
systemctl is-active --quiet railguard || { alert "railguard not active — starting"; systemctl start railguard >>"$LOG" 2>&1; }
probe() {  # $1=path ; echoes the last code after 3 tries over ~12s
  local c=000
  for _ in 1 2 3; do
    c=$(curl -s -o /dev/null -m 6 -w '%{http_code}' "http://127.0.0.1:20128$1")
    case "$1:$c" in
      /__health:200|*/v1/models:200|*/v1/models:401) echo "$c"; return 0 ;;
    esac
    sleep 4
  done
  echo "$c"
}
code=$(probe /__health)
[ "$code" = "200" ] || alert "railguard health=$code (3 tries)"
# and 9router must be reachable *through* it
code9=$(probe /v1/models)
case "$code9" in 200|401) : ;; *) alert "chain broken: /v1/models via railguard=$code9 (3 tries)";; esac
exit 0
