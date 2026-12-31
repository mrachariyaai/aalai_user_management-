#!/usr/bin/env bash
# AALAI platform local runner.
#   scripts/dev.sh start|stop|status|restart [name...]
# Services come from scripts/services.conf (name|port|module), started in file order and
# stopped in reverse. Logs: var/logs/<name>.log. PIDs: var/run/<name>.pid. Only processes this
# script started (matched by PID file and command line) are ever stopped.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY="$ROOT/.venv/bin/python"
CONF="$ROOT/scripts/services.conf"
LOG_DIR="$ROOT/var/logs"
RUN_DIR="$ROOT/var/run"
HEALTH_TIMEOUT_S=15

usage() { echo "usage: $0 start|stop|status|restart [name...]" >&2; exit 2; }

entries() { grep -Ev '^[[:space:]]*(#|$)' "$CONF"; }

# Conf lines for the named services (all when none are named), in conf order.
select_entries() {
  local all; all="$(entries)"
  if [ $# -eq 0 ]; then echo "$all"; return; fi
  for n in "$@"; do
    echo "$all" | grep -q "^$n|" || { echo "unknown service: $n" >&2; exit 2; }
  done
  echo "$all" | while IFS='|' read -r name port module; do
    for n in "$@"; do
      if [ "$n" = "$name" ]; then echo "$name|$port|$module"; fi
    done
  done
}

# The PID this script started for a service, if that process is still the service.
pid_of() {
  local name=$1 module=$2 pidfile="$RUN_DIR/$1.pid" pid
  [ -f "$pidfile" ] || return 0
  pid="$(cat "$pidfile")"
  if [ -r "/proc/$pid/cmdline" ] && tr '\0' ' ' <"/proc/$pid/cmdline" | grep -q -- "-m $module"; then
    echo "$pid"
  fi
}

healthy() { curl -fsS -o /dev/null --max-time 1 "http://127.0.0.1:$1/healthz" 2>/dev/null; }

start_one() {
  local name=$1 port=$2 module=$3 pid
  pid="$(pid_of "$name" "$module")"
  if [ -n "$pid" ]; then echo "$name: already running (pid $pid)"; return 0; fi
  if healthy "$port"; then
    echo "$name: port $port is already served by a process this script did not start" >&2; return 1
  fi
  # "cd; cmd &" (not "cd && cmd &"): only the command itself is backgrounded, so $! is its PID.
  (cd "$ROOT"; nohup "$PY" -m "$module" >>"$LOG_DIR/$name.log" 2>&1 & echo $! >"$RUN_DIR/$name.pid")
  pid="$(cat "$RUN_DIR/$name.pid")"
  for _ in $(seq 1 $((HEALTH_TIMEOUT_S * 10))); do
    if healthy "$port"; then echo "$name: up on :$port (pid $pid)"; return 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$RUN_DIR/$name.pid"
      echo "$name: exited during start; see $LOG_DIR/$name.log" >&2; return 1
    fi
    sleep 0.1
  done
  echo "$name: not healthy after ${HEALTH_TIMEOUT_S}s; see $LOG_DIR/$name.log" >&2
  return 1
}

stop_one() {
  local name=$1 module=$3 pid
  pid="$(pid_of "$name" "$module")"
  if [ -z "$pid" ]; then rm -f "$RUN_DIR/$name.pid"; echo "$name: not running"; return 0; fi
  kill -TERM "$pid"
  for _ in $(seq 1 100); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$pid" 2>/dev/null; then kill -KILL "$pid"; fi
  rm -f "$RUN_DIR/$name.pid"
  echo "$name: stopped"
}

status_one() {
  local name=$1 port=$2 module=$3 pid
  pid="$(pid_of "$name" "$module")"
  if [ -n "$pid" ] && healthy "$port"; then echo "$name: up (pid $pid, :$port)"
  elif [ -n "$pid" ]; then echo "$name: down (pid $pid running but /healthz failing)"
  else echo "$name: down"
  fi
}

each() {  # each <fn> <reverse:0|1> [name...]
  local fn=$1 reverse=$2; shift 2
  local lines; lines="$(select_entries "$@")"
  if [ "$reverse" = 1 ]; then lines="$(echo "$lines" | tac)"; fi
  while IFS='|' read -r name port module; do
    if [ -n "$name" ]; then "$fn" "$name" "$port" "$module"; fi
  done <<<"$lines"
}

start() {
  mkdir -p "$LOG_DIR" "$RUN_DIR"
  "$PY" "$ROOT/scripts/gen_service_keys.py"
  "$PY" "$ROOT/scripts/migrate_all.py" --env dev
  each start_one 0 "$@"
}

[ $# -ge 1 ] || usage
cmd=$1; shift
case "$cmd" in
  start) start "$@" ;;
  stop) each stop_one 1 "$@" ;;
  status) each status_one 0 "$@" ;;
  restart) each stop_one 1 "$@"; start "$@" ;;
  *) usage ;;
esac
