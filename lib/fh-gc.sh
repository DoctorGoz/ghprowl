#!/usr/bin/env bash
# fh-gc.sh — firehose garbage collection: TTL eviction, vacuum, disk enforcement, log rotation.
# Called by 'ghprowl firehose gc'.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/fh-lib.sh"

usage(){
  cat <<EOF
ghprowl firehose gc — reclaim disk, evict expired rows, vacuum

  -n           Dry-run: report what would be removed, make no changes
  --help       This message

Eviction rules:
  - pushes rows older than GP_FH_WINDOW_HOURS (default 24)
  - seen_actors rows older than GP_FH_WINDOW_HOURS
  - candidates in 'dead' or 'skipped' state older than 48h
  - raw archive files when over disk cap (oldest first)
  - findings are NEVER deleted by gc
EOF
}

DRY_RUN=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    -n) DRY_RUN=1 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "fh-gc: unknown option: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

fh_lock
fh_config_load
fh_db_init

CUTOFF_TS=$(date -u -d "${GP_FH_WINDOW_HOURS} hours ago" +%s)
CANDIDATE_CUTOFF=$(date -u -d '48 hours ago' +%s)
NOW=$(date -u +%Y-%m-%dT%H:%M:%SZ)

# ---- count current state ----------------------------------------------------
PUSHES_BEFORE=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM pushes;" 2>/dev/null || echo 0)
CANDIDATES_BEFORE=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE state NOT IN ('dead','skipped');" 2>/dev/null || echo 0)
DEAD_BEFORE=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE state IN ('dead','skipped') AND created_ts < $CANDIDATE_CUTOFF;" 2>/dev/null || echo 0)
ACTORS_BEFORE=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM seen_actors;" 2>/dev/null || echo 0)

# ---- disk usage -------------------------------------------------------------
DISK_MB=$(du -sm "$FH_DIR" 2>/dev/null | awk '{print $1}')
DISK_PCT=$(( DISK_MB * 100 / GP_FH_MAX_DISK_MB ))

# ---- evict TTL-expired pushes and actors ------------------------------------
if (( DRY_RUN )); then
  EVICT_PUSHES=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM pushes WHERE last_ts < $CUTOFF_TS;" 2>/dev/null || echo 0)
  EVICT_ACTORS=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM seen_actors WHERE first_ts < $CUTOFF_TS;" 2>/dev/null || echo 0)
  echo "DRY-RUN: gc would evict $EVICT_PUSHES pushes and $EVICT_ACTORS actors (TTL ${GP_FH_WINDOW_HOURS}h)"
  echo "DRY-RUN: would remove $DEAD_BEFORE dead/skipped candidates older than 48h"
  echo "DRY-RUN: disk ${DISK_MB} MB / ${GP_FH_MAX_DISK_MB} MB cap (${DISK_PCT}%)"
  echo "DRY-RUN: zero writes performed"
  exit 0
fi

sqlite3 "$FH_DB" "DELETE FROM pushes WHERE last_ts < $CUTOFF_TS;" 2>/dev/null || true
sqlite3 "$FH_DB" "DELETE FROM seen_actors WHERE first_ts < $CUTOFF_TS;" 2>/dev/null || true
sqlite3 "$FH_DB" "DELETE FROM candidates WHERE state IN ('dead','skipped') AND created_ts < $CANDIDATE_CUTOFF;" 2>/dev/null || true

PUSHES_AFTER=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM pushes;" 2>/dev/null || echo 0)
ACTORS_AFTER=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM seen_actors;" 2>/dev/null || echo 0)

log "gc: evicted $((PUSHES_BEFORE - PUSHES_AFTER)) pushes, $((ACTORS_BEFORE - ACTORS_AFTER)) actors, $((DEAD_BEFORE - ( $(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE state IN ('dead','skipped') AND created_ts < $CANDIDATE_CUTOFF;" 2>/dev/null || echo 0) ))) dead candidates"

# ---- vacuum (reclaim space from deleted rows) -------------------------------
sqlite3 "$FH_DB" "PRAGMA optimize;" 2>/dev/null || true

# ---- log rotation (self-limiting, same as ghprowl-lib.sh's log()) -----------
LOG_FILE="$LOG"
if [[ -f "$LOG_FILE" ]]; then
  LOG_SZ=$(stat -c%s "$LOG_FILE" 2>/dev/null || echo 0)
  LOG_MAX_BYTES=$(( GP_LOG_MAX_KB * 1024 ))
  if (( LOG_SZ > LOG_MAX_BYTES )); then
    tail -n 1000 "$LOG_FILE" > "$LOG_FILE.rot" 2>/dev/null && mv "$LOG_FILE.rot" "$LOG_FILE"
    log "gc: rotated log (was $(( LOG_SZ / 1024 )) KB)"
  fi
fi

# ---- clear tmp scratch directory --------------------------------------------
rm -rf "$FH_TMP"/* 2>/dev/null || true

# ---- disk cap: drop oldest raw files if over cap ----------------------------
DISK_AFTER=$(du -sm "$FH_DIR" 2>/dev/null | awk '{print $1}')
if (( DISK_AFTER > GP_FH_MAX_DISK_MB )); then
  log "gc: disk ${DISK_AFTER} MB still over cap ${GP_FH_MAX_DISK_MB} — dropping oldest raw archive files"
  # List .json.gz files by mtime, oldest first, delete until under cap or none left
  find "$FH_DIR" -maxdepth 1 -name '*.json.gz' -type f -printf '%T@ %p\n' 2>/dev/null \
    | sort -n | while read -r ts path; do
      DISK_NOW=$(du -sm "$FH_DIR" 2>/dev/null | awk '{print $1}')
      (( DISK_NOW <= GP_FH_MAX_DISK_MB )) && break
      rm -f "$path"
      log "gc: dropped $(basename "$path") — disk was ${DISK_NOW} MB"
    done
fi

DISK_FINAL=$(du -sm "$FH_DIR" 2>/dev/null | awk '{print $1}')
log "gc: DONE — pushes ${PUSHES_AFTER}, candidates ${CANDIDATES_BEFORE}, disk ${DISK_FINAL} MB"
echo "firehose gc: pushes ${PUSHES_AFTER}, disk ${DISK_FINAL} MB / ${GP_FH_MAX_DISK_MB} MB cap (${DISK_PCT}%)"
