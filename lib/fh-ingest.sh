#!/usr/bin/env bash
# fh-ingest.sh — fetch GH Archive hours, run free-tier detectors, queue candidates.
# Called by 'ghprowl firehose ingest'.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/fh-lib.sh"

# ---- usage ------------------------------------------------------------------
usage(){
  cat <<EOF
ghprowl firehose ingest — pull GH Archive hours, run free detectors, queue candidates

  --hours N    Number of archive hours to process (default: catch up to now)
  --dry-run    Print what would be fetched; zero writes, zero network calls
  --help       This message

Config: GP_FH_WINDOW_HOURS, GP_FH_PANIC_WINDOW_MIN, GP_FH_NAME_PATTERNS,
        GP_FH_ENABLE_D4, GP_FH_KEEP_RAW, GP_FH_MAX_DISK_MB
EOF
}

# ---- argument parsing -------------------------------------------------------
DRY_RUN=0
REQUESTED_HOURS=0  # 0 means "catch up to now"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --hours) REQUESTED_HOURS="${2:-0}"; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "fh-ingest: unknown option: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

fh_lock
fh_config_load
fh_first_run
fh_db_init

# ---- determine the ingestion window -----------------------------------------
# Cursor is the last hour we successfully ingested. The archive has roughly
# a 1-hour delay; the latest available hour is typically (now - 1h) UTC.
NOW_HOUR=$(date -u +%Y-%m-%d-%H)
LATEST_HOUR=$(date -u -d '2 hours ago' +%Y-%m-%d-%H)  # safe margin for archive delay

# Helper: advance a YYYY-MM-DD-HH cursor by N hours. The YYYY-MM-DD-HH format
# is NOT valid date(1) input (the -HH looks like a timezone offset), so we
# split into components, construct YYYY-MM-DD HH:00:00, and reformat output.
fh_hour_advance(){
  local h="$1" n="${2:-1}"
  local yyyy=${h:0:4} mm=${h:5:2} dd=${h:8:2} hh=${h:11:2}
  date -u -d "${yyyy}-${mm}-${dd} ${hh}:00:00 UTC + ${n} hour" +%Y-%m-%d-%H 2>/dev/null
}

if [[ -f "$FH_CURSOR" ]]; then
  CURSOR=$(cat "$FH_CURSOR")
else
  # First run: start from the beginning of our correlation window so D1
  # can correlate from the very first hour ingested.
  CURSOR=$(date -u -d "${GP_FH_WINDOW_HOURS} hours ago" +%Y-%m-%d-%H)
fi

# Build the list of hours to fetch. Cursor is the LAST hour successfully ingested,
# so we start from the hour AFTER it.
TO_FETCH=()
CURRENT=$(fh_hour_advance "$CURSOR" 1)
if (( REQUESTED_HOURS > 0 )); then
  for ((i=0; i<REQUESTED_HOURS; i++)); do
    TO_FETCH+=("$CURRENT")
    CURRENT=$(fh_hour_advance "$CURRENT" 1) || break
  done
else
  # Catch up: fetch from cursor+1 to latest available
  while [[ "$CURRENT" < "$LATEST_HOUR" || "$CURRENT" == "$LATEST_HOUR" ]]; do
    TO_FETCH+=("$CURRENT")
    CURRENT=$(fh_hour_advance "$CURRENT" 1) || break
    # Safety: never fetch more than 48 hours in a single run (catch-up after
    # a long outage should be gradual, not a single marathon).
    (( ${#TO_FETCH[@]} >= 48 )) && break
  done
fi

if (( ${#TO_FETCH[@]} == 0 )); then
  log "ingest: nothing to fetch (cursor=$CURSOR, latest available=$LATEST_HOUR)"
  echo "firehose ingest: up to date (cursor: $CURSOR, latest available: $LATEST_HOUR)"
  exit 0
fi

# ---- disk check (before any download) ---------------------------------------
if (( DRY_RUN )); then
  echo "DRY-RUN: would fetch ${#TO_FETCH[@]} hours: ${TO_FETCH[0]} .. ${TO_FETCH[-1]}"
  echo "DRY-RUN: cursor is $CURSOR, latest available hour is $LATEST_HOUR"
  echo "DRY-RUN: zero writes, zero network calls performed"
  exit 0
fi

if ! fh_disk_check; then
  echo "firehose ingest: disk full — stopping"
  exit 0
fi

# ---- ingest loop ------------------------------------------------------------
TOTAL_EVENTS=0
TOTAL_CANDIDATES=0
FETCHED=0
MISSED=0

for hour in "${TO_FETCH[@]}"; do
  YYYY=${hour:0:4}
  MM=${hour:5:2}
  DD=${hour:8:2}
  URL="https://data.gharchive.org/${YYYY}-${MM}-${DD}-${hour:11:2}.json.gz"
  RAW_FILE="$FH_DIR/${hour}.json.gz"

  log "ingest: fetching $hour from gharchive.org"

  # Fetch the archive hour. 404 is normal — some hours have gaps.
  HTTP_CODE=$(curl -sL -o "$RAW_FILE" -w '%{http_code}' -m 120 "$URL" 2>/dev/null || echo "000")

  if [[ "$HTTP_CODE" != "200" ]]; then
    log "ingest: $hour returned HTTP $HTTP_CODE — skipping (archive gap)"
    rm -f "$RAW_FILE"
    MISSED=$((MISSED + 1))
    # Cursor advances past the gap regardless — retrying forever on a 404
    # is worse than a gap in the window (see spec §9).
    echo "$hour" > "$FH_CURSOR"
    continue
  fi

  # Decompress and feed to the detector. gharchive uses gzip.
  DETECT_OUT=$(zcat "$RAW_FILE" 2>/dev/null | python3 "$SCRIPT_DIR/fh-detect.py" 2>>"$LOG")
  log "ingest: $hour — $DETECT_OUT"

  # Parse the detector summary for logging
  if [[ "$DETECT_OUT" =~ events=([0-9]+).*pushes=([0-9]+).*candidates=([0-9]+) ]]; then
    TOTAL_EVENTS=$((TOTAL_EVENTS + ${BASH_REMATCH[1]}))
    TOTAL_CANDIDATES=$((TOTAL_CANDIDATES + ${BASH_REMATCH[3]}))
  fi

  # Clean up raw unless retention is enabled
  if (( GP_FH_KEEP_RAW == 0 )); then
    rm -f "$RAW_FILE"
  fi

  echo "$hour" > "$FH_CURSOR"
  FETCHED=$((FETCHED + 1))
done

# ---- evict old pushes outside the correlation window ------------------------
CUTOFF_TS=$(date -u -d "${GP_FH_WINDOW_HOURS} hours ago" +%s)
sqlite3 "$FH_DB" "DELETE FROM pushes WHERE last_ts < $CUTOFF_TS;" 2>/dev/null || true
sqlite3 "$FH_DB" "DELETE FROM seen_actors WHERE first_ts < $CUTOFF_TS;" 2>/dev/null || true

log "ingest: DONE — ${FETCHED} hours fetched, ${MISSED} missed, ${TOTAL_EVENTS} events, ${TOTAL_CANDIDATES} candidates queued"
echo "firehose ingest: ${FETCHED} hours fetched, ${MISSED} missed, ${TOTAL_EVENTS} events, ${TOTAL_CANDIDATES} candidates queued"
