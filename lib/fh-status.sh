#!/usr/bin/env bash
# fh-status.sh — firehose dashboard: window, queue, budget, disk, findings.
# Called by 'ghprowl firehose status'.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/fh-lib.sh"

fh_config_load
fh_db_init

# ---- disk -------------------------------------------------------------------
DISK_MB=$(du -sm "$FH_DIR" 2>/dev/null | awk '{print $1}' || echo 0)
DISK_PCT=$(( DISK_MB * 100 / GP_FH_MAX_DISK_MB ))

# ---- db stats ---------------------------------------------------------------
PUSHES=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM pushes;" 2>/dev/null || echo 0)
QUEUED=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE state='queued';" 2>/dev/null || echo 0)
FETCHED=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE state='fetched';" 2>/dev/null || echo 0)
DEAD=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE state IN ('dead','skipped');" 2>/dev/null || echo 0)
ACTORS=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM seen_actors;" 2>/dev/null || echo 0)
FINDINGS=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM findings;" 2>/dev/null || echo 0)
IN_SCOPE=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM findings WHERE attribution LIKE 'in-scope:%';" 2>/dev/null || echo 0)

# ---- candidates by detector -------------------------------------------------
BY_DETECTOR=$(sqlite3 "$FH_DB" \
  "SELECT detector, COUNT(*) FROM candidates WHERE state='queued' GROUP BY detector ORDER BY COUNT(*) DESC;" 2>/dev/null || echo "")

# ---- findings by severity ---------------------------------------------------
BY_SEVERITY=$(sqlite3 "$FH_DB" \
  "SELECT severity, COUNT(*) FROM findings GROUP BY severity ORDER BY COUNT(*) DESC;" 2>/dev/null || echo "")

# ---- budget -----------------------------------------------------------------
BUDGET_REMAINING=0
if [[ -f "$FH_BUDGET_FILE" ]]; then
  BUDGET_REMAINING=$(fh_budget_remaining)
fi

# ---- cursor -----------------------------------------------------------------
CURSOR="(none)"
[[ -f "$FH_CURSOR" ]] && CURSOR=$(cat "$FH_CURSOR")

# ---- API log (last hour) ----------------------------------------------------
CUTOFF=$(( $(date -u +%s) - 3600 ))
API_HOUR=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM api_log WHERE ts > $CUTOFF;" 2>/dev/null || echo 0)

# ---- output -----------------------------------------------------------------
cat <<EOF
=== ghprowl firehose status ===

  Window:    ${GP_FH_WINDOW_HOURS}h correlation, cursor at ${CURSOR}
  Disk:      ${DISK_MB} MB / ${GP_FH_MAX_DISK_MB} MB cap (${DISK_PCT}%)
  Budget:    ${BUDGET_REMAINING} remaining (${API_HOUR} calls last hour, ${GP_FH_API_BUDGET_PER_HOUR}/hr cap)
  Pushes:    ${PUSHES} in window
  Actors:    ${ACTORS} seen
  Queue:     ${QUEUED} queued, ${FETCHED} fetched, ${DEAD} dead/skipped
  Findings:  ${FINDINGS} total, ${IN_SCOPE} attributed to in-scope programs

EOF

if [[ -n "$BY_DETECTOR" ]]; then
  echo "  Queue by detector:"
  echo "$BY_DETECTOR" | while IFS='|' read -r det count; do
    printf "    %-30s %s\n" "$det" "$count"
  done
  echo ""
fi

if [[ -n "$BY_SEVERITY" ]]; then
  echo "  Findings by severity:"
  echo "$BY_SEVERITY" | while IFS='|' read -r sev count; do
    printf "    %-12s %s\n" "$sev" "$count"
  done
  echo ""
fi

# ---- recent findings (last 10) ----------------------------------------------
echo "  Recent findings:"
sqlite3 "$FH_DB" \
  "SELECT severity, attribution, repo_name, file_path, rule, datetime(created_ts, 'unixepoch')
   FROM findings ORDER BY created_ts DESC LIMIT 10;" 2>/dev/null \
  | awk -F'|' '{printf "    [%s] %s  %s/%s  %s  %s\n", $1, $2, $3, $4, $5, $6}' || echo "    (none)"
echo ""
