#!/usr/bin/env bash
# fh-findings.sh — review firehose findings locally.
# Called by 'ghprowl firehose findings'.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/fh-lib.sh"

usage(){
  cat <<EOF
ghprowl firehose findings — review findings locally

  --since D       Show findings since date D (default: all). D can be:
                  YYYY-MM-DD, "24h", "7d", "all"
  --attributed    Show only in-scope findings (attributed to known programs)
  --severity S    Filter by severity: critical, high, medium, low
  --limit N       Max rows to show (default: 50)
  --help          This message

All findings stay local — no outbound reporting in v1.
EOF
}

SINCE="all"
ATTRIBUTED_ONLY=0
SEVERITY_FILTER=""
LIMIT=50

while [[ $# -gt 0 ]]; do
  case "$1" in
    --since) SINCE="${2:-all}"; shift ;;
    --attributed) ATTRIBUTED_ONLY=1 ;;
    --severity) SEVERITY_FILTER="${2:-}"; shift ;;
    --limit) LIMIT="${2:-50}"; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "fh-findings: unknown option: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

fh_config_load
fh_db_init

# Build the WHERE clause
WHERE="1=1"

case "$SINCE" in
  all) ;;
  24h)  CUTOFF=$(date -u -d '24 hours ago' +%s); WHERE="$WHERE AND created_ts > $CUTOFF" ;;
  7d)   CUTOFF=$(date -u -d '7 days ago'  +%s); WHERE="$WHERE AND created_ts > $CUTOFF" ;;
  *)    # Assume YYYY-MM-DD format
        CUTOFF=$(date -u -d "$SINCE" +%s 2>/dev/null || echo 0)
        if (( CUTOFF > 0 )); then
          WHERE="$WHERE AND created_ts > $CUTOFF"
        fi ;;
esac

if (( ATTRIBUTED_ONLY )); then
  WHERE="$WHERE AND attribution LIKE 'in-scope:%'"
fi

if [[ -n "$SEVERITY_FILTER" ]]; then
  WHERE="$WHERE AND severity='$SEVERITY_FILTER'"
fi

# Count
TOTAL=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM findings WHERE $WHERE;" 2>/dev/null || echo 0)

echo "=== firehose findings: $TOTAL matching ==="

if (( TOTAL == 0 )); then
  exit 0
fi

# Show findings
printf '%-8s %-16s %-40s %-30s %-20s %s\n' SEVERITY ATTRIBUTION REPO FILE RULE DATE
printf '%.0s-' {1..140}; echo ''

sqlite3 "$FH_DB" \
  "SELECT severity, attribution, repo_name, file_path, rule, datetime(created_ts, 'unixepoch')
   FROM findings WHERE $WHERE
   ORDER BY created_ts DESC LIMIT $LIMIT;" 2>/dev/null \
  | awk -F'|' '{printf "%-8s %-16s %-40s %-30s %-20s %s\n", $1, $2, $3, $4, $5, $6}'

echo ""
echo "Showing $LIMIT of $TOTAL. Use --limit for more, --attributed for in-scope only."
