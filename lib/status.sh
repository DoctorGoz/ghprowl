#!/usr/bin/env bash
# ghprowl status [target] — cross-target dashboard. With no arg, summarizes every target.
# Reads each target's ledger + alerts + logs (no network). The reporting surface for the tool.
set -uo pipefail
GP_ROOT="${GP_ROOT:-$HOME/.ghprowl}"
want="${1:-}"

one(){
  local dir="$1" h; h=$(basename "$dir")
  [[ -f "$dir/config.env" ]] || return 0
  ( set -a; . "$dir/config.env"; set +a
    local L="$dir/watch-accounts.tsv" A="$dir/alerts/ALERTS.md" U="$dir/URGENT-LIVE-TOKEN.txt" LG="$dir/ghprowl.log"
    local deep=0 light=0 squat=0 markers=0 live=0 alerts=0 lastwatch="-" lastdisc="-"
    if [[ -f "$L" ]]; then
      deep=$(awk -F'\t' 'NR>1&&$3=="deep"{n++}END{print n+0}' "$L")
      light=$(awk -F'\t' 'NR>1&&$3=="light"&&$4!="none"{n++}END{print n+0}' "$L")
      squat=$(awk -F'\t' 'NR>1&&$4=="none"{n++}END{print n+0}' "$L")
    fi
    [[ -f "$dir/markers-ranked.tsv" ]] && markers=$(grep -vc '^#' "$dir/markers-ranked.tsv") || \
      { [[ -f "$dir/markers.tsv" ]] && markers=$(grep -vc '^#' "$dir/markers.tsv"); }
    [[ -f "$A" ]] && alerts=$(grep -c . "$A" 2>/dev/null || echo 0)
    [[ -f "$U" ]] && live=$(grep -c '^=== LIVE' "$U" 2>/dev/null || echo 0)
    [[ -f "$LG" ]] && { lastwatch=$(grep 'watch: ' "$LG" | tail -1 | grep -oE '^\[[^]]+\]' | tr -d '[]' || echo -)
                        lastdisc=$(grep 'discover complete' "$LG" | tail -1 | grep -oE '^\[[^]]+\]' | tr -d '[]' || echo -); }
    local flag=""; [[ "$live" -gt 0 ]] && flag="  <<< LIVE TOKEN(S): CHECK $U"
    printf '  %-12s orgs=%-2s markers=%-3s | deep=%-4s light=%-4s squat=%-3s | alerts=%-3s live=%s%s\n' \
      "$h" "$(echo ${GP_GH_ORGS:-} | wc -w)" "$markers" "$deep" "$light" "$squat" "$alerts" "$live" "$flag"
    [[ -n "$want" ]] && {
      echo "      display     : ${GP_DISPLAY:-$h}"
      echo "      orgs        : ${GP_GH_ORGS:-<none>}"
      echo "      last watch  : $lastwatch    last discover: $lastdisc"
      echo "      recent promotions:"; awk -F'\t' '$5 ~ /promoted:/{print "        "$1"  "$5}' "$L" 2>/dev/null | tail -5
      [[ "$alerts" -gt 0 ]] && { echo "      recent alerts:"; tail -5 "$A" | sed 's/^/        /'; }
    }
  )
}

echo "ghprowl status  ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
if [[ -n "$want" ]]; then
  [[ -d "$GP_ROOT/targets/$want" ]] || { echo "no such target: $want"; exit 2; }
  one "$GP_ROOT/targets/$want"
else
  found=0
  for d in "$GP_ROOT"/targets/*/; do
    [[ "$(basename "$d")" == _* ]] && continue
    [[ -f "$d/config.env" ]] || continue
    one "$d"; found=1
  done
  [[ "$found" -eq 0 ]] && echo "  (no targets configured — run: ghprowl setup <handle>)"
fi
