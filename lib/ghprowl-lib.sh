#!/usr/bin/env bash
# ghprowl-lib — generic shared engine for GitHub Prowler (multi-target).
# Sourced by every lib/ script. Target context comes from the environment:
#   GP_DIR        = ~/.ghprowl/targets/<handle>   (required; per-target working dir)
#   GP_*          = config vars (sourced from $GP_DIR/config.env by the launcher)
# All per-target state lives under GP_DIR. The engine itself is target-agnostic.
export PATH="/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
: "${GP_DIR:?ghprowl-lib: GP_DIR not set}"
EXTRA="$GP_DIR/extra-accounts.txt"
LEDGER="$GP_DIR/watch-accounts.tsv"
MARKERS="$GP_DIR/markers.tsv"
MARKERS_RANKED="$GP_DIR/markers-ranked.tsv"
LOG="${LOG:-$GP_DIR/ghprowl.log}"

ts(){ date -u +%Y-%m-%dT%H:%M:%SZ; }
# log() self-rotates: under unattended cron the per-target log grew unbounded (75MB+ observed).
# When it crosses GP_LOG_MAX_KB, keep the last 1000 lines and drop the rest. Self-limiting:
# after a trim the file is well under the threshold, so the check passes until it grows again.
GP_LOG_MAX_KB="${GP_LOG_MAX_KB:-2048}"
log(){
  echo "[$(ts)] ${GP_TARGET:-?}: $*" >> "$LOG"
  local sz; sz=$(stat -c%s "$LOG" 2>/dev/null || echo 0)
  if (( sz > GP_LOG_MAX_KB*1024 )); then
    tail -n 1000 "$LOG" > "$LOG.rot" 2>/dev/null && mv "$LOG.rot" "$LOG"
  fi
}

notify(){ # title  message  (heads-up only; never the token itself)
  local topic="${GP_NTFY_TOPIC:-}"
  [[ -z "$topic" || "$topic" == CHANGEME* ]] && return 0
  curl -4 -s -m 10 -H "Title: $1" -H "Priority: urgent" -H "Tags: rotating_light" \
       -d "$2" "https://ntfy.sh/$topic" >/dev/null 2>&1 || true
}

# ---- ledger (9 cols): entity type tier confidence provenance added_ts last_checked repo_count notes
ledger_init(){
  [[ -f "$LEDGER" ]] && return 0
  printf '# entity\ttype\ttier\tconfidence\tprovenance\tadded_ts\tlast_checked\trepo_count\tnotes\n' > "$LEDGER"
}
ledger_has(){ grep -qiP "^\Q$1\E\t" "$LEDGER" 2>/dev/null; }
extra_has(){ grep -qix "$1" "$EXTRA" 2>/dev/null; }
deepen(){ local e="$1"; extra_has "$e" && return 0; echo "$e" >> "$EXTRA"; }

ledger_add(){ # entity type tier conf prov repo_count notes
  local e="$1" type="$2" tier="$3" conf="$4" prov="$5" rc="${6:--}" notes="${7:-}"
  ledger_has "$e" && return 1
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$e" "$type" "$tier" "$conf" "$prov" "$(ts)" "$(ts)" "$rc" "$notes" >> "$LEDGER"
  [[ "$tier" == deep ]] && deepen "$e"
  return 0
}
ledger_promote(){
  local e="$1" reason="$2" now; now="$(ts)"; local tmp; tmp=$(mktemp)
  awk -F'\t' -v OFS='\t' -v e="$e" -v now="$now" -v r="$reason" \
    '$1==e{$3="deep";$5=$5"|promoted:"r;$7=now}{print}' "$LEDGER" > "$tmp" && mv "$tmp" "$LEDGER"
  deepen "$e"; log "PROMOTED $e -> deep ($reason)"
}
ledger_touch(){
  local e="$1" rc="${2:-}" now; now="$(ts)"; local tmp; tmp=$(mktemp)
  awk -F'\t' -v OFS='\t' -v e="$e" -v now="$now" -v rc="$rc" \
    '$1==e{$7=now; if(rc!="")$8=rc}{print}' "$LEDGER" > "$tmp" && mv "$tmp" "$LEDGER"
}

# ---- markers
marker_list(){
  if [[ -f "$MARKERS_RANKED" ]]; then grep -v '^#' "$MARKERS_RANKED" | awk -F'\t' 'NF>=2{print $2}'
  elif [[ -f "$MARKERS" ]];        then grep -v '^#' "$MARKERS"        | awk -F'\t' 'NF>=1{print $1}'
  fi
}
top_markers(){ marker_list | head -n "${1:-3}"; }

# Discover query set: operator 'manual' markers are highest-confidence (hand-added via the
# escape hatch) and are ALWAYS queried, ahead of and on top of the rarest GP_MARKER_BUDGET
# auto-derived markers. Deduped, manual-first. Targets with no manual markers => just top N.
query_markers(){
  local budget="${1:-8}"
  { [[ -f "$MARKERS_RANKED" ]] && awk -F'\t' '$3=="manual"{print $2}' "$MARKERS_RANKED"
    marker_list | head -n "$budget"; } | awk 'NF && !seen[$0]++'
}

# Interest test: does a repo (name+desc) look target-related?
# Soft-keyword side uses the CURATED, brand-coined GP_SWEEP_KEYWORDS when present
# (falls back to the broad GP_SOFT_KEYWORDS). Generic English/CS words like "segment"
# belong in GP_SOFT_KEYWORDS (for issuer/code detection) but NOT here, or they match
# unrelated repos (image segmentation, Segment-Anything, BGP segment-routing, ...).
matches_marker(){
  local hay; hay=$(printf '%s' "$1" | tr 'A-Z' 'a-z'); local m
  while read -r m; do
    [[ -z "$m" ]] && continue
    [[ "$hay" == *"$(printf '%s' "$m" | tr 'A-Z' 'a-z')"* ]] && return 0
  done < <(marker_list)
  for m in ${GP_SWEEP_KEYWORDS:-${GP_SOFT_KEYWORDS:-}}; do
    [[ "$hay" == *"$(printf '%s' "$m" | tr 'A-Z' 'a-z')"* ]] && return 0
  done
  return 1
}

# work-account name pattern from config
is_target_login(){
  [[ -z "${GP_NAME_PATTERNS:-}" ]] && return 1
  [[ "${1,,}" =~ ${GP_NAME_PATTERNS} ]]
}

# ---- account probes (shared org/account interest logic)
account_interest(){
  gh repo list "$1" --limit 100 --no-archived --json nameWithOwner,name,description \
     -q '.[] | .nameWithOwner + "\t" + .name + "\t" + (.description // "")' 2>/dev/null \
  | while IFS=$'\t' read -r nwo name desc; do
      matches_marker "$name $desc" && { echo "$nwo"; break; }
    done
}
account_repo_count(){
  local n; n=$(gh repo list "$1" --limit 100 --no-archived --json nameWithOwner -q 'length' 2>/dev/null)
  [[ "$n" =~ ^[0-9]+$ ]] && echo "$n" || echo 0
}
account_scan(){ # "TOTAL\tNONFORK\tINTEREST_REPO"
  local total=0 nonfork=0 interest="" nwo name isfork desc
  while IFS=$'\t' read -r nwo name isfork desc; do
    [[ -z "$nwo" ]] && continue
    total=$((total+1)); [[ "$isfork" == false ]] && nonfork=$((nonfork+1))
    if [[ -z "$interest" ]] && matches_marker "$name $desc"; then interest="$nwo"; fi
  done < <(gh repo list "$1" --limit 100 --no-archived --json nameWithOwner,name,isFork,description \
             -q '.[] | .nameWithOwner + "\t" + .name + "\t" + (.isFork|tostring) + "\t" + (.description // "")' 2>/dev/null)
  printf '%s\t%s\t%s\n' "$total" "$nonfork" "$interest"
}
