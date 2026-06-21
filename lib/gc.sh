#!/usr/bin/env bash
# ghprowl gc (generic) — reclaim per-target disk that watch.sh never cleans on its own:
#   1. ORPHAN clones  — repos on disk no longer in the active deep set (org removed, cap lowered,
#                       repo deleted upstream). Identified from STATE/.active-set (written by watch).
#   2. OVER-CAP clones — on-disk repos exceeding GP_MAX_REPO_MB (watch only size-guards FRESH clones;
#                       a repo cloned when the cap was higher otherwise gets re-fetched+rescanned forever).
#   3. Housekeeping    — compact skipped-big.tsv to the latest entry per repo; rotate an oversized log.
# Removing a repo also drops its STATE/*.seen and *.alerted (force-big.txt repos are always kept).
# Dedup/alert history for KEPT repos is untouched, so nothing re-alerts. -n/--dry-run previews only.
set -uo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
: "${GP_DIR:?gc: GP_DIR not set}"
. "$(dirname "$0")/ghprowl-lib.sh"
REPOS="$GP_DIR/repos"; STATE="$GP_DIR/state"
FORCE="$GP_DIR/force-big.txt"; SKIPPED="$GP_DIR/skipped-big.tsv"
ACTIVE="$STATE/.active-set"
: "${GP_MAX_REPO_MB:=500}"

DRY=0
for a in "$@"; do [[ "$a" == -n || "$a" == --dry-run ]] && DRY=1; done
pfx="gc[$GP_TARGET]"; [[ "$DRY" == 1 ]] && pfx="gc[$GP_TARGET] DRY-RUN"
say(){ echo "$pfx: $*"; }
mb(){ du -sm "$1" 2>/dev/null | cut -f1; }

[[ -d "$REPOS" ]] || { say "no repos/ dir — nothing to do"; exit 0; }

# force-big repos are NEVER removed (operator opted in to them despite size).
declare -A force=() active=()
[[ -f "$FORCE" ]] && while read -r n; do [[ -n "$n" && "$n" != \#* ]] && force["${n//\//__}"]=1; done < "$FORCE"

# Active set drives orphan detection. Without it (watch hasn't run since gc landed), SKIP the
# orphan pass entirely — deleting everything because the manifest is missing would be a disaster.
have_active=0
if [[ -s "$ACTIVE" ]]; then
  have_active=1
  while read -r n; do [[ -n "$n" ]] && active["${n//\//__}"]=1; done < "$ACTIVE"
else
  say "no active-set manifest yet (run 'ghprowl watch $GP_TARGET' once) — skipping orphan pass, doing over-cap + housekeeping only"
fi

reclaimed=0; n_orphan=0; n_over=0
shopt -s nullglob
for d in "$REPOS"/*/; do
  b=$(basename "$d")
  [[ -n "${force[$b]:-}" ]] && continue   # force-big: keep regardless of size or active-set
  reason=""
  if [[ "$have_active" == 1 && -z "${active[$b]:-}" ]]; then
    reason="orphan (not in active set)"; n_orphan=$((n_orphan+1))
  else
    # over-cap applies even to active repos: an existing over-cap clone is re-fetched+rescanned every
    # cycle (watch only size-guards FRESH clones). Removing it lets the skip-cache take over on re-clone.
    sz=$(mb "$d"); [[ "$sz" =~ ^[0-9]+$ ]] || sz=0
    if (( sz > GP_MAX_REPO_MB )); then reason="over-cap (${sz}MB > ${GP_MAX_REPO_MB}MB)"; n_over=$((n_over+1)); fi
  fi
  [[ -z "$reason" ]] && continue
  sz=$(mb "$d"); [[ "$sz" =~ ^[0-9]+$ ]] || sz=0; reclaimed=$((reclaimed+sz))
  say "remove $b  (${sz}MB)  — $reason"
  if [[ "$DRY" == 0 ]]; then rm -rf "$d" "$STATE/$b.seen" "$STATE/$b.alerted"; fi
done

# Compact skipped-big.tsv: keep only the most recent entry per repo (it's append-only and bloats).
if [[ -f "$SKIPPED" ]]; then
  before=$(wc -l < "$SKIPPED")
  if [[ "$DRY" == 0 ]]; then
    tac "$SKIPPED" | awk -F'\t' '!seen[$1]++' | tac > "$SKIPPED.tmp" && mv "$SKIPPED.tmp" "$SKIPPED"
    after=$(wc -l < "$SKIPPED")
    [[ "$before" -ne "$after" ]] && say "compacted skipped-big.tsv ($before -> $after lines)"
  else
    after=$(tac "$SKIPPED" | awk -F'\t' '!seen[$1]++' | wc -l)
    [[ "$before" -ne "$after" ]] && say "would compact skipped-big.tsv ($before -> $after lines)"
  fi
fi

# Rotate an oversized log (matches log()'s own threshold).
if [[ -f "$LOG" ]]; then
  lsz=$(stat -c%s "$LOG" 2>/dev/null || echo 0)
  if (( lsz > ${GP_LOG_MAX_KB:-2048}*1024 )); then
    if [[ "$DRY" == 0 ]]; then tail -n 1000 "$LOG" > "$LOG.rot" && mv "$LOG.rot" "$LOG"; say "rotated log ($((lsz/1024))KB -> $(( $(stat -c%s "$LOG")/1024 ))KB)"
    else say "would rotate log ($((lsz/1024))KB)"; fi
  fi
fi

say "done — ${n_orphan} orphan + ${n_over} over-cap repo(s), ~${reclaimed}MB reclaimed"
[[ "$DRY" == 0 ]] && log "gc: ${n_orphan} orphan + ${n_over} over-cap removed, ~${reclaimed}MB"
exit 0
