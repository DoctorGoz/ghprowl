#!/usr/bin/env bash
# ghprowl rank-markers — "rare not random" rarity ranking (generic).
# Scores each marker by global GitHub code-search total_count and writes markers-ranked.tsv
# sorted RAREST-FIRST. Discovery then spends its code-search budget on the rarest (highest
# precision) markers. count 0 = perfect canary; small = real target surface; large = noise.
set -uo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
: "${GP_DIR:?rank-markers: GP_DIR not set}"
. "$(dirname "$0")/ghprowl-lib.sh"
command -v gh >/dev/null || { log "rank: FATAL gh not found"; exit 1; }
[[ -f "$MARKERS" ]] || { log "rank: FATAL $MARKERS missing"; exit 1; }

tmp=$(mktemp)
while IFS=$'\t' read -r marker kind note; do
  [[ -z "$marker" || "$marker" == \#* ]] && continue
  count=$(gh api -X GET search/code -f q="\"$marker\"" -q '.total_count' 2>/dev/null)
  [[ "$count" =~ ^[0-9]+$ ]] || { count=-1; log "rank: count unknown '$marker'"; }
  printf '%s\t%s\t%s\t%s\n' "$count" "$marker" "$kind" "$note" >> "$tmp"
  sleep 7
done < "$MARKERS"

{ echo -e "# count\tmarker\tkind\tnote  (rarest first; -1 = unknown/rate-limited)";
  awk -F'\t' '$1>=0' "$tmp" | sort -t$'\t' -k1,1n;
  awk -F'\t' '$1<0'  "$tmp"; } > "$MARKERS_RANKED"
rm -f "$tmp"
n=$(grep -vc '^#' "$MARKERS_RANKED")
log "rank: ranked $n markers -> markers-ranked.tsv"
echo "ranked $n markers (rarest first) -> $MARKERS_RANKED"
