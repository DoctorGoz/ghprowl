#!/usr/bin/env bash
# ghprowl light-sweep (generic) — promote light ledger entries to deep on signal.
# Bounded, oldest-first. Promotion signals: (1) public-repo count increased (empty account
# published something), (2) repo-of-interest appears, (3) rare marker hits in their code.
# confidence=none entries (revealed non-target accounts) are skipped.
set -uo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
: "${GP_DIR:?light-sweep: GP_DIR not set}"
. "$(dirname "$0")/ghprowl-lib.sh"
command -v gh >/dev/null || { log "sweep: FATAL gh not found"; exit 1; }
[[ -f "$LEDGER" ]] || { log "sweep: no ledger yet"; exit 0; }

BUDGET="${1:-15}"; promoted=0; checked=0
mapfile -t BATCH < <(
  awk -F'\t' '$3=="light" && $4!="none"{print $7"\t"$1"\t"$2"\t"$8}' "$LEDGER" \
  | sort -t$'\t' -k1,1 | head -n "$BUDGET" | cut -f2-)

for row in "${BATCH[@]}"; do
  entity=${row%%$'\t'*}; rest=${row#*$'\t'}; etype=${rest%%$'\t'*}; old_rc=${rest#*$'\t'}
  checked=$((checked+1)); reason=""; cur_rc=""
  if [[ "$etype" == account ]]; then
    cur_rc=$(account_repo_count "$entity")
    [[ "$old_rc" =~ ^[0-9]+$ && "$cur_rc" -gt "$old_rc" ]] && reason="new-public-repos:$old_rc->$cur_rc"
    [[ -z "$reason" ]] && { hit=$(account_interest "$entity"); [[ -n "$hit" ]] && reason="repo-of-interest:$hit"; }
    if [[ -z "$reason" ]]; then
      while read -r m; do [[ -z "$m" ]] && continue
        gh search code "$m" --owner "$entity" --limit 1 --json path -q '.[].path' 2>/dev/null | grep -q . \
          && { reason="marker-in-code:$m"; break; }; sleep 7
      done < <(top_markers 2)
    fi
  else
    while read -r m; do [[ -z "$m" ]] && continue
      gh search code "$m" --repo "$entity" --limit 1 --json path -q '.[].path' 2>/dev/null | grep -q . \
        && { reason="marker-in-code:$m"; break; }; sleep 7
    done < <(top_markers 2)
  fi
  if [[ -n "$reason" ]]; then ledger_promote "$entity" "$reason"; promoted=$((promoted+1));
  else ledger_touch "$entity" "$cur_rc"; fi
done
log "sweep: checked $checked, promoted $promoted"
[[ $promoted -gt 0 ]] && echo "ghprowl[$GP_TARGET] sweep: promoted $promoted light->deep" || true
exit 0
