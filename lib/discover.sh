#!/usr/bin/env bash
# ghprowl discover (generic) — widen the watch net, tiered + scale-bounded.
# Records finds in the ledger; high-signal -> DEEP (cloned by watch), speculative -> LIGHT.
# Sources:
#   1) rare-marker code search (PRIMARY, scales)         -> non-org repos w/ rare markers  DEEP/high
#   2) contributor/stargazer pivot on top-starred repos   -> likely employees              LIGHT
#   3) <brand> name-sweep (squatter-aware, capped)        -> work accounts / tripwires     LIGHT
#   4) sample-repo fork pivot — OFF by default (GP_FORK_PIVOT=1 to enable on SMALL targets;
#      big programs have thousands of tutorial forks = noise + clone explosion). Bounded when on.
set -uo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
: "${GP_DIR:?discover: GP_DIR not set}"
. "$(dirname "$0")/ghprowl-lib.sh"
command -v gh >/dev/null || { log "discover: FATAL gh not found"; exit 1; }
# Single-run guard: stop an overlapping discover (cron tick + manual, or an overrun) from
# racing the ledger and double-writing entries. Non-blocking: a second run exits quietly.
exec 9>"$GP_DIR/.discover.lock"
flock -n 9 || { log "discover: another run holds the lock — skipping"; exit 0; }
touch "$EXTRA"; ledger_init
: "${GP_MARKER_BUDGET:=8}"; : "${GP_PIVOT_TOPN:=6}"; : "${GP_NAMESWEEP_CAP:=80}"
: "${GP_FORK_PIVOT:=0}"; : "${GP_FORK_CAP:=30}"; : "${GP_FORK_MAXPOP:=200}"
# Public bug-bounty/recon DUMPS catalog target infra (subdomains, chaos datasets) and
# trip the host markers without being leaks. Skip them on the code-search tier. Override per target.
: "${GP_RECON_DENY:=(chaos|recon|subdomains?|wordlists?|bug.?bount(y|ies)|nuclei|osint|all.?domains|dns.?(dump|records)|inventory|assets?.?(program|list)|bounty.?(domain|target)|scope.?(list|dump))}"

# refresh marker ranking weekly
if [[ ! -f "$MARKERS_RANKED" || -n "$(find "$MARKERS_RANKED" -mtime +7 2>/dev/null)" ]]; then
  bash "$(dirname "$0")/rank-markers.sh" >/dev/null 2>&1 || log "discover: rank failed (raw catalog)"
fi

declare -A ORG=()
for o in ${GP_GH_ORGS:-}; do
  while read -r r; do [[ -n "$r" ]] && ORG["${r,,}"]=1; done < <(
    gh repo list "$o" --limit 300 --no-archived --json nameWithOwner -q '.[].nameWithOwner' 2>/dev/null)
done
is_org_repo(){ [[ -n "${ORG[${1,,}]:-}" ]]; }

d_deep=0; d_light=0; d_ignore=0
add_deep(){   ledger_add "$1" "$2" deep  "$3" "$4" "${5:--}" "${6:-}" && { d_deep=$((d_deep+1));   log "DEEP  $1 ($4)"; }; }
add_light(){  ledger_add "$1" "$2" light "$3" "$4" "${5:--}" "${6:-}" && { d_light=$((d_light+1)); log "LIGHT $1 ($4)"; }; }
add_ignore(){ ledger_add "$1" "$2" light none "$4" "${5:--}" "${6:-}" && { d_ignore=$((d_ignore+1)); log "IGNORE $1 ($4)"; }; }

# --- 1) rare-marker code search (manual markers always queried + rarest auto up to budget) -
# Recon-dump diversion is PATH-AWARE: a repo whose NAME looks innocuous can still be a recon
# dump that carries the marker only inside a recon-y file (e.g. reports/recon-endpoints.json,
# Recon/subdomains/live_targets.json). We buffer every (repo,path) match for the marker and
# ignore the repo if its name OR *any* matched file path trips GP_RECON_DENY; else it's a leak.
while read -r m; do
  [[ -z "$m" ]] && continue
  declare -A _seen=() _recon=()
  while IFS=$'\t' read -r repo path; do
    [[ -z "$repo" ]] && continue
    _seen["$repo"]=1
    if [[ "${repo,,}" =~ $GP_RECON_DENY || "${path,,}" =~ $GP_RECON_DENY ]]; then _recon["$repo"]=1; fi
  done < <(gh search code "$m" --limit 50 --json repository,path \
             -q '.[] | .repository.nameWithOwner + "\t" + .path' 2>/dev/null)
  for repo in "${!_seen[@]}"; do
    is_org_repo "$repo" && continue
    if [[ -n "${_recon[$repo]:-}" ]]; then add_ignore "$repo" repo none "marker:$m;recon-dump" "-"
    else add_deep "$repo" repo high "marker:$m" "-"; fi
  done
  unset _seen _recon
  sleep 7
done < <(query_markers "$GP_MARKER_BUDGET")

# --- 2) contributor / stargazer pivot on the top-starred org repos ------------------------
while read -r repo; do
  [[ -z "$repo" ]] && continue
  while read -r login; do
    [[ -z "$login" || "$login" == *'[bot]' ]] && continue
    ledger_has "$login" && continue
    add_light "$login" account med "contributor:$repo" "$(account_repo_count "$login")"
  done < <(gh api "repos/$repo/contributors" -q '.[].login' 2>/dev/null | head -50)
  while read -r login; do
    [[ -z "$login" ]] && continue; is_target_login "$login" || continue
    ledger_has "$login" && continue
    add_light "$login" account low "star:$repo" "$(account_repo_count "$login")"
  done < <(gh api "repos/$repo/stargazers" -q '.[].login' 2>/dev/null | head -200)
done < <(for o in ${GP_GH_ORGS:-}; do
           gh repo list "$o" --limit 100 --no-archived --json nameWithOwner,stargazerCount \
              -q '.[] | (.stargazerCount|tostring)+"\t"+.nameWithOwner' 2>/dev/null
         done | sort -t$'\t' -k1,1nr | head -n "$GP_PIVOT_TOPN" | cut -f2)

# --- 3) <brand> name-sweep (squatter-aware, capped) --------------------------------------
swept=0
while read -r login; do
  [[ -z "$login" ]] && continue; is_target_login "$login" || continue
  ledger_has "$login" && continue
  [[ $swept -ge $GP_NAMESWEEP_CAP ]] && break
  IFS=$'\t' read -r total nonfork hit < <(account_scan "$login"); swept=$((swept+1))
  if   [[ -n "$hit" ]];     then
    # Account has an interesting repo, but the account itself is LIGHT (tripwire).
    # Only the specific hitting repo goes DEEP — prevents clone-bombing from accounts
    # that have one target-related repo among dozens of unrelated ones.
    add_light "$login" account med "name-pattern;interest:$hit" "$total"
    add_deep "$hit" repo high "name-pattern;interest" "-"
  elif [[ "$nonfork" -gt 0 ]]; then add_ignore "$login" account none "name-pattern;squatter:original-unrelated-repos" "$total"
  else add_light "$login" account med "name-pattern" "$total"; fi
done < <(for b in ${GP_SWEEP_KEYWORDS:-${GP_SOFT_KEYWORDS:-}}; do
           gh api -X GET search/users -f q="$b in:login" -f per_page=100 -q '.items[].login' 2>/dev/null
         done | awk '!seen[tolower($0)]++')

# --- 4) sample-repo fork pivot (OFF unless GP_FORK_PIVOT=1) -------------------------------
if [[ "$GP_FORK_PIVOT" == 1 ]]; then
  while read -r sample; do
    [[ -z "$sample" ]] && continue
    pop=$(gh api "repos/$sample" -q '.forks_count' 2>/dev/null); [[ "$pop" =~ ^[0-9]+$ ]] || pop=0
    [[ "$pop" -gt "$GP_FORK_MAXPOP" ]] && { log "fork-pivot skip $sample (too popular: $pop forks)"; continue; }
    # process-sub (not a pipe) so add_light's d_light increments stay in THIS shell and the
    # final tally counts fork-pivot adds; a `... | while` would run the loop in a subshell.
    while read -r fork; do [[ -z "$fork" ]] && continue; is_org_repo "$fork" && continue
        add_light "$fork" repo low "fork:$sample"
    done < <(gh api -X GET "repos/$sample/forks" --paginate -q '.[].full_name' 2>/dev/null | head -n "$GP_FORK_CAP")
  done < <(printf '%s\n' "${!ORG[@]}" | grep -iE "$GP_SAMPLE_GLOB")
fi

log "discover complete: +$d_deep deep, +$d_light light, +$d_ignore ignored"
[[ $((d_deep+d_light+d_ignore)) -gt 0 ]] && \
  echo "ghprowl[$GP_TARGET] discover: +$d_deep deep, +$d_light light, +$d_ignore ignored" || true
exit 0
