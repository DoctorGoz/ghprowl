#!/usr/bin/env bash
# ghprowl watch (generic) — detection. Clone/refresh the DEEP set (org repos + extra-accounts.txt),
# run gitleaks on repos with new commits, post-filter to target-relevant secrets, alert on LIVE.
# SILENT on a clean run; LIVE token -> ntfy heads-up (token stays local) + URGENT file.
set -uo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
: "${GP_DIR:?watch: GP_DIR not set}"
. "$(dirname "$0")/ghprowl-lib.sh"
REPOS="$GP_DIR/repos"; STATE="$GP_DIR/state"; ALERTS="$GP_DIR/alerts"
URGENT="$GP_DIR/URGENT-LIVE-TOKEN.txt"; CLASSIFY="$(dirname "$0")/gl-classify.py"
GLCFG="$GP_DIR/gitleaks.toml"   # optional per-target rules; falls back to gitleaks defaults
mkdir -p "$REPOS" "$STATE" "$ALERTS"
: "${GP_MAX_REPO_MB:=500}"          # skip repos whose GitHub-reported size exceeds this (warn, never hang)
FORCE="$GP_DIR/force-big.txt"       # repos to clone+scan ANYWAY despite the cap (one nameWithOwner per line)
SKIPPED="$GP_DIR/skipped-big.tsv"   # visible log of size-skipped repos (surfaced by `ghprowl status`)
# Skip-cache: once a repo is found over the size cap, DON'T re-clone it every cycle just to
# re-measure and re-delete it (an over-cap in-scope repo otherwise churns gigabytes of bandwidth
# per run, forever). Honor a recent skipped-big.tsv entry; after GP_SKIP_TTL_DAYS, re-check once
# in case the repo shrank or history was rewritten. force-big.txt always overrides.
GP_SKIP_TTL_DAYS="${GP_SKIP_TTL_DAYS:-7}"
recently_skipped(){ # nwo -> 0 if size-skipped within the TTL
  local nwo="$1" last le ne
  [[ -f "$SKIPPED" ]] || return 1
  last=$(grep -P "^\Q$nwo\E\t" "$SKIPPED" 2>/dev/null | tail -1 | cut -f3)
  [[ -n "$last" ]] || return 1
  le=$(date -d "$last" +%s 2>/dev/null) || return 1
  ne=$(date +%s)
  (( ne - le < GP_SKIP_TTL_DAYS * 86400 ))
}
command -v gitleaks >/dev/null || { log "watch: FATAL gitleaks not found"; exit 1; }
command -v gh >/dev/null || { log "watch: FATAL gh not found"; exit 1; }
# Single-run guard: a long watch (big clone set) must not overlap the next cron tick.
exec 9>"$GP_DIR/.watch.lock"
flock -n 9 || { log "watch: another run holds the lock — skipping"; exit 0; }

declare -a ALL=()
for o in ${GP_GH_ORGS:-}; do
  while read -r r; do [[ -n "$r" ]] && ALL+=("$r"); done < <(
    gh repo list "$o" --limit 300 --no-archived --visibility public --json nameWithOwner -q '.[].nameWithOwner' 2>/dev/null)
done
if [[ -f "$EXTRA" ]]; then
  while read -r acct; do
    [[ -z "$acct" || "$acct" == \#* ]] && continue
    if [[ "$acct" == */* ]]; then ALL+=("$acct")
    else
      # Account entries: only clone repos that match markers — NOT the entire account.
      # One developer with a target-related repo shouldn't pull in 50 unrelated ones.
      # Falls back to cloning all if no markers are defined (bare-minimum setup).
      _markers=$(marker_list 2>/dev/null)
      if [[ -z "$_markers" ]]; then
        while read -r r; do [[ -n "$r" ]] && ALL+=("$r"); done < <(
          gh repo list "$acct" --limit 300 --no-archived --visibility public --json nameWithOwner -q '.[].nameWithOwner' 2>/dev/null)
      else
        while read -r r; do [[ -n "$r" ]] && ALL+=("$r"); done < <(
          gh repo list "$acct" --limit 300 --no-archived --visibility public --json nameWithOwner,name,description -q '.[] | .nameWithOwner + "\t" + .name + "\t" + (.description // "")' 2>/dev/null \
          | while IFS=$'\t' read -r nwo name desc; do
              if matches_marker "$name $desc"; then echo "$nwo"; else log "watch: skip $nwo (no marker match in account $acct)"; fi
            done)
      fi
    fi
  done < "$EXTRA"
fi
[[ ${#ALL[@]} -eq 0 ]] && { log "watch: no repos resolved"; exit 1; }

# Safety cap: prevent unbounded clone growth per target (unattended cron).
# Override per target with GP_MAX_DEEP_REPOS; 0 disables the cap.
: "${GP_MAX_DEEP_REPOS:=200}"
if [[ "$GP_MAX_DEEP_REPOS" -gt 0 && ${#ALL[@]} -gt $GP_MAX_DEEP_REPOS ]]; then
  log "watch: capping deep repos at $GP_MAX_DEEP_REPOS (was ${#ALL[@]}); raise GP_MAX_DEEP_REPOS or prune extra-accounts.txt"
  ALL=("${ALL[@]:0:$GP_MAX_DEEP_REPOS}")
fi
# Record the active deep set so `ghprowl gc` can drop on-disk repos that are no longer watched
# (org removed, cap lowered, repo deleted upstream) instead of leaving them as permanent dead weight.
printf '%s\n' "${ALL[@]}" > "$STATE/.active-set"

run_hits=0; bigskip=0
emit(){ local tag="$1" repo="$2" sha="$3" url="$4" detail="$5"; run_hits=$((run_hits+1))
  echo "[$(ts)] $tag  $repo  $detail  $url" >> "$ALERTS/ALERTS.md"
  case "$tag" in
    LIVE) { echo "=== LIVE $GP_TARGET TOKEN ($(ts)) ==="; echo "repo:   $repo"; echo "commit: $url";
            echo "detail: $detail"; echo "grab:   git -C $REPOS/${repo//\//__} show $sha"; echo; } >> "$URGENT"
          echo "URGENT LIVE TOKEN  $repo  $url  $detail"
          notify "ghprowl[$GP_TARGET]: LIVE token" "Actionable hit in $repo. Check URGENT-LIVE-TOKEN.txt." ;;
    TARGET-SECRET) echo "TARGET-SECRET  $repo  $url  $detail"
          notify "ghprowl[$GP_TARGET]: secret" "Possible $GP_TARGET credential in $repo. Check ALERTS.md." ;;
    *)    echo "$tag  $repo  $url  $detail" ;;
  esac
}

for nwo in "${ALL[@]}"; do
  dir="$REPOS/${nwo//\//__}"; seenf="$STATE/${nwo//\//__}.seen"; alertedf="$STATE/${nwo//\//__}.alerted"; touch "$alertedf"
  if [[ ! -d "$dir/.git" ]]; then
    # skip-cache: if this repo was size-skipped recently, don't re-clone it just to re-skip it.
    if recently_skipped "$nwo" && ! grep -qxF "$nwo" "$FORCE" 2>/dev/null; then
      log "watch: skip $nwo (size-cached < ${GP_SKIP_TTL_DAYS}d; no re-clone churn)"; bigskip=$((bigskip+1)); continue
    fi
    # big-repo guard: a single monorepo (often an SDK-generator fixture false-positive) can wedge the
    # whole watch with a 20+ min full-history gitleaks scan. Check GitHub's reported size BEFORE the
    # expensive clone; skip + WARN if over the cap. Override a specific repo by listing it in force-big.txt.
    szkb=$(gh api "repos/$nwo" -q '.size' 2>/dev/null); [[ "$szkb" =~ ^[0-9]+$ ]] || szkb=0
    if [[ "$szkb" -gt $((GP_MAX_REPO_MB*1024)) ]] && ! grep -qxF "$nwo" "$FORCE" 2>/dev/null; then
      log "watch: SKIP $nwo (too large: $((szkb/1024)) MB > ${GP_MAX_REPO_MB} MB cap; override via force-big.txt)"
      printf '%s\t%sMB\t%s\n' "$nwo" "$((szkb/1024))" "$(ts)" >> "$SKIPPED"; bigskip=$((bigskip+1)); continue
    fi
    git clone -q "https://github.com/$nwo.git" "$dir" 2>/dev/null || { log "watch: clone fail $nwo"; continue; }; baseline=1
    # Post-clone disk guard: GitHub's reported '.size' is git-compressed and undercounts
    # repos that expand hugely on checkout (datasets, vendored blobs). Re-check ACTUAL
    # working-tree size and drop the clone if it blew past the cap — this is the hard
    # disk ceiling the pre-clone .size check can't enforce. force-big.txt overrides.
    if ! grep -qxF "$nwo" "$FORCE" 2>/dev/null; then
      diskmb=$(du -sm "$dir" 2>/dev/null | cut -f1); [[ "$diskmb" =~ ^[0-9]+$ ]] || diskmb=0
      if [[ "$diskmb" -gt $GP_MAX_REPO_MB ]]; then
        log "watch: SKIP $nwo (checkout ${diskmb} MB > ${GP_MAX_REPO_MB} MB cap post-clone; override via force-big.txt)"
        printf '%s\t%sMB\t%s\n' "$nwo" "$diskmb" "$(ts)" >> "$SKIPPED"; rm -rf "$dir"; bigskip=$((bigskip+1)); continue
      fi
    fi
  else
    git -C "$dir" fetch -q --all --prune 2>/dev/null || { log "watch: fetch fail $nwo"; continue; }; baseline=0
  fi
  cur=$(mktemp); git -C "$dir" rev-list --all 2>/dev/null | sort > "$cur"
  if [[ -f "$seenf" ]] && diff -q "$seenf" "$cur" >/dev/null 2>&1; then rm -f "$cur"; continue; fi
  [[ -f "$seenf" ]] || baseline=1
  rpt=$(mktemp)
  if [[ -f "$GLCFG" ]]; then
    gitleaks detect --source "$dir" --config "$GLCFG" --report-format json --report-path "$rpt" \
             --no-banner --exit-code 0 --log-opts="--all --no-merges" >/dev/null 2>&1 || true
  else
    gitleaks detect --source "$dir" --report-format json --report-path "$rpt" \
             --no-banner --exit-code 0 --log-opts="--all --no-merges" >/dev/null 2>&1 || true
  fi
  while IFS= read -r h; do
    [[ -z "$h" ]] && continue
    tag=${h%%$'\t'*}; rest=${h#*$'\t'}; rule=${rest%%$'\t'*}; rest=${rest#*$'\t'}
    sha=${rest%%$'\t'*}; rest=${rest#*$'\t'}; file=${rest%%$'\t'*}; detail=${rest#*$'\t'}
    # Dedup on the SECRET (tag|sha|file|detail), not the rule name: one token matched by several
    # marker rules is ONE finding, not N. fp_old = the previous rule-inclusive scheme, checked only
    # so the transition doesn't re-alert anything already recorded under the old fingerprint.
    fp=$(printf '%s' "$tag|$sha|$file|$detail" | sha1sum | cut -d' ' -f1)
    fp_old=$(printf '%s' "$tag|$rule|$sha|$file|$detail" | sha1sum | cut -d' ' -f1)
    { grep -qx "$fp" "$alertedf" || grep -qx "$fp_old" "$alertedf"; } && continue
    echo "$fp" >> "$alertedf"
    [[ "$baseline" == 1 && "$tag" != LIVE ]] && continue
    emit "$tag" "$nwo" "$sha" "https://github.com/$nwo/commit/$sha" "[$rule $file] $detail"
  done < <(GP_ISSUER_SUBSTR="${GP_ISSUER_SUBSTR:-}" python3 "$CLASSIFY" "$rpt" 2>/dev/null)
  mv "$cur" "$seenf"; rm -f "$rpt"
done
log "watch: ${#ALL[@]} repos, $run_hits hit(s), $bigskip skipped(big>${GP_MAX_REPO_MB}MB)"
[[ "$bigskip" -gt 0 ]] && echo "ghprowl[$GP_TARGET] watch: skipped $bigskip oversized repo(s) > ${GP_MAX_REPO_MB}MB (see skipped-big.tsv; force-big.txt to override)"
[[ $run_hits -gt 0 ]] && exit 10 || exit 0
