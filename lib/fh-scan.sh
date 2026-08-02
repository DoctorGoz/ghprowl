#!/usr/bin/env bash
# fh-scan.sh — spend API budget on queued candidates: compare fetch, filename
# detector, gitleaks, attribution, and finding creation.
# Called by 'ghprowl firehose scan'.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/fh-lib.sh"

usage(){
  cat <<EOF
ghprowl firehose scan — fetch and scan queued candidates

  --limit N    Max candidates to process (default: GP_FH_SCAN_BATCH)
  --dry-run    Print what would be fetched; zero writes, zero network calls
  --help       This message

Candidates are fetched in priority order (lowest number = fetched first).
Each candidate costs exactly one API call (the compare endpoint).
EOF
}

DRY_RUN=0
LIMIT="${GP_FH_SCAN_BATCH:-200}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --limit) LIMIT="${2:-200}"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "fh-scan: unknown option: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

fh_lock
fh_config_load
fh_db_init
fh_budget_init

# ---- count queued work ------------------------------------------------------
QUEUED=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE state='queued';" 2>/dev/null || echo 0)

if (( QUEUED == 0 )); then
  echo "firehose scan: no queued candidates"
  exit 0
fi

if (( DRY_RUN )); then
  echo "DRY-RUN: would scan up to $LIMIT of $QUEUED queued candidates (priority order)"
  sqlite3 "$FH_DB" "SELECT detector, priority, repo_name, ref, detail FROM candidates WHERE state='queued' ORDER BY priority ASC, created_ts ASC LIMIT $LIMIT;" 2>/dev/null \
    | awk -F'|' '{printf "  [%s pri=%s] %s  %s  %s\n", $1, $2, $3, $4, $5}'
  echo "DRY-RUN: zero writes, zero network calls performed"
  exit 0
fi

# ---- budget check -----------------------------------------------------------
if ! fh_budget_can_spend 1; then
  echo "firehose scan: budget exhausted — ${QUEUED} candidates queued, deferring"
  exit 0
fi

# ---- build attribution cache ------------------------------------------------
log "scan: building attribution index"
ATTRIB_CACHE="$FH_DIR/attrib-cache.tsv"
fh_attrib_build | sort -u > "$ATTRIB_CACHE"
ATTRIB_COUNT=$(wc -l < "$ATTRIB_CACHE" 2>/dev/null || echo 0)
log "scan: attribution index has ${ATTRIB_COUNT} entries"

# ---- scan loop --------------------------------------------------------------
SCANNED=0
FETCHED=0
FOUND=0
BUDGET_SPENT=0
NOW=$(fh_db_epoch)

# Pull candidates in priority order
CANDIDATES=$(sqlite3 "$FH_DB" \
  "SELECT id, repo_name, ref, base_sha, head_sha, detector, priority, detail
   FROM candidates WHERE state='queued'
   ORDER BY priority ASC, created_ts ASC LIMIT $LIMIT;" 2>/dev/null)

if [[ -z "$CANDIDATES" ]]; then
  echo "firehose scan: no candidates to process"
  exit 0
fi

mkdir -p "$FH_TMP"

# Emit a deferred structural finding for the candidate currently being scanned.
# Three signals now share this exact shape and gate, so they share one writer.
# It reads c_id/repo_name/ref/head_sha/NOW from the enclosing loop and updates
# FOUND in place, which works because the loop is fed by a here-string rather
# than a pipe and therefore does not run in a subshell.
emit_structural_finding(){
  local rule="$1" title="$2" desc="$3" attrib
  log "scan: [$c_id] ${rule} WITH co-occurring hits — creating finding"
  attrib=$(fh_attrib_resolve "$repo_name" "" "$rule")
  sqlite3 "$FH_DB" \
    "INSERT OR IGNORE INTO findings(candidate_id,repo_name,commit_sha,file_path,rule,secret_hash,severity,attribution,validated,created_ts)
     VALUES($c_id,'$repo_name','$head_sha','','${rule}','$(fh_sha256 "${repo_name}:${rule}:${head_sha}:${NOW}")','medium','${attrib}','no',$NOW);" 2>/dev/null || true
  FOUND=$((FOUND + 1))
  fh_notify_finding "$attrib" "$title" "$repo_name / $ref — $desc" "$repo_name" "$head_sha" "$rule" "medium"
}

while IFS='|' read -r c_id repo_name ref base_sha head_sha detector priority detail; do
  [[ -z "$c_id" ]] && continue

  # Budget check before each API call
  if ! fh_budget_can_spend 1; then
    log "scan: budget exhausted after $SCANNED candidates — deferring"
    break
  fi

  # Determine compare range. For events with specific SHAs, use them.
  # For D2/D3/D6 candidates without a specific range, fetch the repo's
  # default branch recent history (fallback: last 10 commits).
  if [[ -n "$base_sha" && -n "$head_sha" && \
        "$base_sha" != "0000000000000000000000000000000000000000" ]]; then
    COMPARE_URL="/repos/$repo_name/compare/$base_sha...$head_sha"
    COMPARE_ENDPOINT="compare-range"
  else
    COMPARE_URL="/repos/$repo_name/compare/HEAD~10...HEAD"
    COMPARE_ENDPOINT="compare-head"
  fi

  log "scan: [$c_id] $detector $repo_name $ref"

  # The single API call per candidate — compare endpoint returns status,
  # files[], and inline patches together (spec §5 D5, §9 Fact 2).
  COMPARE_JSON=$(gh api "$COMPARE_URL" -q '.' 2>/dev/null || echo '{"error":"fetch-failed"}')
  SCANNED=$((SCANNED + 1))
  fh_budget_spend 1 "$COMPARE_ENDPOINT"
  BUDGET_SPENT=$((BUDGET_SPENT + 1))

  # One classifier, shared with the selftest (fh_classify_compare in fh-lib.sh),
  # so the two cannot drift apart.
  FORCE_PUSH=0
  HISTORY_REPLACED=0
  BULK_PUSH=0
  COMPARE_CLASS=$(fh_classify_compare "$COMPARE_JSON")

  # Terminal states: the repo can no longer be fetched, so there is no diff to
  # run detectors over and the candidate is finished either way. Each one is a
  # different story about what happened to it after the push (spec §5 D5).
  if [[ "$COMPARE_CLASS" == "repo-gone" || "$COMPARE_CLASS" == "takedown" \
        || "$COMPARE_CLASS" == "repo-empty" ]]; then
    sqlite3 "$FH_DB" "UPDATE candidates SET state='dead' WHERE id=$c_id;" 2>/dev/null || true
    gone_rule=""; gone_title=""; gone_desc=""
    case "$COMPARE_CLASS" in
      repo-gone)
        # Only meaningful when a panic detector queued it: a repo that is simply
        # missing is unremarkable on its own.
        if [[ "$detector" == panic:* ]]; then
          gone_rule="$detector"
          gone_title="ghprowl-fh: CONFIRMED PANIC"
          gone_desc="repo is GONE after push (panic confirmed)"
        fi ;;
      takedown)
        # Legal takedown is newsworthy regardless of which detector queued it.
        gone_rule="panic:takedown"
        gone_title="ghprowl-fh: TAKEDOWN"
        gone_desc="repo access BLOCKED for legal reasons after push" ;;
      repo-empty)
        # Every candidate came from a PushEvent, so an empty repo means the
        # history was wiped, not that it was never populated.
        gone_rule="panic:repo-emptied"
        gone_title="ghprowl-fh: REPO EMPTIED"
        gone_desc="repo EMPTIED after push (history wiped)" ;;
    esac
    if [[ -n "$gone_rule" ]]; then
      log "scan: [$c_id] ${COMPARE_CLASS} — $repo_name ($gone_rule)"
      fh_attrib=$(fh_attrib_resolve "$repo_name" "" "$gone_rule")
      sqlite3 "$FH_DB" \
        "INSERT OR IGNORE INTO findings(candidate_id,repo_name,commit_sha,file_path,rule,secret_hash,severity,attribution,validated,created_ts)
         VALUES($c_id,'$repo_name','','','${gone_rule}','$(fh_sha256 "${repo_name}-${gone_rule}-${NOW}")','high','${fh_attrib}','no',$NOW);" 2>/dev/null || true
      FOUND=$((FOUND + 1))
      fh_notify_finding "$fh_attrib" "$gone_title" "$repo_name — $gone_desc" "$repo_name" "" "$gone_rule" "high"
    else
      log "scan: [$c_id] ${COMPARE_CLASS} — marking dead"
    fi
    continue
  fi

  # "No common ancestor" is also an HTTP 404, but it means something completely
  # different from a missing repo: the branch's history was REPLACED, so the new
  # head shares no commits at all with the old one. That is a stronger rewrite
  # signal than compare's own status=diverged (which still shares an ancestor),
  # and it is the canonical response to pushing a secret by accident — nuke the
  # history and force-push over it.
  #
  # These were previously misread as generic errors because the 404 branch above
  # greps for the literal message "Not Found". They then sat in 'queued' and were
  # re-fetched every tick forever: 119 of the 120 oldest queued candidates were
  # this case, burning roughly 8,600 API calls a day.
  #
  # A compare cannot return files in this state, so fall back to the head commit,
  # which survives the rewrite. That keeps the detectors running and lets the
  # co-occurrence rule below stay the thing that decides whether to report.
  if [[ "$COMPARE_CLASS" == "history-replaced" ]]; then
    HISTORY_REPLACED=1
    FORCE_PUSH=1
    log "scan: [$c_id] history REPLACED (no common ancestor) — refetching head commit"
    if ! fh_budget_can_spend 1; then
      log "scan: [$c_id] budget exhausted before fallback — leaving queued"
      continue
    fi
    COMPARE_JSON=$(gh api "/repos/$repo_name/commits/$head_sha" -q '.' 2>/dev/null || echo '{"error":"fetch-failed"}')
    fh_budget_spend 1 "commit-fallback"
    BUDGET_SPENT=$((BUDGET_SPENT + 1))
    COMPARE_CLASS=$(fh_classify_compare "$COMPARE_JSON")
    if [[ "$COMPARE_CLASS" == "repo-gone" || "$COMPARE_CLASS" == "error" ]]; then
      log "scan: [$c_id] head commit unreachable after rewrite — retiring candidate"
      sqlite3 "$FH_DB" "UPDATE candidates SET state='dead' WHERE id=$c_id;" 2>/dev/null || true
      continue
    fi
  fi

  # A diff GitHub refuses to generate will never succeed on a retry, so retiring
  # the candidate is the only thing that stops it re-fetching every tick.
  if [[ "$COMPARE_CLASS" == "diff-too-large" ]]; then
    log "scan: [$c_id] diff too large for the API — retiring candidate"
    sqlite3 "$FH_DB" "UPDATE candidates SET state='dead' WHERE id=$c_id;" 2>/dev/null || true
    continue
  fi

  # Check for API errors — leave candidate queued for retry
  if [[ "$COMPARE_CLASS" == "error" ]]; then
    log "scan: [$c_id] API error — skipping, remains queued"
    continue
  fi

  FETCHED=$((FETCHED + 1))

  # status: "diverged" is compare's own force-push signal, and unlike the
  # ingest-time heuristic that was removed (GH Archive intra-hour ordering is not
  # strict; ~79K false positives) it is authoritative. The commit fallback above
  # carries no status field, which is fine: it only runs once FORCE_PUSH is set.
  if [[ "$COMPARE_CLASS" == "diverged" ]]; then
    FORCE_PUSH=1
    log "scan: [$c_id] force-push CONFIRMED (compare status=diverged) — deferring; only fires with co-occurring hit"
  fi

  # total_commits already rides along in the response we just paid for. An
  # unusually large single push is the shape of a bulk import — someone moving an
  # internal repo into a public one in one shot. In a 119-response sample of this
  # candidate population the maximum was 8, so the default threshold sits far
  # above normal traffic; it is deferred to co-occurrence regardless, since a big
  # push on its own is just a big push.
  COMMIT_COUNT=$(echo "$COMPARE_JSON" | python3 -c "import json,sys; print(json.load(sys.stdin).get('total_commits') or 0)" 2>/dev/null || echo 0)
  [[ "$COMMIT_COUNT" =~ ^[0-9]+$ ]] || COMMIT_COUNT=0
  if (( COMMIT_COUNT >= ${GP_FH_BULK_COMMIT_THRESHOLD:-100} )); then
    BULK_PUSH=1
    log "scan: [$c_id] bulk push ($COMMIT_COUNT commits) — deferring; only fires with co-occurring hit"
  fi

  # Extract file list and patches from the compare response
  FILES_JSON=$(echo "$COMPARE_JSON" | python3 -c "
import json, sys
d = json.load(sys.stdin)
files = d.get('files', [])
for f in files:
    print(json.dumps({'filename': f.get('filename', ''),
                      'patch': (f.get('patch', '') or '')[:20000]}))
" 2>/dev/null || echo '')

  # ---- filename detector (spec §5 D5 step 1: cheapest first) -----------------
  CANDIDATE_OTHER_HITS=0
  # The exclude pass suppresses the template/public half of a pattern that is
  # otherwise correct: .env.example next to .env, id_rsa.pub next to id_rsa.
  # POSIX ERE has no negative lookahead, so it has to be a second grep. The
  # '^$' default is deliberate -- an empty GP_FH_FILE_EXCLUDE would otherwise
  # match every filename and silently disable the whole detector.
  FILE_EXCLUDE="${GP_FH_FILE_EXCLUDE:-^$}"
  [[ -z "$FILE_EXCLUDE" ]] && FILE_EXCLUDE='^$'
  while IFS= read -r fname; do
    [[ -z "$fname" ]] && continue
    if echo "$fname" | grep -qE "${GP_FH_FILE_PATTERNS}" 2>/dev/null \
       && ! echo "$fname" | grep -qiE "${FILE_EXCLUDE}" 2>/dev/null; then
      # A filename hit alone (no secret extracted) is a medium finding.
      # The CISA case would have fired here on file names alone. (spec §5 D5)
      matched_pattern=$(echo "$fname" | grep -oE "${GP_FH_FILE_PATTERNS}" | head -1)
      fh_attrib=$(fh_attrib_resolve "$repo_name" "$fname" "filename:${matched_pattern}")
      sqlite3 "$FH_DB" \
        "INSERT OR IGNORE INTO findings(candidate_id,repo_name,commit_sha,file_path,rule,secret_hash,severity,attribution,validated,created_ts)
         VALUES($c_id,'$repo_name','$head_sha','$fname','filename:${matched_pattern}','$(fh_sha256 "${repo_name}:${fname}:filename:${NOW}")','medium','${fh_attrib}','no',$NOW);" 2>/dev/null || true
      FOUND=$((FOUND + 1))
      CANDIDATE_OTHER_HITS=$((CANDIDATE_OTHER_HITS + 1))
      fh_notify_finding "$fh_attrib" "ghprowl-fh: filename hit" "$repo_name / $fname matches filename detector" "$repo_name" "$head_sha" "filename:${matched_pattern}" "medium"
    fi
  done < <(echo "$FILES_JSON" | python3 -c "import json,sys; [print(json.loads(l)['filename']) for l in sys.stdin if l.strip()]" 2>/dev/null)

  # ---- gitleaks on patches (spec §5 D5 step 2) -------------------------------
  # Write patches to a temp dir, run gitleaks, delete immediately.
  # NEVER persist raw patch content. (spec §5 D5, C3)
  PATCH_DIR="$FH_TMP/scan-${c_id}-$$"
  mkdir -p "$PATCH_DIR" 2>/dev/null

  echo "$FILES_JSON" | while IFS= read -r fj; do
    [[ -z "$fj" ]] && continue
    fname=$(python3 -c "import json,sys; print(json.loads(sys.stdin)['filename'])" <<< "$fj" 2>/dev/null)
    patch_content=$(python3 -c "import json,sys; print(json.loads(sys.stdin).get('patch',''))" <<< "$fj" 2>/dev/null)
    [[ -z "$fname" || -z "$patch_content" || "$patch_content" == "None" ]] && continue
    # Use basename to avoid directory traversal in the temp path
    fpath="$PATCH_DIR/${fname##*/}"
    printf '%s\n' "$patch_content" > "$fpath" 2>/dev/null
  done

  # Run gitleaks if any patch files were written
  if ls "$PATCH_DIR"/* 2>/dev/null | grep -q . 2>/dev/null; then
    GITLEAKS_OUT=$("${GP_FH_GITLEAKS}" detect --source="$PATCH_DIR" --no-git -f json 2>/dev/null || echo '[]')

    # Parse gitleaks JSON → TSV and process each finding.
    # gitleaks -f json outputs: [{RuleID, Secret, File, Commit, Description, ...}]
    # We store sha256(secret), NEVER plaintext. (spec §5 D5 step 2)
    echo "$GITLEAKS_OUT" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    data = []
if not isinstance(data, list):
    data = []
for f in data:
    secret = f.get('Secret', '')
    if not secret:
        continue
    rule = f.get('RuleID', 'unknown')
    fpath = f.get('File', '')
    commit = f.get('Commit', '')
    desc = f.get('Description', '')
    print(f'{secret}\t{rule}\t{fpath}\t{commit}\t{desc}')
" 2>/dev/null | while IFS=$'\t' read -r secret rule fpath commit desc; do
      [[ -z "$secret" ]] && continue
      secret_hash=$(fh_sha256 "$secret")

      # Severity from gitleaks rule + our own heuristics
      case "$rule" in
        *aws*|*private-key*|*generic-api-key*) severity='critical' ;;
        *jwt*|*token*|*secret*) severity='high' ;;
        *) severity='medium' ;;
      esac

      fh_attrib=$(fh_attrib_resolve "$repo_name" "$fpath" "$rule")

      # In-scope findings are actionable — bump severity one level
      if [[ "$fh_attrib" == in-scope:* ]]; then
        case "$severity" in
          medium) severity='high' ;;
          high) severity='critical' ;;
          low) severity='medium' ;;
        esac
      fi

      sqlite3 "$FH_DB" \
        "INSERT OR IGNORE INTO findings(candidate_id,repo_name,commit_sha,file_path,rule,secret_hash,severity,attribution,validated,created_ts)
         VALUES($c_id,'$repo_name','$commit','$fpath','$rule','$secret_hash','$severity','${fh_attrib}','no',$NOW);" 2>/dev/null || true

      # fh_notify_finding handles both tier 1 (in-scope → attributed topic)
      # and tier 2 (universal high-signal → GP_FH_NTFY_TOPIC_UNIVERSAL if set)
      fh_notify_finding "$fh_attrib" \
        "ghprowl-fh: $severity $rule" \
        "$repo_name / $fpath matches $rule (attribution: $fh_attrib)" \
        "$repo_name" "$commit" "$rule" "$severity"

      FOUND=$((FOUND + 1))
      CANDIDATE_OTHER_HITS=$((CANDIDATE_OTHER_HITS + 1))
    done
  fi

  # Clean up temp patches immediately — never persist raw content (C3, §5 D5)
  rm -rf "$PATCH_DIR" 2>/dev/null

  # Deferred structural findings. A structural signal describes what happened to
  # the repository rather than what was in the diff, and on its own every one of
  # them is routine: people force-push, rewrite history and land big imports all
  # day. They only become interesting on a candidate where a detector ALSO fired,
  # which reads as scrubbing rather than housekeeping. That gate is what keeps
  # these from repeating the 138/day force-push flood (spec §5 D5).
  if (( CANDIDATE_OTHER_HITS > 0 )); then
    # Separate rules so triage can tell them apart: a diverged compare still
    # shares an ancestor, while a replaced history shares nothing and is the
    # stronger scrubbing signal.
    if (( HISTORY_REPLACED )); then
      emit_structural_finding "panic:history-replaced" \
        "ghprowl-fh: history replaced (with hits)" \
        "history REPLACED (no common ancestor) with co-occurring detector hits"
    elif (( FORCE_PUSH )); then
      emit_structural_finding "panic:force-push" \
        "ghprowl-fh: force-push (with hits)" \
        "force-push with co-occurring detector hits"
    fi
    if (( BULK_PUSH )); then
      emit_structural_finding "bulk:mass-commit" \
        "ghprowl-fh: bulk push (with hits)" \
        "bulk push of ${COMMIT_COUNT} commits with co-occurring detector hits"
    fi
  fi

  # Mark candidate as scanned
  sqlite3 "$FH_DB" "UPDATE candidates SET state='fetched' WHERE id=$c_id;" 2>/dev/null || true

done <<< "$CANDIDATES"

# ---- summary ----------------------------------------------------------------
TOTAL_FINDINGS=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM findings;" 2>/dev/null || echo 0)
log "scan: DONE — scanned=$SCANNED fetched=$FETCHED found_this_run=$FOUND total_findings=$TOTAL_FINDINGS budget_spent=$BUDGET_SPENT"
echo "firehose scan: $SCANNED scanned, $FETCHED fetched, $FOUND findings this run ($TOTAL_FINDINGS total, $BUDGET_SPENT API calls)"
