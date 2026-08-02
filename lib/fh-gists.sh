#!/usr/bin/env bash
# fh-gists.sh — poll recent public gists and scan their contents.
# Called by 'ghprowl firehose gists'.
#
# WHY THIS IS A POLLER AND NOT A DETECTOR ON THE EVENT STREAM
#   GistEvent no longer exists in the public event stream. A census of a full GH
#   Archive hour (172,166 events) returned zero of them, so the firehose ingest
#   path cannot see gists at all. The REST endpoint /gists/public still lists
#   recent public gists, so gists get their own small poller.
#
# WHY CONTENT IS SCANNED HERE BUT FILENAMES CARRY THE PUSH PATH
#   For pushes, a filename is strong evidence: someone committed a file called
#   `.env`. For gists it is nearly worthless — GitHub names an unnamed paste
#   `gistfile1.txt`, and in a 107-file sample the shipped filename rule matched
#   nothing at all. The signal in a gist is what is inside it, so gitleaks does
#   the work here and the filename detector rides along only because it is free.
#
# WHY THIS IS CHEAP
#   The listing costs one API call per 100 gists, and every file in it carries a
#   raw_url on gist.githubusercontent.com. Those raw fetches do NOT consume the
#   REST quota (verified: remaining unchanged across a fetch), so full content
#   scanning costs roughly three metered calls an hour.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/fh-lib.sh"

usage(){
  cat <<EOF
ghprowl firehose gists — poll and scan recent public gists

  --pages N    Listing pages to walk, 100 gists each (default: GP_FH_GIST_PAGES)
  --dry-run    Report what would be scanned; zero writes, zero content fetches
  --help       This message

Stops early at the cursor, so a normal run only covers gists created since the
last one and a caught-up run costs a single call. The listing is metered; raw
content fetches are not. Polling shares the firehose lock, so a tick can be
skipped by a long scan — the extra default pages exist to absorb that.
EOF
}

DRY_RUN=0
PAGES="${GP_FH_GIST_PAGES:-5}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --pages) PAGES="${2:-5}"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    --help|-h) usage; exit 0 ;;
    *) echo "fh-gists: unknown option: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

fh_lock
fh_config_load
fh_db_init
fh_budget_init

MAX_FILE_KB="${GP_FH_GIST_MAX_FILE_KB:-4096}"
SKIP_EXT="${GP_FH_GIST_SKIP_EXT:-}"
CURSOR=""
[[ -f "$FH_GIST_CURSOR" ]] && CURSOR=$(cat "$FH_GIST_CURSOR" 2>/dev/null)

if ! fh_disk_check; then
  echo "firehose gists: disk over cap — refusing to run"
  exit 0
fi

if (( DRY_RUN )); then
  echo "DRY-RUN: would walk up to $PAGES listing page(s) of /gists/public"
  echo "DRY-RUN: cursor is ${CURSOR:-<none, first run>}"
  echo "DRY-RUN: zero writes, zero content fetches"
  exit 0
fi

NOW=$(fh_db_epoch)
SEEN=0; SCANNED=0; FOUND=0; SPENT=0; NEWEST=""

log "gists: polling /gists/public (cursor=${CURSOR:-none})"

mkdir -p "$FH_TMP"
STOP=0

for (( page=1; page<=PAGES; page++ )); do
  (( STOP )) && break
  if ! fh_budget_can_spend 1; then
    log "gists: budget exhausted at page $page — stopping"
    break
  fi

  LISTING=$(gh api "/gists/public?per_page=100&page=$page" 2>/dev/null || echo '[]')
  fh_budget_spend 1 "gists-list"
  SPENT=$((SPENT + 1))

  # id, created_at, then one filename/raw_url/size triple per file, tab-separated.
  ROWS=$(echo "$LISTING" | python3 -c "
import json, sys
try:
    gists = json.load(sys.stdin)
except Exception:
    gists = []
if not isinstance(gists, list):
    gists = []
for g in gists:
    gid = g.get('id') or ''
    created = g.get('created_at') or ''
    owner = (g.get('owner') or {}).get('login') or ''
    for name, meta in (g.get('files') or {}).items():
        print('\t'.join([gid, created, owner, name,
                         (meta or {}).get('raw_url') or '',
                         str((meta or {}).get('size') or 0)]))
" 2>/dev/null)

  [[ -z "$ROWS" ]] && { log "gists: page $page empty — stopping"; break; }

  while IFS=$'\t' read -r gid created owner fname raw_url fsize; do
    [[ -z "$gid" || -z "$raw_url" ]] && continue

    # The listing is newest-first, so the first row of the first page is the
    # next cursor. Record it before any early exit.
    [[ -z "$NEWEST" ]] && NEWEST="$created"

    # Everything from here down is older than the last run.
    if [[ -n "$CURSOR" && "$created" < "$CURSOR" ]]; then
      log "gists: reached cursor at $created — stopping"
      STOP=1
      break
    fi
    [[ -n "$CURSOR" && "$created" == "$CURSOR" ]] && { STOP=1; break; }

    SEEN=$((SEEN + 1))
    gist_repo="gist:${gid}"

    # Filename detector. Rarely fires on gists but costs nothing to try, and the
    # exclude pass applies exactly as it does on the push path.
    if echo "$fname" | grep -qE "${GP_FH_FILE_PATTERNS}" 2>/dev/null \
       && ! echo "$fname" | grep -qiE "${GP_FH_FILE_EXCLUDE:-^$}" 2>/dev/null; then
      matched=$(echo "$fname" | grep -oE "${GP_FH_FILE_PATTERNS}" | head -1)
      fh_attrib=$(fh_attrib_resolve "$gist_repo" "$fname" "filename:${matched}")
      sqlite3 "$FH_DB" \
        "INSERT OR IGNORE INTO findings(candidate_id,repo_name,commit_sha,file_path,rule,secret_hash,severity,attribution,validated,created_ts)
         VALUES(0,'$gist_repo','','$fname','filename:${matched}','$(fh_sha256 "${gist_repo}:${fname}:filename")','medium','${fh_attrib}','no',$NOW);" 2>/dev/null || true
      FOUND=$((FOUND + 1))
      fh_notify_finding "$fh_attrib" "ghprowl-fh: gist filename hit" \
        "gist ${gid} / ${fname} matches filename detector" "$gist_repo" "" "filename:${matched}" "medium"
    fi

    # Type first, then size. Binary media and archives are a third of gist files
    # by count but roughly two thirds by bytes, and gitleaks cannot read any of
    # them — dropping those is what makes a generous size cap affordable for the
    # text that actually carries secrets.
    if [[ -n "$SKIP_EXT" ]] && echo "$fname" | grep -qiE "$SKIP_EXT" 2>/dev/null; then
      continue
    fi
    if (( fsize > MAX_FILE_KB * 1024 )); then
      log "gists: [$gid] skipping $fname ($(( fsize / 1024 )) KB > ${MAX_FILE_KB} KB)"
      continue
    fi

    # Raw fetch — unmetered, so no budget spend here.
    GIST_DIR="$FH_TMP/gist-${gid}-$$"
    mkdir -p "$GIST_DIR" 2>/dev/null
    safe_name="${fname##*/}"
    [[ -z "$safe_name" ]] && safe_name="gistfile"
    if ! curl -sf --max-time 20 -o "$GIST_DIR/$safe_name" "$raw_url" 2>/dev/null; then
      rm -rf "$GIST_DIR" 2>/dev/null
      continue
    fi
    SCANNED=$((SCANNED + 1))

    GITLEAKS_OUT=$("${GP_FH_GITLEAKS}" detect --source="$GIST_DIR" --no-git -f json 2>/dev/null || echo '[]')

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
    print(f\"{secret}\t{f.get('RuleID','unknown')}\")
" 2>/dev/null | while IFS=$'\t' read -r secret rule; do
      [[ -z "$secret" ]] && continue
      secret_hash=$(fh_sha256 "$secret")
      case "$rule" in
        *aws*|*private-key*|*generic-api-key*) severity='critical' ;;
        *jwt*|*token*|*secret*) severity='high' ;;
        *) severity='medium' ;;
      esac
      fh_attrib=$(fh_attrib_resolve "$gist_repo" "$fname" "$rule")
      if [[ "$fh_attrib" == in-scope:* ]]; then
        case "$severity" in
          medium) severity='high' ;;
          high) severity='critical' ;;
          low) severity='medium' ;;
        esac
      fi
      sqlite3 "$FH_DB" \
        "INSERT OR IGNORE INTO findings(candidate_id,repo_name,commit_sha,file_path,rule,secret_hash,severity,attribution,validated,created_ts)
         VALUES(0,'$gist_repo','','$fname','$rule','$secret_hash','$severity','${fh_attrib}','no',$NOW);" 2>/dev/null || true
      fh_notify_finding "$fh_attrib" "ghprowl-fh: $severity $rule (gist)" \
        "gist ${gid} / ${fname} matches $rule (owner: ${owner:-anonymous}, attribution: $fh_attrib)" \
        "$gist_repo" "" "$rule" "$severity"
    done

    # Never persist raw paste content (C3).
    rm -rf "$GIST_DIR" 2>/dev/null
  done <<< "$ROWS"
done

# Advance only on a clean pass; a budget stop leaves the cursor so the gap is
# re-covered next run rather than silently skipped.
if [[ -n "$NEWEST" ]]; then
  printf '%s\n' "$NEWEST" > "$FH_GIST_CURSOR"
fi

TOTAL=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM findings;" 2>/dev/null || echo 0)
log "gists: DONE — seen=$SEEN content_scanned=$SCANNED found=$FOUND api_calls=$SPENT cursor=$NEWEST"
echo "firehose gists: $SEEN new gist files, $SCANNED scanned, $FOUND findings ($TOTAL total, $SPENT API calls)"
