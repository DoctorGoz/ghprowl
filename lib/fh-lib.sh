#!/usr/bin/env bash
# fh-lib — firehose shared engine (sources ghprowl-lib.sh for log/notify/marker helpers).
# Every firehose script sources this file first.
set -uo pipefail

export GP_ROOT="${GP_ROOT:-$HOME/.ghprowl}"
export GP_DIR="${GP_ROOT}/firehose"         # satisfy ghprowl-lib.sh's GP_DIR requirement
export GP_TARGET="firehose"
export LOG="${GP_DIR}/ghprowl-fh.log"       # firehose gets its own log, not per-target

# Source the shared engine for log() and notify(). It exports PATH and sets up
# the marker/ledger helpers, which the attribution path reuses.
if [[ -f "$GP_ROOT/lib/ghprowl-lib.sh" ]]; then
  . "$GP_ROOT/lib/ghprowl-lib.sh"
else
  # Degrade gracefully if ghprowl-lib.sh is absent (selftest in isolation).
  ts(){ date -u +%Y-%m-%dT%H:%M:%SZ; }
  log(){ echo "[$(ts)] firehose: $*" >> "${LOG:-/dev/stderr}"; }
  notify(){ return 0; }
fi

# ---- paths ----------------------------------------------------------------
export FH_DIR="$GP_ROOT/firehose"
export FH_DB="$FH_DIR/fh.db"
export FH_CONFIG="$FH_DIR/config.env"
export FH_TEMPLATE="$FH_DIR/_template"
export FH_BUDGET_FILE="$FH_DIR/budget.json"
export FH_CURSOR="$FH_DIR/cursor"
export FH_GIST_CURSOR="$FH_DIR/gists.cursor"
export FH_SIGS="$FH_DIR/exfil-signatures.tsv"
export FH_ATTRIB_EXTRA="$FH_DIR/attribution-extra.tsv"
export FH_TMP="$FH_DIR/tmp"
export FH_FIXTURES="$FH_DIR/fixtures"
export FH_LOCK="$GP_ROOT/.firehose.lock"

# ---- config ----------------------------------------------------------------
fh_config_defaults(){
  GP_FH_API_BUDGET_PER_HOUR="${GP_FH_API_BUDGET_PER_HOUR:-3000}"
  GP_FH_API_FLOOR="${GP_FH_API_FLOOR:-1500}"
  GP_FH_MAX_DISK_MB="${GP_FH_MAX_DISK_MB:-8192}"
  GP_FH_WINDOW_HOURS="${GP_FH_WINDOW_HOURS:-24}"
  GP_FH_PANIC_WINDOW_MIN="${GP_FH_PANIC_WINDOW_MIN:-60}"
  GP_FH_KEEP_RAW="${GP_FH_KEEP_RAW:-0}"
  GP_FH_ENABLE_D4="${GP_FH_ENABLE_D4:-0}"
  GP_FH_NAME_PATTERNS="${GP_FH_NAME_PATTERNS:-private internal confidential backup bak dump secret cred passwd password prod production archive export}"
  GP_FH_FILE_PATTERNS="${GP_FH_FILE_PATTERNS:-\.env\$|credentials|\.pem\$|id_rsa|\.pfx\$|\.p12\$|\.kdbx\$|password|secret|token|\.npmrc\$|\.pypirc\$|\.aws/|\.ssh/|\.sql\$|\.bak\$|dump}"
  GP_FH_ATTRIB_SOURCES="${GP_FH_ATTRIB_SOURCES:-targets engagement extra}"
  GP_FH_ATTRIB_ENGAGEMENT_DIR="${GP_FH_ATTRIB_ENGAGEMENT_DIR:-}"
  GP_FH_SCAN_BATCH="${GP_FH_SCAN_BATCH:-200}"
  GP_FH_GITLEAKS="${GP_FH_GITLEAKS:-gitleaks}"
  # Cap the window at 48h — beyond that the pushes table loses its utility for
  # panic correlation and the disk cost is unjustified.
  (( GP_FH_WINDOW_HOURS > 48 )) && GP_FH_WINDOW_HOURS=48
  # API budget must leave at least 500/hr for targeted mode.
  (( GP_FH_API_BUDGET_PER_HOUR > 4000 )) && GP_FH_API_BUDGET_PER_HOUR=4000
}

fh_config_load(){
  # Source the gitignored config if it exists; fall back to template defaults.
  if [[ -f "$FH_CONFIG" ]]; then
    set -a; . "$FH_CONFIG"; set +a
  elif [[ -f "$FH_TEMPLATE/config.env" ]]; then
    set -a; . "$FH_TEMPLATE/config.env"; set +a
  fi
  fh_config_defaults
}

# On first run, seed the gitignored state from templates so the operator has
# a local copy they can edit without git touching it.
fh_first_run(){
  [[ -f "$FH_CONFIG" ]] || cp "$FH_TEMPLATE/config.env" "$FH_CONFIG" 2>/dev/null || true
  [[ -f "$FH_SIGS"    ]] || cp "$FH_TEMPLATE/exfil-signatures.tsv" "$FH_SIGS" 2>/dev/null || true
  mkdir -p "$FH_TMP" "$FH_FIXTURES"
}

# ---- locking (fd 7) -------------------------------------------------------
# fd 8 = run_all --all lock, fd 9 = per-target watch lock. fd 7 is the firehose
# run-level lock — prevents overlapping ingest/scan/gc ticks from cron.
fh_lock(){
  exec 7>"$FH_LOCK"
  flock -n 7 || { echo "ghprowl firehose: already running — skipping this tick" >&2; exit 0; }
}

# ---- database --------------------------------------------------------------
fh_db_init(){
  mkdir -p "$FH_DIR"
  sqlite3 "$FH_DB" <<'SQL'
CREATE TABLE IF NOT EXISTS pushes (
  repo_id     INTEGER NOT NULL,
  ref         TEXT    NOT NULL,
  repo_name   TEXT    NOT NULL,
  actor       TEXT    NOT NULL,
  first_before TEXT   NOT NULL,
  last_head    TEXT   NOT NULL,
  push_count  INTEGER NOT NULL DEFAULT 1,
  first_ts    INTEGER NOT NULL,
  last_ts     INTEGER NOT NULL,
  PRIMARY KEY (repo_id, ref)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_pushes_ts ON pushes(last_ts);

CREATE TABLE IF NOT EXISTS candidates (
  id          INTEGER PRIMARY KEY,
  repo_name   TEXT NOT NULL,
  ref         TEXT,
  base_sha    TEXT,
  head_sha    TEXT,
  detector    TEXT NOT NULL,
  priority    INTEGER NOT NULL,
  state       TEXT NOT NULL DEFAULT 'queued',
  detail      TEXT,
  created_ts  INTEGER NOT NULL,
  UNIQUE(repo_name, ref, base_sha, head_sha, detector)
);
CREATE INDEX IF NOT EXISTS idx_cand_state ON candidates(state, priority, created_ts);

CREATE TABLE IF NOT EXISTS findings (
  id           INTEGER PRIMARY KEY,
  candidate_id INTEGER,
  repo_name    TEXT NOT NULL,
  commit_sha   TEXT,
  file_path    TEXT,
  rule         TEXT,
  secret_hash  TEXT NOT NULL,
  severity     TEXT NOT NULL,
  attribution  TEXT NOT NULL,
  validated    TEXT NOT NULL DEFAULT 'no',
  created_ts   INTEGER NOT NULL,
  UNIQUE(secret_hash, repo_name, file_path)
);

CREATE TABLE IF NOT EXISTS seen_actors (actor TEXT PRIMARY KEY, first_ts INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS api_log (
  ts INTEGER NOT NULL, endpoint TEXT NOT NULL, status INTEGER, cost INTEGER NOT NULL DEFAULT 1
);
SQL
}

fh_db_epoch(){ date -u +%s; }

# ---- disk cap --------------------------------------------------------------
# Enforced at ingest start. A full disk is an expected steady state, not a
# failure — exit 0 so cron does not scream.
fh_disk_check(){
  local sz; sz=$(du -sm "$FH_DIR" 2>/dev/null | awk '{print $1}') || sz=0
  if (( sz > GP_FH_MAX_DISK_MB )); then
    log "DISKFULL: firehose/ is ${sz} MB, cap is ${GP_FH_MAX_DISK_MB} MB — stopping"
    return 1
  fi
  return 0
}

# ---- API budget (token bucket in budget.json) ------------------------------
fh_budget_init(){
  [[ -f "$FH_BUDGET_FILE" ]] && return 0
  local now; now=$(fh_db_epoch)
  # bucket: {remaining, last_refill_ts, hourly_rate}
  cat > "$FH_BUDGET_FILE" <<< "{\"remaining\":$GP_FH_API_BUDGET_PER_HOUR,\"last_refill_ts\":$now,\"hourly_rate\":$GP_FH_API_BUDGET_PER_HOUR}"
}

fh_budget_refill(){
  local now rate last elapsed to_add
  now=$(fh_db_epoch)
  rate=$(python3 -c "import json; print(json.load(open('$FH_BUDGET_FILE'))['hourly_rate'])" 2>/dev/null || echo "$GP_FH_API_BUDGET_PER_HOUR")
  last=$(python3 -c "import json; print(json.load(open('$FH_BUDGET_FILE'))['last_refill_ts'])" 2>/dev/null || echo "$now")
  elapsed=$(( (now - last) / 3600 ))
  if (( elapsed > 0 )); then
    to_add=$(( elapsed * rate ))
    python3 -c "
import json
b = json.load(open('$FH_BUDGET_FILE'))
b['remaining'] = min(b['remaining'] + $to_add, b['hourly_rate'])
b['last_refill_ts'] = $now
json.dump(b, open('$FH_BUDGET_FILE', 'w'))
"
    log "budget: refilled +${to_add} tokens, now at $(fh_budget_remaining)"
  fi
}

fh_budget_remaining(){
  python3 -c "import json; print(json.load(open('$FH_BUDGET_FILE'))['remaining'])" 2>/dev/null || echo "0"
}

# Check whether we can spend N tokens. Refills first, then checks the floor
# against the live API rate-limit as a second sanity gate.
fh_budget_can_spend(){
  local need="${1:-1}"
  fh_budget_refill
  local rem; rem=$(fh_budget_remaining)
  if (( rem < need )); then
    log "BUDGET: need ${need}, have ${rem} — waiting for refill"
    return 1
  fi
  # Check live rate-limit: if core remaining is below the floor, stop to
  # protect targeted mode's minimum viable budget.
  local core; core=$(gh api /rate_limit --jq '.resources.core.remaining' 2>/dev/null || echo "9999")
  if (( core < GP_FH_API_FLOOR )); then
    log "BUDGET: core remaining ${core} below floor ${GP_FH_API_FLOOR} — deferring to targeted mode"
    return 1
  fi
  return 0
}

fh_budget_spend(){
  local cost="${1:-1}" endpoint="${2:-unknown}"
  python3 -c "
import json
b = json.load(open('$FH_BUDGET_FILE'))
b['remaining'] = max(0, b['remaining'] - $cost)
json.dump(b, open('$FH_BUDGET_FILE', 'w'))
"
  local now; now=$(fh_db_epoch)
  sqlite3 "$FH_DB" "INSERT INTO api_log(ts,endpoint,status,cost) VALUES($now,'$endpoint',200,$cost);" 2>/dev/null || true
}

# ---- attribution -----------------------------------------------------------
# Build a flat identifier→handle index from configured sources.
# Outputs TSV to stdout: identifier<TAB>handle<TAB>source
fh_attrib_build(){
  local sources="${GP_FH_ATTRIB_SOURCES:-}"
  local engagement_dir="${GP_FH_ATTRIB_ENGAGEMENT_DIR:-}"

  # Source 1: targeted-mode marker catalogs. Highest confidence, fewest entries.
  # For each configured target, pull GP_DOMAINS, GP_GH_ORGS, and markers.tsv.
  if [[ "$sources" == *targets* ]]; then
    for d in "$GP_ROOT"/targets/*/; do
      local handle; handle=$(basename "$d")
      [[ "$handle" == _* ]] && continue
      [[ -f "$d/config.env" ]] || continue
      # Extract GP_DOMAINS and GP_GH_ORGS from config
      local domains orgs
      domains=$(sed -n 's/^GP_DOMAINS="\(.*\)"$/\1/p' "$d/config.env" 2>/dev/null)
      orgs=$(sed -n 's/^GP_GH_ORGS="\(.*\)"$/\1/p' "$d/config.env" 2>/dev/null)
      for domain in $domains; do
        [[ -n "$domain" && "$domain" != "CHANGEME"* ]] && printf '%s\t%s\ttargets\n' "$domain" "$handle"
      done
      for org in $orgs; do
        [[ -n "$org" && "$org" != "CHANGEME"* ]] && printf '%s\t%s\ttargets\n' "$org" "$handle"
      done
      # Pull markers from markers.tsv (the broad set, not just ranked).
      # Skip env-var kind — generic env-var names (PASSWORD, API_KEY, etc.)
      # match random filenames in the firehose haystack. Domains, endpoints,
      # and internal hosts are domain-like and unlikely to false-match.
      if [[ -f "$d/markers.tsv" ]]; then
        grep -v '^#' "$d/markers.tsv" 2>/dev/null | awk -F'\t' -v h="$handle" 'NF>=2 && $2=="env-var"{next} NF>=1{print $1"\t"h"\ttargets"}'
      fi
    done
  fi

  # Source 2: engagement-directory adapter. Breadth source — parse in-scope
  # domains and orgs from per-engagement scope files. On a host running the
  # engagement workflow, this typically supplies 10x more programs than (1).
  if [[ "$sources" == *engagement* && -n "$engagement_dir" && -d "$engagement_dir" ]]; then
    for d in "$engagement_dir"/*/; do
      local handle; handle=$(basename "$d")
      [[ "$handle" == _* ]] && continue
      local scope_file="$d/scope.md"
      [[ -f "$scope_file" ]] || continue
      # Pull domain-like lines from scope — the format varies but domain
      # patterns are distinctive enough to extract heuristically.
      grep -oE '([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}' "$scope_file" 2>/dev/null \
        | sort -u | while read -r domain; do
          printf '%s\t%s\tengagement\n' "$domain" "$handle"
        done
      # Also capture GitHub org names if they appear in scope
      grep -oE 'github\.com/([a-zA-Z0-9][-a-zA-Z0-9]*)' "$scope_file" 2>/dev/null \
        | sed 's|github.com/||' | sort -u | while read -r org; do
          printf '%s\t%s\tengagement\n' "$org" "$handle"
        done
    done
  fi

  # Source 3: operator-maintained free-form list. Lowest-tech, highest-control.
  if [[ "$sources" == *extra* && -f "$FH_ATTRIB_EXTRA" ]]; then
    grep -v '^#' "$FH_ATTRIB_EXTRA" 2>/dev/null | awk -F'\t' 'NF>=2{print $1"\t"$2"\textra"}'
  fi
}

# Resolve a finding's attribution against the cached index.
# Returns "in-scope:<handle>" or "unknown". Prints to stdout.
fh_attrib_resolve(){
  local repo_name="$1" file_path="${2:-}" rule="${3:-}"
  local hay; hay=$(printf '%s %s %s' "$repo_name" "$file_path" "$rule" | tr 'A-Z' 'a-z')
  local cache_file="$FH_DIR/attrib-cache.tsv"
  local sources_file="$FH_DIR/attrib-cache.sources"

  # Rebuild cache if sources changed, source files are newer, or cache is absent.
  # We track the GP_FH_ATTRIB_SOURCES string that built the cache so an env-var
  # change invalidates it — timestamp checks alone miss this. (caught by selftest T11c)
  local need_rebuild=1
  if [[ -f "$cache_file" && -f "$sources_file" ]]; then
    local cached_sources; cached_sources=$(cat "$sources_file")
    if [[ "$cached_sources" == "${GP_FH_ATTRIB_SOURCES:-} ${GP_FH_ATTRIB_ENGAGEMENT_DIR:-}" ]]; then
      need_rebuild=0
      [[ "$GP_FH_ATTRIB_SOURCES" == *targets* ]] && [[ -n "$(find "$GP_ROOT/targets" -newer "$cache_file" 2>/dev/null | head -1)" ]] && need_rebuild=1
      [[ -f "$FH_ATTRIB_EXTRA" && "$FH_ATTRIB_EXTRA" -nt "$cache_file" ]] && need_rebuild=1
    fi
  fi
  if (( need_rebuild )); then
    fh_attrib_build | sort -u > "$cache_file"
    printf '%s\n' "${GP_FH_ATTRIB_SOURCES:-} ${GP_FH_ATTRIB_ENGAGEMENT_DIR:-}" > "$sources_file"
  fi

  # Substring test against the index — same semantics as matches_marker().
  # Firehose attribution wants breadth (many identifiers), unlike targeted
  # mode's few/rare markers.
  local match_handle=""
  while IFS=$'\t' read -r identifier handle source; do
    [[ -z "$identifier" ]] && continue
    local lower_id; lower_id=$(printf '%s' "$identifier" | tr 'A-Z' 'a-z')
    [[ "$hay" == *"$lower_id"* ]] && { match_handle="$handle"; break; }
  done < "$cache_file"

  if [[ -n "$match_handle" ]]; then
    echo "in-scope:$match_handle"
  else
    echo "unknown"
  fi
}

# ---- helpers ---------------------------------------------------------------
fh_sha256(){ printf '%s' "$1" | sha256sum | awk '{print $1}'; }

# Build a GitHub URL from repo and optional commit SHA.
fh_github_url(){
  local repo="$1" sha="${2:-}"
  # Gist findings carry a "gist:<id>" pseudo-repo because gists have no
  # owner/name pair. They also live on a different host, so the notification
  # Click header has to be built differently or it lands on a 404.
  if [[ "$repo" == gist:* ]]; then
    echo "https://gist.github.com/${repo#gist:}"
    return
  fi
  if [[ -n "$sha" && "$sha" != "0000000000000000000000000000000000000000" ]]; then
    echo "https://github.com/$repo/commit/$sha"
  else
    echo "https://github.com/$repo"
  fi
}

# Classify a compare (or commit-fallback) response body into one token.
#
# This lives here rather than inline in fh-scan.sh so the scanner and the
# selftest grade the same implementation. A duplicated copy is how the filename
# rule silently regressed: the test kept asserting a pattern set that had been
# removed from the shipped config months earlier.
#
# The subtlety worth preserving: GitHub answers HTTP 404 for two unrelated
# conditions, and only the message body separates them.
#
#   repo-gone         404 "Not Found" — repo deleted or went private. Confirms
#                     a panic candidate.
#   history-replaced  404 "No common ancestor" — the branch's history was
#                     replaced outright, so the new head shares no commits with
#                     the old. A stronger rewrite signal than status=diverged,
#                     which still shares an ancestor.
#   takedown          451 — access blocked for legal reasons (DMCA). A repo
#                     pulled shortly after a push is a strong "something got
#                     published that should not have been".
#   repo-empty        409 — repository has no commits. Every candidate comes
#                     from a PushEvent, so a now-empty repo means the history
#                     was wiped rather than that it was never populated.
#   diff-too-large    422 — GitHub declines to generate the diff. Never succeeds
#                     on retry, so the candidate has to be retired, not requeued.
#   error             anything else; safe to retry later.
#   diverged          successful compare showing a force-push.
#   ok                successful compare, nothing structural to report.
#
# takedown and repo-empty are wired from documented API behaviour rather than
# observed traffic: neither appeared in a 240-response census. They are cheap to
# carry, and even when the finding never fires they keep those responses out of
# the retry loop that "No common ancestor" was stuck in.
#
# Order matters. "No common ancestor" is itself a 404 and must be tested before
# the generic 404, and the sentinel '"error"' is tested last so a real API
# message always wins over our own fetch-failure marker.
fh_classify_compare(){
  local body="$1"
  case "$body" in
    *'No common ancestor'*) echo "history-replaced"; return ;;
    *'taking too long'*)    echo "diff-too-large";   return ;;
    *'Git Repository is empty'*|*'"status":"409"'*) echo "repo-empty"; return ;;
    *'Unavailable For Legal Reasons'*|*'access blocked'*|*'"status":"451"'*)
                            echo "takedown";         return ;;
    *'"Not Found"'*)        echo "repo-gone";        return ;;
    *'"error"'*)            echo "error";            return ;;
  esac
  local st
  st=$(python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('status',''))" \
       <<< "$body" 2>/dev/null || echo '')
  if [[ "$st" == "diverged" ]]; then echo "diverged"; else echo "ok"; fi
}

# Send a finding notification. Two tiers:
#
#   Tier 1 (in-scope): ALWAYS notify to the attributed target's ntfy topic.
#       These are the findings you can actually act on — your programs, your
#       submission pipeline. Includes a Click header so tapping the
#       notification opens the repo/commit directly in GitHub.
#
#   Tier 2 (universal high-signal): notify to an OPTIONAL separate topic for
#       findings that are inherently interesting regardless of whose repo:
#       exfil-channel hits, confirmed panics (repo went private/deleted after
#       a push), and critical-severity gitleaks finds. These are the "someone
#       somewhere just leaked something real" alerts — maybe 1-2/day. Set
#       GP_FH_NTFY_TOPIC_UNIVERSAL to enable; unset = skip (default).
#
# Everything else is silent — logged to the DB, reviewed on demand via
# 'ghprowl firehose findings'.
fh_notify_finding(){
  local attribution="$1" title="$2" message="$3" repo="$4" sha="${5:-}" detector="${6:-}" severity="${7:-}"

  local url; url=$(fh_github_url "$repo" "$sha")
  local full_msg="$message
$url"

  # Tier 1: in-scope findings always notify
  if [[ "$attribution" == in-scope:* ]]; then
    local handle="${attribution#in-scope:}"
    local cfg="$GP_ROOT/targets/$handle/config.env"
    if [[ -f "$cfg" ]]; then
      local topic; topic=$(sed -n 's/^GP_NTFY_TOPIC="\(.*\)"$/\1/p' "$cfg")
      if [[ -n "$topic" && "$topic" != CHANGEME* ]]; then
        curl -4 -s -m 10 -H "Title: $title" -H "Priority: urgent" -H "Tags: rotating_light" \
             -H "Click: $url" -d "$full_msg" "https://ntfy.sh/$topic" >/dev/null 2>&1 || true
      fi
    fi
    return 0
  fi

  # Tier 2: universal high-signal alerts (opt-in, separate topic).
  # These must be genuinely rare — the channel is "someone somewhere just
  # leaked something real," not "here's every force-push on GitHub."
  # ~1-2/day is the target. Criteria:
  #   - high/critical severity (excludes medium force-push diverged which is
  #     routine on large OSS repos)
  #   - exfil:* at any severity (near-zero false-positive)
  local universal_topic="${GP_FH_NTFY_TOPIC_UNIVERSAL:-}"
  if [[ -n "$universal_topic" && "$universal_topic" != CHANGEME* ]]; then
    local should_alert=0
    local tag="warning"

    # Exfil-channel signatures — near-zero FP regardless of severity
    if [[ "$detector" == exfil:* ]]; then
      should_alert=1; tag="skull"
    fi
    # High/critical only: 404-confirmed panics, critical gitleaks secrets.
    # Medium force-push diverged is too common (routine on large OSS repos).
    if [[ "$severity" == "high" || "$severity" == "critical" ]]; then
      should_alert=1
      [[ "$detector" == panic:* ]] && tag="zap"
      [[ "$severity" == "critical" ]] && tag="rotating_light"
    fi

    if (( should_alert )); then
      curl -4 -s -m 10 -H "Title: $title" -H "Priority: high" -H "Tags: $tag" \
           -H "Click: $url" -d "$full_msg" "https://ntfy.sh/$universal_topic" >/dev/null 2>&1 || true
    fi
  fi
}
