#!/usr/bin/env bash
# fh-inspect.sh — deep-dive a GitHub commit/repo for security-relevant details.
# Called by 'ghprowl firehose inspect <github-url>'.
#
# This is a manual triage tool: you get an alert, you run inspect, you decide.
# It does NOT write to the firehose DB, notify ntfy, or consume API budget.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "$SCRIPT_DIR/fh-lib.sh"

usage(){
  cat <<EOF
ghprowl firehose inspect — deep-dive a GitHub URL for security signals

  ghprowl firehose inspect <url>

URL forms accepted:
  https://github.com/<owner>/<repo>/commit/<sha>
  https://github.com/<owner>/<repo>/pull/<n>
  https://github.com/<owner>/<repo>
  <owner>/<repo>                          (shorthand for repo overview)

Output: structured security assessment — secrets, auth posture, filename
patterns, info disclosure, attribution, and a verdict.

This is a manual triage tool. It spends ~2 GitHub API calls and does NOT
consume the firehose API budget or write to the detection database.
EOF
}

# ---- URL parsing -----------------------------------------------------------

URL="${1:-}"

if [[ -z "$URL" || "$URL" == --help || "$URL" == -h ]]; then
  usage; exit 0
fi

# Strip trailing slash, query string, fragment
URL="${URL%%\#*}"
URL="${URL%%\?*}"
URL="${URL%/}"

# Normalize: strip https://github.com/ prefix
if [[ "$URL" == https://github.com/* ]]; then
  URL="${URL#https://github.com/}"
elif [[ "$URL" == http://github.com/* ]]; then
  URL="${URL#http://github.com/}"
fi

INSPECT_TYPE=""
INSPECT_OWNER=""
INSPECT_REPO=""
INSPECT_REF=""        # commit SHA or PR number
INSPECT_URL=""        # reconstructed full URL for display

# Match: <owner>/<repo>/commit/<sha>
if echo "$URL" | grep -qE '^([^/]+)/([^/]+)/commit/([a-f0-9]{7,40})$'; then
  INSPECT_OWNER=$(echo "$URL" | sed -E 's|^([^/]+)/([^/]+)/commit/([a-f0-9]{7,40})$|\1|')
  INSPECT_REPO=$(echo "$URL" | sed -E 's|^([^/]+)/([^/]+)/commit/([a-f0-9]{7,40})$|\2|')
  INSPECT_REF=$(echo "$URL" | sed -E 's|^([^/]+)/([^/]+)/commit/([a-f0-9]{7,40})$|\3|')
  INSPECT_TYPE="commit"
  INSPECT_URL="https://github.com/${INSPECT_OWNER}/${INSPECT_REPO}/commit/${INSPECT_REF}"

# Match: <owner>/<repo>/pull/<n>
elif echo "$URL" | grep -qE '^([^/]+)/([^/]+)/pull/([0-9]+)$'; then
  INSPECT_OWNER=$(echo "$URL" | sed -E 's|^([^/]+)/([^/]+)/pull/([0-9]+)$|\1|')
  INSPECT_REPO=$(echo "$URL" | sed -E 's|^([^/]+)/([^/]+)/pull/([0-9]+)$|\2|')
  INSPECT_REF=$(echo "$URL" | sed -E 's|^([^/]+)/([^/]+)/pull/([0-9]+)$|\3|')
  INSPECT_TYPE="pr"
  INSPECT_URL="https://github.com/${INSPECT_OWNER}/${INSPECT_REPO}/pull/${INSPECT_REF}"

# Match: <owner>/<repo> (shorthand, no trailing path)
elif echo "$URL" | grep -qE '^([^/]+)/([^/]+)$'; then
  INSPECT_OWNER=$(echo "$URL" | sed -E 's|^([^/]+)/([^/]+)$|\1|')
  INSPECT_REPO=$(echo "$URL" | sed -E 's|^([^/]+)/([^/]+)$|\2|')
  INSPECT_TYPE="repo"
  INSPECT_URL="https://github.com/${INSPECT_OWNER}/${INSPECT_REPO}"

else
  echo "fh-inspect: cannot parse URL '$1'" >&2
  echo "  Expected: https://github.com/<owner>/<repo>[/commit/<sha>|/pull/<n>]" >&2
  echo "  Or shorthand: <owner>/<repo>" >&2
  exit 2
fi

# ---- pre-flight checks ----------------------------------------------------

fh_config_load

if ! command -v gh &>/dev/null; then
  echo "fh-inspect: 'gh' CLI not found — required for GitHub API calls" >&2
  exit 3
fi

# Verify gh is authenticated
if ! gh auth status &>/dev/null 2>&1; then
  echo "fh-inspect: 'gh' not authenticated — run: gh auth login" >&2
  exit 3
fi

GITLEAKS_BIN="${GP_FH_GITLEAKS:-gitleaks}"
HAVE_GITLEAKS=0
if command -v "$GITLEAKS_BIN" &>/dev/null; then
  HAVE_GITLEAKS=1
fi

# ---- helpers ---------------------------------------------------------------

INSPECT_TMP="$FH_TMP/inspect-$$"
mkdir -p "$INSPECT_TMP"
# Ensure cleanup on exit
trap 'rm -rf "$INSPECT_TMP" 2>/dev/null' EXIT

# Fetch repo README for context (always useful)
fetch_readme(){
  local readme_json
  readme_json=$(gh api "repos/${INSPECT_OWNER}/${INSPECT_REPO}/readme" --jq '.' 2>/dev/null || echo '{"error":"fetch-failed"}')
  if echo "$readme_json" | grep -q '"error"'; then
    echo "(no README or private repo)"
    return
  fi
  # Decode base64 content, grab first 5 non-empty lines
  echo "$readme_json" | python3 -c "
import json,sys,base64
try:
    d = json.load(sys.stdin)
    content = base64.b64decode(d.get('content','')).decode('utf-8', errors='replace')
    lines = [l.strip() for l in content.split('\n') if l.strip() and not l.strip().startswith('#')]
    for l in lines[:5]:
        print(l)
except Exception:
    print('(could not decode README)')
" 2>/dev/null
}

# ---- Phase 1: fetch data ---------------------------------------------------

COMMIT_JSON=""
PR_JSON=""
REPO_JSON=""

if [[ "$INSPECT_TYPE" == "commit" ]]; then
  log "inspect: fetching commit ${INSPECT_OWNER}/${INSPECT_REPO}@${INSPECT_REF}"
  COMMIT_JSON=$(gh api "repos/${INSPECT_OWNER}/${INSPECT_REPO}/commits/${INSPECT_REF}" --jq '.' 2>/dev/null || echo '{"error":"fetch-failed"}')

  if echo "$COMMIT_JSON" | grep -q '"error"'; then
    echo "fh-inspect: failed to fetch commit — repo may be private or deleted" >&2
    exit 1
  fi

elif [[ "$INSPECT_TYPE" == "pr" ]]; then
  log "inspect: fetching PR ${INSPECT_OWNER}/${INSPECT_REPO}#${INSPECT_REF}"
  PR_JSON=$(gh api "repos/${INSPECT_OWNER}/${INSPECT_REPO}/pulls/${INSPECT_REF}" --jq '.' 2>/dev/null || echo '{"error":"fetch-failed"}')

  if echo "$PR_JSON" | grep -q '"error"'; then
    echo "fh-inspect: failed to fetch PR — repo may be private or deleted" >&2
    exit 1
  fi

  # For PRs, also fetch the files/diff
  COMMIT_JSON=$(gh api "repos/${INSPECT_OWNER}/${INSPECT_REPO}/pulls/${INSPECT_REF}/files" --jq '.' 2>/dev/null || echo '[]')
fi

# ---- Phase 2: extract metadata ---------------------------------------------

# Commit metadata (used for both commit and PR types)
COMMIT_SHA=""
COMMIT_MSG=""
COMMIT_AUTHOR=""
COMMIT_DATE=""
FILES_CHANGED=0
ADDITIONS=0
DELETIONS=0

if [[ "$INSPECT_TYPE" == "commit" ]]; then
  COMMIT_SHA="$INSPECT_REF"
  COMMIT_MSG=$(echo "$COMMIT_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['commit']['message'].split('\n')[0])" 2>/dev/null || echo "?")
  COMMIT_AUTHOR=$(echo "$COMMIT_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('author',{}).get('login','') or d['commit']['author']['name'])" 2>/dev/null || echo "?")
  COMMIT_DATE=$(echo "$COMMIT_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['commit']['author']['date'])" 2>/dev/null || echo "?")
  FILES_CHANGED=$(echo "$COMMIT_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(len(d.get('files',[])))" 2>/dev/null || echo "0")
  ADDITIONS=$(echo "$COMMIT_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('stats',{}).get('additions',0))" 2>/dev/null || echo "0")
  DELETIONS=$(echo "$COMMIT_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('stats',{}).get('deletions',0))" 2>/dev/null || echo "0")

elif [[ "$INSPECT_TYPE" == "pr" ]]; then
  COMMIT_MSG=$(echo "$PR_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('title','?'))" 2>/dev/null || echo "?")
  COMMIT_AUTHOR=$(echo "$PR_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('user',{}).get('login','?'))" 2>/dev/null || echo "?")
  COMMIT_DATE=$(echo "$PR_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('updated_at','?'))" 2>/dev/null || echo "?")
  FILES_CHANGED=$(echo "$PR_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('changed_files',0))" 2>/dev/null || echo "0")
  ADDITIONS=$(echo "$PR_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('additions',0))" 2>/dev/null || echo "0")
  DELETIONS=$(echo "$PR_JSON" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('deletions',0))" 2>/dev/null || echo "0")

  # For PR file array, COMMIT_JSON holds the files[] from pulls/{n}/files
  # Convert to same shape as commit files[] for downstream processing
  # pulls/{n}/files returns [{filename, status, additions, deletions, changes, patch}]
  # which is the same shape as commits/{sha} files[] — no conversion needed.
fi

# ---- Phase 3: extract patches for analysis ---------------------------------

# Extract file list and patches into temp dir
echo "$COMMIT_JSON" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    data = {}
files = data.get('files', []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
for f in files:
    fn = f.get('filename', '')
    patch = f.get('patch', '') or ''
    if not fn:
        continue
    # Write patch to temp file (safe basename to avoid traversal)
    safe = fn.replace('/', '__')
    with open('$INSPECT_TMP/' + safe, 'w') as fh:
        fh.write(patch)
    # Also write a manifest line for later processing
    status = f.get('status', '')
    adds = f.get('additions', 0)
    dels = f.get('deletions', 0)
    print(json.dumps({'filename': fn, 'status': status, 'additions': adds, 'deletions': dels}))
" 2>/dev/null > "$INSPECT_TMP/manifest.jsonl"

FILE_COUNT=$(wc -l < "$INSPECT_TMP/manifest.jsonl" 2>/dev/null || echo 0)

# ---- Phase 4: gitleaks -----------------------------------------------------

GITLEAKS_FINDINGS=0
GITLEAKS_OUT=""

if (( HAVE_GITLEAKS && FILE_COUNT > 0 )); then
  # Check if any patch files exist (python may have skipped all if no patches)
  if ls "$INSPECT_TMP"/* 2>/dev/null | grep -qv manifest; then
    GITLEAKS_OUT=$("$GITLEAKS_BIN" detect --source="$INSPECT_TMP" --no-git -f json 2>/dev/null || echo '[]')
    GITLEAKS_FINDINGS=$(echo "$GITLEAKS_OUT" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    data = []
if not isinstance(data, list):
    data = []
print(len(data))
" 2>/dev/null || echo 0)
  fi
fi

# ---- Phase 5: auth posture analysis ----------------------------------------

# Patterns for route files
ROUTE_FILE_RE="routes?/|server\.js$|app\.js$|middleware/|controllers?/|index\.js$|router"

# Auth guard patterns
AUTH_GUARD_RE="req\.authUser|isAuthenticated|requireAuth|authMiddleware|passport\.authenticate|withPageAuth|getServerSession|checkAuth|requireSession|verifyToken|validateToken|mustBeLoggedIn|ensureLoggedIn"

# Route definition patterns
ROUTE_DEF_RE="\.(get|post|put|patch|delete|all|use)\s*\(|router\.(get|post|put|patch|delete|all|use)\s*\(|app\.(get|post|put|patch|delete|all|use)\s*\("

AUTH_FINDINGS=""

while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  fname=$(python3 -c "import json,sys; print(json.load(sys.stdin)['filename'])" <<< "$line" 2>/dev/null)
  [[ -z "$fname" ]] && continue

  # Check if this file looks like a route/auth file
  if ! echo "$fname" | grep -qE "$ROUTE_FILE_RE" 2>/dev/null; then
    continue
  fi

  safe="${fname//\//__}"
  patch_file="$INSPECT_TMP/$safe"
  [[ -f "$patch_file" ]] || continue

  # Count route definitions in the added lines (+ prefixed)
  route_count=$(grep -cE "^\+.*${ROUTE_DEF_RE}" "$patch_file" 2>/dev/null); route_count=${route_count:-0}

  # Check for auth guards in the added lines
  auth_mentions=$(grep -oE "$AUTH_GUARD_RE" "$patch_file" 2>/dev/null | sort -u | tr '\n' ' ' | sed 's/ $//')

  # If there are route definitions, check auth posture
  if (( route_count > 0 )); then
    if [[ -n "$auth_mentions" ]]; then
      AUTH_FINDINGS+=$'\n'"  ✓ $fname ($route_count routes — auth: $auth_mentions)"
    else
      # Extract example route paths for context
      example_routes=$(grep -E "^\+.*${ROUTE_DEF_RE}" "$patch_file" 2>/dev/null | head -3 | sed 's/^+[[:space:]]*//' | sed 's/^[[:space:]]*//' | tr '\n' '; ' | sed 's/; $//')
      if [[ -z "$example_routes" ]]; then
        example_routes="(route defs in patch)"
      fi
      AUTH_FINDINGS+=$'\n'"  🔴 $fname ($route_count routes, NO auth guard found — ${example_routes})"
    fi
  elif [[ -n "$auth_mentions" ]]; then
    # Auth mentions but no new route defs — maybe auth config changes
    AUTH_FINDINGS+=$'\n'"  ⓘ $fname (auth-related changes: $auth_mentions)"
  fi
done < "$INSPECT_TMP/manifest.jsonl"

# ---- Phase 6: filename pattern match ---------------------------------------

FILE_PATTERN_HITS=""
FILE_PATTERNS="${GP_FH_FILE_PATTERNS:-}"
if [[ -n "$FILE_PATTERNS" ]]; then
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    fname=$(python3 -c "import json,sys; print(json.load(sys.stdin)['filename'])" <<< "$line" 2>/dev/null)
    [[ -z "$fname" ]] && continue

    if echo "$fname" | grep -qiE "$FILE_PATTERNS" 2>/dev/null; then
      matched=$(echo "$fname" | grep -oiE "$FILE_PATTERNS" | head -1)
      FILE_PATTERN_HITS+=$'\n'"  $matched → $fname"
    fi
  done < "$INSPECT_TMP/manifest.jsonl"
fi

# ---- Phase 7: info disclosure ----------------------------------------------

INFO_DISCLOSURE=""
# Look in patches for hardcoded domains, emails, internal IPs
# Exclude common domains that aren't disclosures
COMMON_DOMAINS="github\.com|npmjs\.com|nodejs\.org|w3\.org|example\.com|localhost|127\.0\.0\.1|0\.0\.0\.0"
DISCLOSURE_DOMAIN_RE="([a-zA-Z0-9][-a-zA-Z0-9]*\.)+[a-zA-Z]{2,}"

# Domain disclosure
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  fname=$(python3 -c "import json,sys; print(json.load(sys.stdin)['filename'])" <<< "$line" 2>/dev/null)
  [[ -z "$fname" ]] && continue

  safe="${fname//\//__}"
  patch_file="$INSPECT_TMP/$safe"
  [[ -f "$patch_file" ]] || continue

  # Look for domains in added lines (in comments, strings, config)
  domains=$(grep -E "^\+" "$patch_file" 2>/dev/null \
    | grep -oE "https?://${DISCLOSURE_DOMAIN_RE}" \
    | sed 's|https\?://||' \
    | grep -vE "^(${COMMON_DOMAINS})$" \
    | sort -u | head -5 | tr '\n' ' ' | sed 's/ $//')

  if [[ -n "$domains" ]]; then
    INFO_DISCLOSURE+=$'\n'"  domain: $fname — $domains"
  fi

  # Look for email addresses in added lines
  emails=$(grep -E "^\+" "$patch_file" 2>/dev/null \
    | grep -oE '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' \
    | grep -vE '@example\.com$|@test\.com$|@localhost$|you@|user@|email@|admin@' \
    | sort -u | head -3 | tr '\n' ' ' | sed 's/ $//')

  if [[ -n "$emails" ]]; then
    INFO_DISCLOSURE+=$'\n'"  email: $fname — $emails"
  fi

  # Internal IPs
  internal_ips=$(grep -E "^\+" "$patch_file" 2>/dev/null \
    | grep -oE '\b(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\b' \
    | sort -u | head -3 | tr '\n' ' ' | sed 's/ $//')

  if [[ -n "$internal_ips" ]]; then
    INFO_DISCLOSURE+=$'\n'"  internal-ip: $fname — $internal_ips"
  fi
done < "$INSPECT_TMP/manifest.jsonl"

# ---- Phase 8: attribution --------------------------------------------------

ATTRIBUTION=$(fh_attrib_resolve "${INSPECT_OWNER}/${INSPECT_REPO}" "" "" 2>/dev/null || echo "unknown")

# Count configured targets for display
TARGET_COUNT=$(ls -1d "$GP_ROOT"/targets/*/ 2>/dev/null | grep -vE '/_template/$' | wc -l || echo 0)

# ---- Phase 9: repo context -------------------------------------------------

README_SUMMARY=""
if [[ "$INSPECT_TYPE" != "commit" ]]; then
  # For repo overview, fetch README
  README_SUMMARY=$(fetch_readme 2>/dev/null)
fi
# For commits, always fetch README too (gives project context)
if [[ -z "$README_SUMMARY" ]]; then
  README_SUMMARY=$(fetch_readme 2>/dev/null)
fi

# Try to get repo description and homepage
REPO_DESC=""
REPO_HOMEPAGE=""
REPO_META=$(gh api "repos/${INSPECT_OWNER}/${INSPECT_REPO}" --jq '{description:.description,homepage:.homepage,language:.language,stargazers_count:.stargazers_count,updated_at:.updated_at}' 2>/dev/null || echo '{}')
REPO_DESC=$(echo "$REPO_META" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('description','') or '')" 2>/dev/null)
REPO_HOMEPAGE=$(echo "$REPO_META" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('homepage','') or '')" 2>/dev/null)
REPO_LANG=$(echo "$REPO_META" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('language','') or '')" 2>/dev/null)
REPO_STARS=$(echo "$REPO_META" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('stargazers_count',0) or 0)" 2>/dev/null)

# ---- Phase 10: report ------------------------------------------------------

cat <<EOF

═══ ghprowl inspect ═══

EOF

# Header block
printf '%-12s %s\n' "URL:" "$INSPECT_URL"

if [[ -n "$REPO_DESC" ]]; then
  printf '%-12s %s' "Project:" "$REPO_DESC"
  if [[ -n "$REPO_HOMEPAGE" ]]; then
    printf ' (%s)' "$REPO_HOMEPAGE"
  fi
  echo ""
else
  printf '%-12s %s/%s' "Project:" "$INSPECT_OWNER" "$INSPECT_REPO"
  if [[ -n "$REPO_LANG" ]]; then
    printf ' (%s' "$REPO_LANG"
    if (( REPO_STARS > 0 )); then
      printf ', %d stars' "$REPO_STARS"
    fi
    printf ')'
  fi
  echo ""
fi

if [[ "$INSPECT_TYPE" == "commit" || "$INSPECT_TYPE" == "pr" ]]; then
  printf '%-12s %s — %s\n' "Commit:" "${COMMIT_SHA:0:7}" "$COMMIT_MSG"
  printf '%-12s %s (%s)\n' "Author:" "$COMMIT_AUTHOR" "$COMMIT_DATE"
  printf '%-12s %d changed (+%d / −%d)\n' "Files:" "$FILES_CHANGED" "$ADDITIONS" "$DELETIONS"
fi

# Secrets
echo ""
echo "─── Secrets ───"
if (( GITLEAKS_FINDINGS > 0 )); then
  echo "$GITLEAKS_OUT" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    data = []
if not isinstance(data, list):
    data = []
for f in data:
    rule = f.get('RuleID', 'unknown')
    fpath = f.get('File', '')
    desc = f.get('Description', '')
    secret = f.get('Secret', '')[:40]
    severity = 'critical' if any(k in rule.lower() for k in ['aws','private-key','generic-api-key']) else 'high' if any(k in rule.lower() for k in ['jwt','token','secret']) else 'medium'
    print(f'  🔴 [{severity}] {rule}: {fpath} — {desc} (secret: {secret}...)')
" 2>/dev/null
else
  if (( HAVE_GITLEAKS )); then
    echo "  (none found)"
  else
    echo "  (gitleaks not available — install: go install github.com/gitleaks/gitleaks/v8@latest)"
  fi
fi

# Auth posture
echo ""
echo "─── Auth Posture ───"
if [[ -n "$AUTH_FINDINGS" ]]; then
  echo "$AUTH_FINDINGS" | while IFS= read -r line; do echo "$line"; done
else
  if (( FILE_COUNT > 0 )); then
    echo "  (no route/auth files changed)"
  else
    echo "  (no files to analyze)"
  fi
fi

# Filename patterns
echo ""
echo "─── Filename Patterns ───"
if [[ -n "$FILE_PATTERN_HITS" ]]; then
  echo "$FILE_PATTERN_HITS" | while IFS= read -r line; do echo "$line"; done
else
  echo "  (none matched)"
fi

# Info disclosure
echo ""
echo "─── Info Disclosure ───"
if [[ -n "$INFO_DISCLOSURE" ]]; then
  echo "$INFO_DISCLOSURE" | while IFS= read -r line; do echo "$line"; done
else
  echo "  (none found)"
fi

# Interesting files (route/auth/config/SQL/docs files worth noting)
echo ""
echo "─── Interesting Files ───"
INTERESTING_COUNT=0
while IFS= read -r line; do
  [[ -z "$line" ]] && continue
  fname=$(python3 -c "import json,sys; print(json.load(sys.stdin)['filename'])" <<< "$line" 2>/dev/null)
  [[ -z "$fname" ]] && continue
  status=$(python3 -c "import json,sys; print(json.load(sys.stdin)['status'])" <<< "$line" 2>/dev/null)

  tag=""
  if echo "$fname" | grep -qiE '\.sql$'; then
    tag="schema"
  elif echo "$fname" | grep -qiE 'routes?/'; then
    tag="routes"
  elif echo "$fname" | grep -qiE 'middleware|auth|guard'; then
    tag="auth"
  elif echo "$fname" | grep -qiE '\.env|config|secret|cred|token|password|key'; then
    tag="config/secrets"
  elif echo "$fname" | grep -qiE 'Dockerfile|docker-compose|\.yml$|\.yaml$'; then
    tag="infra"
  elif echo "$fname" | grep -qiE '\.sh$|\.py$|Makefile'; then
    tag="script"
  fi

  if [[ -n "$tag" ]]; then
    printf '  [%s] %s (%s)\n' "$tag" "$fname" "$status"
    INTERESTING_COUNT=$((INTERESTING_COUNT + 1))
  fi
done < "$INSPECT_TMP/manifest.jsonl"

if (( INTERESTING_COUNT == 0 )); then
  echo "  (none flagged)"
fi

# Attribution
echo ""
echo "─── Attribution ───"
if [[ "$ATTRIBUTION" == in-scope:* ]]; then
  handle="${ATTRIBUTION#in-scope:}"
  echo "  🎯 in-scope: $handle — repo matches configured target"
else
  echo "  Not related to any configured target (${TARGET_COUNT} checked)."
fi

# Verdict
echo ""
echo "─── Verdict ───"
VERDICT_PARTS=()

# Gitleaks verdict
if (( GITLEAKS_FINDINGS > 0 )); then
  VERDICT_PARTS+=("${GITLEAKS_FINDINGS} potential secrets found — investigate immediately")
else
  VERDICT_PARTS+=("no secrets detected")
fi

# Auth verdict
AUTH_RED_COUNT=$(echo "$AUTH_FINDINGS" | grep -c '🔴' 2>/dev/null); AUTH_RED_COUNT=${AUTH_RED_COUNT:-0}
if (( AUTH_RED_COUNT > 0 )); then
  VERDICT_PARTS+=("${AUTH_RED_COUNT} route file(s) with missing auth checks")
fi

# Attribution verdict
if [[ "$ATTRIBUTION" == in-scope:* ]]; then
  VERDICT_PARTS+=("IN SCOPE — this is one of your programs")
fi

# Info disclosure verdict
if [[ -n "$INFO_DISCLOSURE" ]]; then
  VERDICT_PARTS+=("info disclosure present — review domains/emails above")
fi

printf '  %s\n' "${VERDICT_PARTS[@]}" | while IFS= read -r part; do
  [[ -n "$part" ]] && echo "  • $part"
done

echo ""
log "inspect: ${INSPECT_OWNER}/${INSPECT_REPO} — $(IFS='; '; echo "${VERDICT_PARTS[*]}")"
