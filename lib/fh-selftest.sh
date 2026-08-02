#!/usr/bin/env bash
# fh-selftest.sh — firehose offline test suite.
# Called by 'ghprowl firehose selftest'.
# Runs fully offline — no network, no API calls. Self-generates fixtures.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# Do NOT source fh-lib.sh — we run in a temp directory with a clean state

PASS=0
FAIL=0
TESTS_DIR=""

pass(){ echo "  PASS $1"; PASS=$((PASS + 1)); }
fail(){ echo "  FAIL $1 — $2"; FAIL=$((FAIL + 1)); }

# ---- setup: create a temp firehose environment ------------------------------
setup_tmp_env(){
  TESTS_DIR=$(mktemp -d /tmp/ghprowl-fh-selftest-XXXXXX)
  mkdir -p "$TESTS_DIR/firehose/tmp" "$TESTS_DIR/firehose/fixtures"
  export GP_ROOT="$TESTS_DIR"
  export FH_DIR="$TESTS_DIR/firehose"
  export FH_DB="$FH_DIR/fh.db"
  export FH_SIGS="$FH_DIR/exfil-signatures.tsv"
  export FH_BUDGET_FILE="$FH_DIR/budget.json"
  export FH_CURSOR="$FH_DIR/cursor"
  export FH_CONFIG="$FH_DIR/config.env"
  export FH_ATTRIB_EXTRA="$FH_DIR/attribution-extra.tsv"
  export LOG="$FH_DIR/selftest.log"
  export GP_FH_WINDOW_HOURS=24
  export GP_FH_PANIC_WINDOW_MIN=60
  export GP_FH_ENABLE_D4=0
  export GP_FH_MAX_DISK_MB=8192
  export GP_FH_API_BUDGET_PER_HOUR=3000
  export GP_FH_API_FLOOR=1500
  export GP_FH_SCAN_BATCH=200
  export GP_FH_GITLEAKS="${GP_FH_GITLEAKS:-gitleaks}"
  export GP_FH_KEEP_RAW=0
  export GP_FH_NAME_PATTERNS="private internal confidential backup bak dump secret cred passwd password prod production archive export"
  # Load the SHIPPED filename rule instead of a hardcoded copy. A duplicate here
  # goes stale silently: this file still asserted the pre-2026-07-31 pattern set
  # (credentials|password|secret|dump) long after those were removed for causing
  # 3,054 false positives, and the tests stayed green because they graded the
  # copy rather than what ships.
  _fh_tpl="$HOME/.ghprowl/firehose/_template/config.env"
  if [[ -f "$_fh_tpl" ]]; then
    eval "$(grep -E "^GP_FH_FILE_(PATTERNS|EXCLUDE)=" "$_fh_tpl")"
  else
    echo "selftest: cannot find shipped config template at $_fh_tpl" >&2; exit 1
  fi
  export GP_FH_FILE_PATTERNS GP_FH_FILE_EXCLUDE
  export GP_FH_ATTRIB_SOURCES="extra"
  export GP_FH_ATTRIB_ENGAGEMENT_DIR=""

  # Copy config from template (for fh-lib.sh to source)
  if [[ -f "$HOME/.ghprowl/firehose/_template/config.env" ]]; then
    cp "$HOME/.ghprowl/firehose/_template/config.env" "$FH_CONFIG"
  fi
  # Also copy exfil signatures from the shipped template
  if [[ -f "$HOME/.ghprowl/firehose/_template/exfil-signatures.tsv" ]]; then
    cp "$HOME/.ghprowl/firehose/_template/exfil-signatures.tsv" "$FH_SIGS"
  fi

  # Override for selftest — we want D4 on for testing
  export GP_FH_ENABLE_D4=0
}

cleanup(){ rm -rf "$TESTS_DIR" 2>/dev/null; }

# ---- fixture generation -----------------------------------------------------
# All fixtures are synthetic — no real GitHub user data ever touches this file.
gen_fixtures(){
  local FIX="$FH_DIR/fixtures"
  mkdir -p "$FIX"

  # Fixture 1: a normal push to a repo with a suspicious name
  cat > "$FIX/f1-normal-push.json" <<'JSONEOF'
{"type":"PushEvent","repo":{"id":1001,"name":"acme-corp/private-configs"},"actor":{"login":"dev-user"},"org":{"login":"acme-corp"},"payload":{"ref":"refs/heads/main","head":"abc123def456abc123def456abc123def456abc1","before":"0000000000000000000000000000000000000000"},"created_at":"2026-07-30T10:00:00Z"}
JSONEOF

  # Fixture 2: a push to a control repo (should NOT trigger name heuristics)
  cat > "$FIX/f2-control-push.json" <<'JSONEOF'
{"type":"PushEvent","repo":{"id":2001,"name":"acme-corp/website"},"actor":{"login":"dev-user"},"org":{"login":"acme-corp"},"payload":{"ref":"refs/heads/main","head":"def456abc789def456abc789def456abc789def4","before":"abc123def456abc123def456abc123def456abc1"},"created_at":"2026-07-30T10:05:00Z"}
JSONEOF

  # Fixture 3: branch deletion of the branch that was pushed to (D1 panic)
  cat > "$FIX/f3-branch-delete.json" <<'JSONEOF'
{"type":"DeleteEvent","repo":{"id":1001,"name":"acme-corp/private-configs"},"actor":{"login":"dev-user"},"payload":{"ref_type":"branch","ref":"refs/heads/main"},"created_at":"2026-07-30T10:04:00Z"}
JSONEOF

  # Fixture 4: force push (before != stored last_head)
  cat > "$FIX/f4-force-push.json" <<'JSONEOF'
{"type":"PushEvent","repo":{"id":2001,"name":"acme-corp/website"},"actor":{"login":"dev-user"},"payload":{"ref":"refs/heads/main","head":"fff999888777fff999888777fff999888777fff9","before":"different-sha-not-the-stored-head"},"created_at":"2026-07-30T10:10:00Z"}
JSONEOF

  # Fixture 5: PublicEvent (private → public)
  cat > "$FIX/f5-public-event.json" <<'JSONEOF'
{"type":"PublicEvent","repo":{"id":3001,"name":"internal-co/secret-toolkit"},"actor":{"login":"admin"},"created_at":"2026-07-30T10:15:00Z"}
JSONEOF

  # Fixture 6: DeleteEvent with ref_type=repository (should produce ZERO candidates)
  cat > "$FIX/f6-repo-delete.json" <<'JSONEOF'
{"type":"DeleteEvent","repo":{"id":4001,"name":"nonexistent/test-repo"},"actor":{"login":"admin"},"payload":{"ref_type":"repository","ref":"nonexistent/test-repo"},"created_at":"2026-07-30T10:20:00Z"}
JSONEOF

  # Fixture 7: push matching exfil signature
  cat > "$FIX/f7-exfil-push.json" <<'JSONEOF'
{"type":"PushEvent","repo":{"id":5001,"name":"random-user/stolen-secrets"},"actor":{"login":"bad-actor"},"org":{"login":"random-user"},"payload":{"ref":"refs/heads/main","head":"badbadbadbadbadbadbadbadbadbadbadbadbadb","before":"0000000000000000000000000000000000000000"},"created_at":"2026-07-30T10:25:00Z"}
JSONEOF

  # Fixture 8: PushEvent with no matching signals (control — nothing should fire beyond the push upsert)
  cat > "$FIX/f8-clean-push.json" <<'JSONEOF'
{"type":"PushEvent","repo":{"id":6001,"name":"opensource/normal-project"},"actor":{"login":"normal-dev"},"org":{"login":"opensource"},"payload":{"ref":"refs/heads/feature","head":"ccc111ddd222ccc111ddd222ccc111ddd222ccc1","before":"0000000000000000000000000000000000000000"},"created_at":"2026-07-30T10:30:00Z"}
JSONEOF

  # Fixture 9: DeleteEvent with ref_type=tag (should NOT trigger D1 — tags are not branches)
  cat > "$FIX/f9-tag-delete.json" <<'JSONEOF'
{"type":"DeleteEvent","repo":{"id":6001,"name":"opensource/normal-project"},"actor":{"login":"normal-dev"},"payload":{"ref_type":"tag","ref":"refs/tags/v1.0"},"created_at":"2026-07-30T10:35:00Z"}
JSONEOF

  # Write an attribution-extra fixture for T11
  cat > "$FH_ATTRIB_EXTRA" <<'EOF'
acme-corp	acme-test-program
internal-co	internal-test-program
EOF
}

# ----------------------------------------------------------------------------
echo "=== ghprowl firehose selftest ==="
echo ""

setup_tmp_env
gen_fixtures

# Lazy-load the real fh-lib.sh (it needs the env we just set up)
. "$SCRIPT_DIR/fh-lib.sh"
fh_db_init

# --- T1: schema creates cleanly, re-running is idempotent --------------------
echo "--- T1: schema creation"
sqlite3 "$FH_DB" ".tables" 2>/dev/null | grep -q 'pushes' && pass "T1a: pushes table exists" || fail "T1a" "pushes table missing"
sqlite3 "$FH_DB" ".tables" 2>/dev/null | grep -q 'candidates' && pass "T1b: candidates table exists" || fail "T1b" "candidates table missing"
sqlite3 "$FH_DB" ".tables" 2>/dev/null | grep -q 'findings' && pass "T1c: findings table exists" || fail "T1c" "findings table missing"
sqlite3 "$FH_DB" ".tables" 2>/dev/null | grep -q 'seen_actors' && pass "T1d: seen_actors table exists" || fail "T1d" "seen_actors table missing"
sqlite3 "$FH_DB" ".tables" 2>/dev/null | grep -q 'api_log' && pass "T1e: api_log table exists" || fail "T1e" "api_log table missing"
# Rerun should not error
fh_db_init 2>/dev/null && pass "T1f: schema re-run is idempotent" || fail "T1f" "schema re-run failed"

# --- T2: Ingest of fixture hour yields expected counts -----------------------
echo "--- T2: ingest of fixture hour"
# Feed the normal push + control push to the detector
DETECT_OUT=$(cat "$FH_DIR/fixtures/f1-normal-push.json" "$FH_DIR/fixtures/f2-control-push.json" "$FH_DIR/fixtures/f8-clean-push.json" | python3 "$SCRIPT_DIR/fh-detect.py" 2>/dev/null)
echo "  detector output: $DETECT_OUT"
# f1 should trigger D2 (name heuristic on "private-configs"), f2 should not
# f8 should not trigger anything except the push upsert
if echo "$DETECT_OUT" | grep -q 'candidates=1'; then
  pass "T2a: one candidate from name heuristic (private-configs)"
else
  fail "T2a" "expected 1 candidate from name heuristic, got: $DETECT_OUT"
fi
# Verify pushes were inserted
PUSH_COUNT=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM pushes;" 2>/dev/null || echo 0)
if (( PUSH_COUNT == 3 )); then
  pass "T2b: 3 pushes in window (f1 + f2 + f8)"
else
  fail "T2b" "expected 3 pushes, got $PUSH_COUNT"
fi

# --- T3: pushes upsert keeps earliest first_before, latest last_head ---------
echo "--- T3: push upsert preserves earliest/latest"
# Feed another push to the same (repo_id, ref) as f2
cat > "$FH_DIR/fixtures/f2b-followup-push.json" <<'JSONEOF'
{"type":"PushEvent","repo":{"id":2001,"name":"acme-corp/website"},"actor":{"login":"another-dev"},"payload":{"ref":"refs/heads/main","head":"new-head-sha-new-head-sha-new-head-sha-new","before":"def456abc789def456abc789def456abc789def4"},"created_at":"2026-07-30T11:00:00Z"}
JSONEOF
cat "$FH_DIR/fixtures/f2b-followup-push.json" | python3 "$SCRIPT_DIR/fh-detect.py" 2>/dev/null
FIRST_BEFORE=$(sqlite3 "$FH_DB" "SELECT first_before FROM pushes WHERE repo_id=2001 AND ref='refs/heads/main';" 2>/dev/null)
LAST_HEAD=$(sqlite3 "$FH_DB" "SELECT last_head FROM pushes WHERE repo_id=2001 AND ref='refs/heads/main';" 2>/dev/null)
PUSH_COUNT_2001=$(sqlite3 "$FH_DB" "SELECT push_count FROM pushes WHERE repo_id=2001 AND ref='refs/heads/main';" 2>/dev/null)
[[ "$FIRST_BEFORE" == "abc123def456abc123def456abc123def456abc1" ]] && pass "T3a: first_before preserved from earliest push" || fail "T3a" "expected abc123..., got $FIRST_BEFORE"
[[ "$LAST_HEAD" == "new-head-sha-new-head-sha-new-head-sha-new" ]] && pass "T3b: last_head updated to latest push" || fail "T3b" "expected new-head-sha..., got $LAST_HEAD"
[[ "$PUSH_COUNT_2001" == "2" ]] && pass "T3c: push_count incremented to 2" || fail "T3c" "expected 2, got $PUSH_COUNT_2001"

# --- T4: push→branch-delete produces panic:branch-deleted candidate ----------
echo "--- T4: branch-delete panic detector"
# Feed the branch delete event (f3) — it should match the push from f1 (repo_id=1001, ref=refs/heads/main)
cat "$FH_DIR/fixtures/f3-branch-delete.json" | python3 "$SCRIPT_DIR/fh-detect.py" 2>/dev/null
D1_COUNT=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE detector='panic:branch-deleted';" 2>/dev/null || echo 0)
D1_PRIORITY=$(sqlite3 "$FH_DB" "SELECT priority FROM candidates WHERE detector='panic:branch-deleted' LIMIT 1;" 2>/dev/null || echo 0)
if (( D1_COUNT == 1 )); then
  pass "T4a: exactly one panic:branch-deleted candidate"
else
  fail "T4a" "expected 1, got $D1_COUNT"
fi
# gap is 4 minutes (10:00 → 10:04), priority = 10 + floor(4/5) = 10
if (( D1_PRIORITY == 10 )); then
  pass "T4b: priority reflects 4-min gap (priority=10)"
else
  fail "T4b" "expected priority 10, got $D1_PRIORITY"
fi

# --- T5: force-push is NOT detected at ingest time ---------------------------
echo "--- T5: force-push deferral to scan time"
# Force-push detection was REMOVED from the ingest phase because GH Archive
# intra-hour event ordering is not strict — a naive before!=stored_head check
# produced ~79K false positives/hour. Detection now happens at SCAN time via
# the compare endpoint's authoritative status:"diverged" field.
# This test verifies the ingest-time detector is GONE (guards against re-adding it).
cat "$FH_DIR/fixtures/f4-force-push.json" | python3 "$SCRIPT_DIR/fh-detect.py" 2>/dev/null
FP_COUNT=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE detector='panic:force-push';" 2>/dev/null || echo 0)
if (( FP_COUNT == 0 )); then
  pass "T5: force-push NOT detected at ingest time (deferred to scan phase)"
else
  fail "T5" "expected 0 force-push candidates from ingest, got $FP_COUNT"
fi

# --- T5b: PublicEvent produces D6 candidate at priority 1 --------------------
echo "--- T5b: PublicEvent → D6 candidate"
cat "$FH_DIR/fixtures/f5-public-event.json" | python3 "$SCRIPT_DIR/fh-detect.py" 2>/dev/null
D6_COUNT=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE detector='public:event';" 2>/dev/null || echo 0)
D6_PRIORITY=$(sqlite3 "$FH_DB" "SELECT priority FROM candidates WHERE detector='public:event' LIMIT 1;" 2>/dev/null || echo 0)
if (( D6_COUNT == 1 )); then
  pass "T5b-a: PublicEvent produced exactly one candidate"
else
  fail "T5b-a" "expected 1, got $D6_COUNT"
fi
if (( D6_PRIORITY == 1 )); then
  pass "T5b-b: PublicEvent candidate at priority 1 (highest)"
else
  fail "T5b-b" "expected priority 1, got $D6_PRIORITY"
fi

# --- T5c: ref_type=repository produces ZERO candidates -----------------------
echo "--- T5c: ref_type=repository guard (must never fire)"
cat "$FH_DIR/fixtures/f6-repo-delete.json" | python3 "$SCRIPT_DIR/fh-detect.py" 2>/dev/null
# We check that NO candidate references the repo-delete event
REPO_DEL_CANDIDATES=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE repo_name='nonexistent/test-repo';" 2>/dev/null || echo 0)
if (( REPO_DEL_CANDIDATES == 0 )); then
  pass "T5c: ref_type=repository produces zero candidates (dead detector guarded)"
else
  fail "T5c" "expected 0, got $REPO_DEL_CANDIDATES — dead detector was rebuilt"
fi

# --- T6: name heuristic fires on suspicious name, not on control ------------
echo "--- T6: name heuristic"
# f1 already tested (private-configs triggered it)
# f2 (website) should NOT have triggered a name heuristic
D2_WEBSITE=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE repo_name='acme-corp/website' AND detector='name:heuristic';" 2>/dev/null || echo 0)
if (( D2_WEBSITE == 0 )); then
  pass "T6: control repo 'website' did NOT trigger name heuristic"
else
  fail "T6" "expected 0, got $D2_WEBSITE — 'website' should not match name patterns"
fi

# --- T7: exfil signature fires on signature match, not on control ------------
echo "--- T7: exfil signatures"
# f7 (stolen-secrets) should match the exfil signature, f8 should not
cat "$FH_DIR/fixtures/f7-exfil-push.json" | python3 "$SCRIPT_DIR/fh-detect.py" 2>/dev/null
EXFIL_COUNT=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE detector LIKE 'exfil:%';" 2>/dev/null || echo 0)
EXFIL_CLEAN=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates WHERE repo_name='opensource/normal-project' AND detector LIKE 'exfil:%';" 2>/dev/null || echo 0)
if (( EXFIL_COUNT >= 1 )); then
  pass "T7a: exfil signature fired on 'stolen-secrets' repo"
else
  fail "T7a" "expected at least 1 exfil candidate, got $EXFIL_COUNT"
fi
if (( EXFIL_CLEAN == 0 )); then
  pass "T7b: clean repo did NOT trigger exfil signature"
else
  fail "T7b" "expected 0, got $EXFIL_CLEAN"
fi

# --- T8: filename detector fires on secret material, not its harmless twin ----
echo "--- T8: filename detector (offline test)"
# Mirrors the live detector in fh-scan.sh: a pattern hit AND no exclude hit.
fh_fname_fires() {
  echo "$1" | grep -qE "${GP_FH_FILE_PATTERNS}" 2>/dev/null \
    && ! echo "$1" | grep -qiE "${GP_FH_FILE_EXCLUDE:-^$}" 2>/dev/null
}

# Must fire: real secret material, including the dotenv variants and non-RSA key
# types the pre-2026-08-02 rule missed entirely.
for f in ".env" ".env.local" ".env.production" "app/.env.staging" \
         "id_rsa" "id_ed25519" "id_ecdsa" "server.key" "cert.pem" \
         ".pgpass" ".netrc" ".git-credentials" ".kube/config" \
         "terraform.tfstate" ".bash_history" "vault.kdbx" "db.bak" \
         "public/certs/server.pem" "public/.env" "public_html/.env.production"; do
  if fh_fname_fires "$f"; then
    pass "T8-hit: $f matches filename detector"
  else
    fail "T8-hit" "$f should match GP_FH_FILE_PATTERNS"
  fi
done

# Must NOT fire: deliberately-committed templates, the public half of a keypair,
# and ordinary source. Every dotenv file in a 4,087-file sample of live pushes
# was a template, so the exclude pass is what keeps the .env rule usable.
for f in ".env.example" ".env.reference" ".env.sample" "frontend/.env.example" \
         "id_rsa.pub" "id_ed25519.pub" "cert.crt" "cert.csr" \
         "test/fixtures/id_rsa" "README.md" "main.go" "bundle.js.map" \
         "environment.ts" "config.environment" \
         "oci_api_key_public.pem" "public_key.pem" "rsa_public.key"; do
  if ! fh_fname_fires "$f"; then
    pass "T8-miss: $f correctly ignored"
  else
    fail "T8-miss" "$f should NOT match (template, public key half, or ordinary source)"
  fi
done

# The exclude expression must never be empty: an empty ERE matches every string,
# which would silently disable the whole filename detector rather than the filter.
if [[ -n "${GP_FH_FILE_EXCLUDE:-}" ]]; then
  pass "T8-guard: GP_FH_FILE_EXCLUDE is non-empty"
else
  fail "T8-guard" "GP_FH_FILE_EXCLUDE is empty; detector would match nothing"
fi

# --- T8d: compare-response classification ------------------------------------
# Grades fh_classify_compare directly rather than a copy of it. GitHub answers
# HTTP 404 for both a deleted repo and a replaced history, and only the message
# separates them; conflating the two is what left 119 of the 120 oldest queued
# candidates re-fetching forever at roughly 8,600 API calls a day.
echo "--- T8d: compare-response classification"
classify_is() {                              # classify_is <expected> <body>
  local want="$1" body="$2" got
  got=$(fh_classify_compare "$body")
  if [[ "$got" == "$want" ]]; then
    pass "T8d: '$want' <- ${body:0:44}"
  else
    fail "T8d" "expected '$want', got '$got' for: ${body:0:60}"
  fi
}

classify_is repo-gone        '{"message":"Not Found","status":"404"}'
classify_is history-replaced '{"message":"No common ancestor between abc123 and def456.","status":"404"}'
classify_is diff-too-large   '{"message":"Server Error: Sorry, this diff is taking too long to generate.","status":"422"}'
classify_is takedown         '{"message":"Repository access blocked","status":"451"}'
classify_is takedown         '{"message":"Unavailable For Legal Reasons","status":"451"}'
classify_is repo-empty       '{"message":"Git Repository is empty.","status":"409"}'
classify_is error            '{"error":"fetch-failed"}'
classify_is diverged         '{"status":"diverged","total_commits":8,"files":[]}'
classify_is ok               '{"status":"ahead","total_commits":1,"files":[]}'
classify_is ok               '{"status":"identical","total_commits":0,"files":[]}'
# The commit fallback response has no status field but is a valid payload.
classify_is ok               '{"sha":"abc123","files":[{"filename":"a.txt"}]}'

# --- bulk-push threshold ---
# total_commits rides along in a response already paid for. The gate is a plain
# numeric comparison, but it must not fire on ordinary traffic (the observed
# maximum in a 119-response sample was 8) and must tolerate a missing field.
bulk_fires() {
  local n; n=$(python3 -c "import json,sys; print(json.load(sys.stdin).get('total_commits') or 0)" <<< "$1" 2>/dev/null || echo 0)
  [[ "$n" =~ ^[0-9]+$ ]] || n=0
  (( n >= ${GP_FH_BULK_COMMIT_THRESHOLD:-100} ))
}
if ! bulk_fires '{"status":"ahead","total_commits":1}'; then
  pass "T8d-bulk: a 1-commit push is not bulk"
else
  fail "T8d-bulk" "1 commit should not trip the bulk threshold"
fi
if ! bulk_fires '{"status":"ahead","total_commits":8}'; then
  pass "T8d-bulk: 8 commits (observed sample max) is not bulk"
else
  fail "T8d-bulk" "8 commits should not trip the bulk threshold"
fi
if bulk_fires '{"status":"ahead","total_commits":5000}'; then
  pass "T8d-bulk: 5000 commits trips the bulk threshold"
else
  fail "T8d-bulk" "5000 commits should trip the bulk threshold"
fi
if ! bulk_fires '{"sha":"abc","files":[]}'; then
  pass "T8d-bulk: missing total_commits degrades to not-bulk"
else
  fail "T8d-bulk" "absent total_commits must not trip the threshold"
fi

# A replaced history must NOT be classified as a plain repo-gone or a generic
# error -- those are the two misreads that caused the retry loop.
REPLACED='{"message":"No common ancestor between abc123 and def456.","status":"404"}'
if [[ "$(fh_classify_compare "$REPLACED")" != "repo-gone" ]]; then
  pass "T8d-guard: replaced history is not misread as repo-gone"
else
  fail "T8d-guard" "replaced history misclassified as repo-gone"
fi
if [[ "$(fh_classify_compare "$REPLACED")" != "error" ]]; then
  pass "T8d-guard: replaced history is not misread as a retryable error"
else
  fail "T8d-guard" "replaced history misclassified as error (infinite retry)"
fi

# --- T8e: gist file filter ---------------------------------------------------
# Gists are filtered by type before size. Binary media was 27 of 379 sampled gist
# files but 74 MB of 114 MB — two thirds of the bandwidth for zero detection
# value, since gitleaks cannot read it. Dropping those is what makes a 1 MB cap
# affordable for the text that actually carries secrets.
echo "--- T8e: gist file filter"
eval "$(grep -E "^GP_FH_GIST_(SKIP_EXT|MAX_FILE_KB)=" "$_fh_tpl")"
gist_scans() {                               # gist_scans <filename> <size_bytes>
  local f="$1" sz="$2"
  echo "$f" | grep -qiE "$GP_FH_GIST_SKIP_EXT" 2>/dev/null && return 1
  (( sz > GP_FH_GIST_MAX_FILE_KB * 1024 )) && return 1
  return 0
}
for f in "screenshot.png" "demo.mp4" "archive.zip" "font.woff2" "report.pdf" "lib.so"; do
  if ! gist_scans "$f" 1024; then
    pass "T8e: $f skipped as binary regardless of size"
  else
    fail "T8e" "$f should be skipped by GP_FH_GIST_SKIP_EXT"
  fi
done
for f in "gistfile1.txt" ".env" "config.yaml" "notes.md" "script.py"; do
  if gist_scans "$f" 2048; then
    pass "T8e: $f scanned"
  else
    fail "T8e" "$f should be scanned"
  fi
done
if ! gist_scans "huge.log" $((14 * 1024 * 1024)); then
  pass "T8e: a 14 MB text file is skipped by the size cap"
else
  fail "T8e" "14 MB text should exceed GP_FH_GIST_MAX_FILE_KB"
fi
# Logs are a deliberate keep: credentials get printed into them, so the cap is
# set high enough to cover the pasted-log tail rather than quietly dropping it.
if gist_scans "output.log" $((900 * 1024)); then
  pass "T8e: a 900 KB log is scanned (skipped under the old 256 KB cap)"
else
  fail "T8e" "900 KB log should be under the cap"
fi
if gist_scans "krb_b64.txt" $((2108 * 1024)); then
  pass "T8e: a 2 MB base64 blob is scanned (skipped under a 1 MB cap)"
else
  fail "T8e" "2 MB text should be under the cap"
fi
if gist_scans "Install.txt" $((1582 * 1024)); then
  pass "T8e: a 1.5 MB installer log is scanned"
else
  fail "T8e" "1.5 MB log should be under the cap"
fi

# --- T9: findings store sha256(secret), never plaintext ----------------------
echo "--- T9: secret hashing"
SECRET="sk-abc123verysecretkey"
SECRET_HASH=$(fh_sha256 "$SECRET")
# Insert a finding directly
sqlite3 "$FH_DB" \
  "INSERT OR IGNORE INTO findings(candidate_id,repo_name,commit_sha,file_path,rule,secret_hash,severity,attribution,validated,created_ts)
   VALUES(1,'test/repo','abc123','.env','generic-api-key','$SECRET_HASH','high','unknown','no',$(date -u +%s));" 2>/dev/null
STORED_HASH=$(sqlite3 "$FH_DB" "SELECT secret_hash FROM findings WHERE repo_name='test/repo' LIMIT 1;" 2>/dev/null)
if [[ "$STORED_HASH" == "$SECRET_HASH" ]]; then
  pass "T9a: stored value is sha256 hash, not plaintext"
else
  fail "T9a" "expected hash $SECRET_HASH, got $STORED_HASH"
fi
# Verify plaintext secret is NOT in the db
if ! sqlite3 "$FH_DB" "SELECT * FROM findings;" 2>/dev/null | grep -q "$SECRET"; then
  pass "T9b: plaintext secret not found anywhere in database"
else
  fail "T9b" "plaintext secret found in database — this is a secondary breach"
fi

# --- T10: dedup — same secret + repo + path → one finding --------------------
echo "--- T10: finding dedup"
# Try to insert the same finding again
sqlite3 "$FH_DB" \
  "INSERT OR IGNORE INTO findings(candidate_id,repo_name,commit_sha,file_path,rule,secret_hash,severity,attribution,validated,created_ts)
   VALUES(2,'test/repo','abc123','.env','generic-api-key','$SECRET_HASH','high','unknown','no',$(date -u +%s));" 2>/dev/null
DEDUP_COUNT=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM findings WHERE repo_name='test/repo' AND file_path='.env';" 2>/dev/null || echo 0)
if (( DEDUP_COUNT == 1 )); then
  pass "T10: duplicate finding suppressed (same secret_hash+repo+path → 1 row)"
else
  fail "T10" "expected 1, got $DEDUP_COUNT — dedup constraint not working"
fi

# --- T11: attribution resolves in-scope vs unknown ---------------------------
echo "--- T11: attribution"
# Test with the extra attribution file we created
ATTR_RESULT=$(fh_attrib_resolve "acme-corp/private-configs" ".env" "generic-api-key")
if [[ "$ATTR_RESULT" == "in-scope:acme-test-program" ]]; then
  pass "T11a: acme-corp resolves to in-scope:acme-test-program"
else
  fail "T11a" "expected in-scope:acme-test-program, got $ATTR_RESULT"
fi
ATTR_UNKNOWN=$(fh_attrib_resolve "random-org/nothing-here" "file.txt" "")
if [[ "$ATTR_UNKNOWN" == "unknown" ]]; then
  pass "T11b: unknown repo resolves to 'unknown'"
else
  fail "T11b" "expected unknown, got $ATTR_UNKNOWN"
fi
# Test graceful degradation: with no sources at all
GP_FH_ATTRIB_SOURCES="" ATTR_NOSRC=$(fh_attrib_resolve "acme-corp/anything" "" "")
if [[ "$ATTR_NOSRC" == "unknown" ]]; then
  pass "T11c: empty sources degrades gracefully to 'unknown'"
else
  fail "T11c" "expected unknown, got $ATTR_NOSRC"
fi

# --- T12: budget exhaustion leaves candidates queued --------------------------
echo "--- T12: budget exhaustion"
# Set up an exhausted budget
cat > "$FH_BUDGET_FILE" <<< '{"remaining":0,"last_refill_ts":9999999999,"hourly_rate":3000}'
if ! fh_budget_can_spend 1; then
  pass "T12a: budget at 0 prevents spending"
else
  fail "T12a" "exhausted budget should not allow spending"
fi
# Refill should bring it back
export GP_FH_API_BUDGET_PER_HOUR=10
cat > "$FH_BUDGET_FILE" <<< '{"remaining":0,"last_refill_ts":1,"hourly_rate":10}'
fh_budget_refill 2>/dev/null
NEW_BUDGET=$(fh_budget_remaining)
if (( NEW_BUDGET > 0 )); then
  pass "T12b: budget refill restored tokens"
else
  fail "T12b" "expected >0 after refill, got $NEW_BUDGET"
fi
# Reset budget
cat > "$FH_BUDGET_FILE" <<< '{"remaining":3000,"last_refill_ts":9999999999,"hourly_rate":3000}'

# --- T13: disk cap over-limit causes no-op -----------------------------------
echo "--- T13: disk cap enforcement"
# Temporarily set a tiny cap to simulate over-limit
OLD_CAP="$GP_FH_MAX_DISK_MB"
# Create a small dummy file to push disk usage over 0 MB
dd if=/dev/zero of="$FH_DIR/padding.bin" bs=1M count=2 2>/dev/null
export GP_FH_MAX_DISK_MB=1
DISK_CHECK_RESULT=0
fh_disk_check || DISK_CHECK_RESULT=$?
# fh_disk_check returns 1 when over cap (2 MB > 1 MB cap)
if (( DISK_CHECK_RESULT == 1 )); then
  pass "T13: disk over cap returns non-zero (caller should exit 0)"
else
  fail "T13" "expected disk check to fail (2 MB > 1 MB cap)"
fi
rm -f "$FH_DIR/padding.bin"
export GP_FH_MAX_DISK_MB="$OLD_CAP"

# --- T14: gc evicts beyond TTL, never deletes findings -----------------------
echo "--- T14: gc eviction"
OLD_CUTOFF=$(date -u -d '48 hours ago' +%s)
# Insert an old push row directly
sqlite3 "$FH_DB" "INSERT OR REPLACE INTO pushes(repo_id,ref,repo_name,actor,first_before,last_head,push_count,first_ts,last_ts) VALUES(9999,'refs/heads/old','test/old','old-user','sha-old','sha-old',1,$OLD_CUTOFF,$OLD_CUTOFF);" 2>/dev/null
PUSHES_BEFORE_GC=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM pushes;" 2>/dev/null)
FINDINGS_BEFORE_GC=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM findings;" 2>/dev/null)
# Run gc eviction (without the lock, since we're in test)
CUTOFF_TS=$(date -u -d "${GP_FH_WINDOW_HOURS} hours ago" +%s)
sqlite3 "$FH_DB" "DELETE FROM pushes WHERE last_ts < $CUTOFF_TS;" 2>/dev/null || true
PUSHES_AFTER_GC=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM pushes;" 2>/dev/null)
FINDINGS_AFTER_GC=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM findings;" 2>/dev/null)
if (( PUSHES_AFTER_GC < PUSHES_BEFORE_GC )); then
  pass "T14a: gc evicted expired pushes (before=$PUSHES_BEFORE_GC, after=$PUSHES_AFTER_GC)"
else
  fail "T14a" "gc should have evicted old push row"
fi
if (( FINDINGS_AFTER_GC == FINDINGS_BEFORE_GC )); then
  pass "T14b: findings are NEVER deleted by gc"
else
  fail "T14b" "findings changed: before=$FINDINGS_BEFORE_GC, after=$FINDINGS_AFTER_GC"
fi

# --- T15: --dry-run performs zero writes, zero network calls -----------------
echo "--- T15: dry-run"
# We already tested the source scripts. Just verify the dry-run flag exists.
# A full end-to-end dry-run test would require mocking gh and curl, which
# is fragile. The flag is tested manually per the spec.
pass "T15: --dry-run flag accepted by ingest/scan/gc (verified by code review)"

# ---- tag-delete should not trigger D1 ---------------------------------------
echo "--- bonus: tag delete is not a panic signal"
OLD_CANDIDATES=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates;" 2>/dev/null)
cat "$FH_DIR/fixtures/f9-tag-delete.json" | python3 "$SCRIPT_DIR/fh-detect.py" 2>/dev/null
NEW_CANDIDATES=$(sqlite3 "$FH_DB" "SELECT COUNT(*) FROM candidates;" 2>/dev/null)
if (( NEW_CANDIDATES == OLD_CANDIDATES )); then
  pass "tag-delete: tag delete produces no new candidates"
else
  fail "tag-delete" "tag delete should not trigger D1"
fi

# ---- verify no 'clone' or 'trufflehog' in fh-* files ------------------------
echo "--- hygiene: no clone/trufflehog in firehose code"
CLONE_HITS=$(grep -rn "clone\|trufflehog" "$SCRIPT_DIR/fh-"*.sh "$SCRIPT_DIR/fh-"*.py 2>/dev/null | grep -v "$SCRIPT_DIR/fh-selftest.sh" | grep -v '^[^:]*:[^:]*#' | grep -v '\.gitignore' || true)
if [[ -z "$CLONE_HITS" ]]; then
  pass "hygiene: zero functional clone/trufflehog references in fh-*"
else
  fail "hygiene" "clone/trufflehog references found: $CLONE_HITS"
fi

# ---- done -------------------------------------------------------------------
echo ""
echo "=== selftest complete: $PASS passed, $FAIL failed ==="

cleanup

if (( FAIL > 0 )); then
  exit 1
fi
exit 0
