#!/usr/bin/env python3
"""fh-detect.py — Firehose detector engine.

Reads GH Archive JSON events from stdin (one JSON object per line), runs the
free-tier detectors (D1-D4, D6), and writes candidates + updated push state
directly to the sqlite3 database.

All config comes from environment variables (set by fh-ingest.sh).
Output: a summary line to stdout for the ingest script's log.
"""

import sys
import os
import json
import sqlite3
import time
import hashlib

# ---- config from environment ------------------------------------------------
DB_PATH = os.environ.get('FH_DB', os.path.expanduser('~/.ghprowl/firehose/fh.db'))
SIGS_PATH = os.environ.get('FH_SIGS', os.path.expanduser('~/.ghprowl/firehose/exfil-signatures.tsv'))
NAME_PATTERNS = os.environ.get('GP_FH_NAME_PATTERNS',
    'private internal confidential backup bak dump secret cred passwd password '
    'prod production archive export').split()
PANIC_WINDOW_MIN = int(os.environ.get('GP_FH_PANIC_WINDOW_MIN', '60'))
ENABLE_D4 = os.environ.get('GP_FH_ENABLE_D4', '0') == '1'
NOW_TS = int(time.time())

# ---- exfil signatures -------------------------------------------------------
def load_signatures(path):
    """Load exfil-channel signatures from TSV. Returns list of (pattern, field, class, notes)."""
    sigs = []
    if not os.path.exists(path):
        return sigs
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split('\t')
            if len(parts) >= 3:
                sigs.append((parts[0].lower(), parts[1], parts[2], parts[3] if len(parts) > 3 else ''))
    return sigs

# ---- name heuristics (D2) ---------------------------------------------------
def d2_name_heuristic(repo_name, ref, actor):
    """Check whether repo_name, ref, or actor matches name patterns.
    Returns list of (detector_label, detail) tuples, one per matching pattern."""
    hits = []
    haystack = ' '.join(x for x in [repo_name, ref, actor] if x).lower()
    for pat in NAME_PATTERNS:
        if pat and pat.lower() in haystack:
            hits.append(('name:heuristic', f'pattern:{pat}'))
    return hits

# ---- exfil signatures (D3) --------------------------------------------------
def d3_exfil_signatures(repo_name, ref, description, sigs):
    """Check event against exfil-channel signatures.
    Returns list of (detector_label, detail) tuples."""
    hits = []
    fields = {
        'repo_name': (repo_name or '').lower(),
        'ref': (ref or '').lower(),
        'description': (description or '').lower(),
    }
    for pattern, field, cls, notes in sigs:
        if pattern in fields.get(field, ''):
            hits.append((f'exfil:{cls}', f'{pattern} in {field}: {notes}'))
    return hits

# ---- actor novelty (D4) -----------------------------------------------------
def d4_actor_novelty(db, actor, repo_name, does_d2_match):
    """Detect first-ever push from this actor to a repo that also trips D2.
    Requires D2 hit as a precision gate (the 'just-created repo' condition is
    unobservable — see spec §5 D4 note)."""
    if not ENABLE_D4 or not does_d2_match:
        return []
    if not actor:
        return []
    cur = db.execute("SELECT 1 FROM seen_actors WHERE actor = ?", (actor,))
    if cur.fetchone():
        return []
    # New actor who hit D2 — queue for scan
    db.execute("INSERT OR IGNORE INTO seen_actors(actor, first_ts) VALUES(?,?)",
               (actor, NOW_TS))
    return [('actor:novel', f'new actor {actor} on D2-matching repo')]

# ---- D1 panic signals -------------------------------------------------------
# NOTE: force-push detection is NOT done at ingest time. GH Archive events are
# not strictly chronologically ordered within an hour, so a naive "before !=
# stored_head" check produces ~79K false positives per hour (nearly every
# multi-push repo triggers it). Instead, force-push is detected at scan time
# via the compare endpoint's authoritative status:"diverged" field, which costs
# zero extra API calls (every scan candidate already gets a compare call).
# The pushes table still tracks the full recoverable commit range for the
# branch-delete panic detector and for scan-time comparison.

def d1_branch_delete(db, repo_id, ref, event_ts):
    """Detect panic: a branch that was pushed to is now being deleted.
    Priority is scored by tightness: closer push→delete gap = lower priority
    number = fetched first. Returns candidate tuple or None."""
    cur = db.execute(
        "SELECT first_before, last_head, repo_name, first_ts FROM pushes "
        "WHERE repo_id = ? AND ref = ?", (repo_id, ref))
    row = cur.fetchone()
    if row is None:
        return None  # no prior push for this ref — nothing to panic about
    first_before, last_head, repo_name, first_ts = row
    gap_minutes = (event_ts - first_ts) / 60.0
    if gap_minutes > PANIC_WINDOW_MIN:
        return None  # too old — routine cleanup, not panic
    priority = 10 + int(gap_minutes / 5)
    return ('panic:branch-deleted',
            f'gap={gap_minutes:.0f}min before={first_before[:8]}..head={last_head[:8]}',
            priority, repo_name, ref, first_before, last_head)

# ---- D6 PublicEvent ---------------------------------------------------------
def d6_public_event(db, repo_name, event_ts):
    """Detect repository going public. Always fires — priority 1, no gating.
    Returns candidate tuple or None."""
    # Default branch is unknown from the event alone; we set ref='' and the
    # scan step will use the repo's default branch at fetch time.
    return ('public:event', f'repo opened to public at {event_ts}')

# ---- upsert helpers ---------------------------------------------------------
def upsert_push(db, repo_id, ref, repo_name, actor, before_sha, head_sha, event_ts):
    """Insert or update a push row. Keeps earliest first_before and latest last_head."""
    cur = db.execute(
        "SELECT first_before, last_head, push_count, first_ts FROM pushes "
        "WHERE repo_id = ? AND ref = ?", (repo_id, ref))
    row = cur.fetchone()
    if row:
        old_first_before, old_last_head, count, old_first_ts = row
        db.execute(
            "UPDATE pushes SET last_head=?, push_count=?, last_ts=? "
            "WHERE repo_id=? AND ref=?",
            (head_sha, count + 1, event_ts, repo_id, ref))
    else:
        db.execute(
            "INSERT INTO pushes(repo_id,ref,repo_name,actor,first_before,last_head,"
            "push_count,first_ts,last_ts) VALUES(?,?,?,?,?,?,1,?,?)",
            (repo_id, ref, repo_name, actor, before_sha, head_sha, event_ts, event_ts))

def insert_candidate(db, repo_name, ref, base_sha, head_sha, detector, priority, detail):
    """Insert a candidate row. On conflict (same repo/ref/base/head/detector), skip."""
    db.execute(
        "INSERT OR IGNORE INTO candidates(repo_name,ref,base_sha,head_sha,detector,"
        "priority,state,detail,created_ts) VALUES(?,?,?,?,?,?,?,?,?)",
        (repo_name, ref, base_sha, head_sha, detector, priority, 'queued', detail, NOW_TS))

# ---- main detection loop ----------------------------------------------------
def main():
    db = sqlite3.connect(DB_PATH)
    sigs = load_signatures(SIGS_PATH)

    total_events = 0
    total_pushes = 0
    total_candidates = 0
    by_detector = {}  # detector label -> count

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        total_events += 1
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue

        ev_type = ev.get('type', '')
        repo = ev.get('repo', {})
        repo_id = repo.get('id', 0)
        repo_name = repo.get('name', '')
        actor_data = ev.get('actor', {}) if 'actor' in ev else ev.get('org', {})
        actor = actor_data.get('login', '')
        created_at = ev.get('created_at', '')
        event_ts = int(time.mktime(time.strptime(created_at, '%Y-%m-%dT%H:%M:%SZ'))) if created_at else NOW_TS

        # --- D6: PublicEvent (private → public) — always fire, priority 1 ---
        if ev_type == 'PublicEvent':
            detector = 'public:event'
            detail = f'repo opened to public'
            insert_candidate(db, repo_name, '', '', '', detector, 1, detail)
            total_candidates += 1
            by_detector[detector] = by_detector.get(detector, 0) + 1
            continue

        # --- PushEvent — the core signal ---
        if ev_type == 'PushEvent':
            total_pushes += 1
            payload = ev.get('payload', {})
            ref = payload.get('ref', '')
            head_sha = payload.get('head', '')
            before_sha = payload.get('before', '')

            if not repo_id or not ref:
                continue

            # Upsert the push into the correlation window (for D1 branch-delete
            # and scan-time compare-fetch). Force-push is detected at scan time
            # via the compare endpoint's status:"diverged" — see note at D1.
            upsert_push(db, repo_id, ref, repo_name, actor, before_sha, head_sha, event_ts)

            # D2: name heuristics
            d2_hits = d2_name_heuristic(repo_name, ref, actor)
            for det, detail in d2_hits:
                insert_candidate(db, repo_name, ref, before_sha, head_sha, det, 30, detail)
                total_candidates += 1
                by_detector[det] = by_detector.get(det, 0) + 1

            # D3: exfil signatures (repo_name, ref, and org description from event)
            description = (ev.get('org', {}) or {}).get('description', '') if 'org' in ev else ''
            d3_hits = d3_exfil_signatures(repo_name, ref, description, sigs)
            for det, detail in d3_hits:
                insert_candidate(db, repo_name, ref, before_sha, head_sha, det, 5, detail)
                total_candidates += 1
                by_detector[det] = by_detector.get(det, 0) + 1

            # D4: actor novelty (only on D2-hit repos, only if enabled)
            does_d2 = len(d2_hits) > 0
            d4_hits = d4_actor_novelty(db, actor, repo_name, does_d2)
            for det, detail in d4_hits:
                insert_candidate(db, repo_name, ref, before_sha, head_sha, det, 50, detail)
                total_candidates += 1
                by_detector[det] = by_detector.get(det, 0) + 1

            continue

        # --- DeleteEvent — D1 branch-delete panic ---
        if ev_type == 'DeleteEvent':
            payload = ev.get('payload', {})
            ref_type = payload.get('ref_type', '')
            ref = payload.get('ref', '')

            # Only branch deletes are actionable — repo and tag deletes are
            # unobservable/irrelevant respectively (see spec §9, Fact 3).
            if ref_type == 'branch' and repo_id and ref:
                result = d1_branch_delete(db, repo_id, ref, event_ts)
                if result:
                    det, detail, priority, rn, r, base, head = result
                    insert_candidate(db, rn, r, base, head, det, priority, detail)
                    total_candidates += 1
                    by_detector[det] = by_detector.get(det, 0) + 1

            continue

    db.commit()
    db.close()

    # Summary to stdout for the ingest script's log
    detector_summary = ' '.join(f'{k}={v}' for k, v in sorted(by_detector.items()))
    print(f'events={total_events} pushes={total_pushes} candidates={total_candidates} '
          f'detectors=[{detector_summary}]')

if __name__ == '__main__':
    main()
