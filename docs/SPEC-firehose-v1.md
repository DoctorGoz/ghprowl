# ghprowl firehose — v1 build spec

Status: **specification, not yet implemented.** Target implementer: automated build pass,
followed by human review before any live run.

## 1. What this is

ghprowl today answers **"is my target leaking?"** — it starts from a target's marker catalog and
works outward. That is high precision and bounded by the target list.

The firehose subsystem answers the opposite question: **"who is leaking right now?"** — it starts
from the global public-GitHub event stream and works inward. That is high recall and bounded by
compute and API quota.

The two compose. The firehose finds leaks with no idea whose they are; the existing marker catalogs
are an attribution engine that can say whose they are. That bridge is the entire reason this lives
inside ghprowl rather than in a separate tool.

### Design premise (from the incident record)

The motivating public incident was found by a commercial scanner **nine separate times** over six
months and stayed exposed anyway, because nothing routed the detection to anyone who could act. The
detection engine is commodity. Prioritization and attribution are where the value is. Spend
complexity there.

A second lesson from the same incident: the repository was named like a private repo, was hundreds
of megabytes, and contained files whose *names* announced their contents. No content regex was
required. **Cheap metadata heuristics outperform expensive content scanning on the highest-severity
cases**, because catastrophic leaks are usually careless rather than subtle. v1 leans on metadata
first and only spends API budget on content when metadata says it is worth it.

## 2. Hard constraints

These are not preferences. Violating any of them is a failed build.

| # | Constraint | Why |
|---|---|---|
| C1 | **No credential validation.** Never send a detected secret to any third-party service to test whether it works. | Legal boundary. Validation without authorization is the line between passive research and unauthorized access. Deferred to a later version, gated on attribution. |
| C2 | **No outbound reporting.** No disclosure emails, no issue filing, no platform submission. Findings stay on the local host. | Operator decision for v1. Output is reviewed by hand before anything leaves the box. |
| C3 | **No `git clone`. Ever.** Content comes from the REST compare endpoint only. | ghprowl has twice filled this host's disk via unbounded cloning. The firehose touches orders of magnitude more repos than targeted mode. Cloning here is not a risk, it is a certainty. |
| C4 | **Hard disk ceiling, self-enforced.** Default 8192 MB across all firehose state. Ingest refuses to run when over. | Host has ~17 GB free at 82% used. There is no room for a surprise. |
| C5 | **Shared API budget.** The firehose shares one 5,000/hr token with existing `watch`/`discover`/`sweep`. Firehose must cap itself well below the total. | Starving the existing targeted mode would break the thing that already works. |
| C6 | **No operator data in tracked files.** No real program names, org names, domains, handles, or tokens in anything committed. | The ghprowl repo is public MIT. Same hygiene rule as the rest of the repo: engine is generic, operator data lives in gitignored state. |
| C7 | **Additive only.** Do not modify existing `lib/*.sh` behavior. The only permitted edit to an existing file is registering the new subcommand in `bin/ghprowl`. | The targeted mode is live infrastructure. Regressions there are expensive. |

## 3. Layout

Firehose state lives **outside `targets/`**, because it has no target and a completely different
resource profile from targeted mode. Separate storage, separate caps, separate lock, separate gc.

```
$GP_ROOT/
  bin/ghprowl                  # +firehose subcommand dispatch (only edit to an existing file)
  lib/
    ghprowl-lib.sh             # unchanged; sourced for log/notify/marker helpers
    fh-lib.sh                  # NEW  shared firehose engine (db, budget, disk, attribution)
    fh-ingest.sh               # NEW  fetch + decode archive hours, apply free filters
    fh-scan.sh                 # NEW  spend API budget on candidates, run gitleaks
    fh-status.sh               # NEW  dashboard
    fh-findings.sh             # NEW  review findings locally
    fh-gc.sh                   # NEW  TTL eviction, vacuum, disk-cap enforcement
    fh-selftest.sh             # NEW  offline test suite against fixtures
    fh-detect.py               # NEW  detector logic + JSON event parsing (python3)
  firehose/                    # gitignored — ALL runtime state
    config.env                 # operator config (copied from _template/config.env)
    fh.db                      # sqlite3
    cursor                     # last archive hour successfully ingested
    budget.json                # API token bucket state
    exfil-signatures.tsv       # active signature list (copied from _template/, operator-extended)
    ghprowl-fh.log             # self-rotating
    fixtures/                  # selftest inputs (selftest generates them if absent)
    tmp/                       # patch scratch; cleared after every scan, never persisted
    _template/                 # TRACKED — generic placeholders only
      config.env
      exfil-signatures.tsv     # shipped generic signatures
  docs/SPEC-firehose-v1.md     # this file
```

Mirror the existing `targets/` gitignore convention exactly — append to `.gitignore`:

```
/firehose/*
!/firehose/_template/
!/firehose/_template/**
```

`*.log` is already covered by a global rule. Everything operator-specific stays untracked by
construction; only `_template/` ships.

## 4. Data model (sqlite3)

sqlite is required rather than TSV: correlation queries at ~4M events/day need indexes.

```sql
-- Rolling correlation window. TTL-evicted. The ONLY high-volume table.
CREATE TABLE pushes (
  repo_id     INTEGER NOT NULL,
  ref         TEXT    NOT NULL,
  repo_name   TEXT    NOT NULL,
  actor       TEXT    NOT NULL,
  first_before TEXT   NOT NULL,   -- earliest 'before' seen in window (start of recoverable range)
  last_head    TEXT   NOT NULL,   -- latest 'head' seen in window
  push_count  INTEGER NOT NULL DEFAULT 1,
  first_ts    INTEGER NOT NULL,
  last_ts     INTEGER NOT NULL,
  PRIMARY KEY (repo_id, ref)
) WITHOUT ROWID;
CREATE INDEX idx_pushes_ts ON pushes(last_ts);

-- Events that tripped a free filter and are queued for API spend.
CREATE TABLE candidates (
  id          INTEGER PRIMARY KEY,
  repo_name   TEXT NOT NULL,
  ref         TEXT,
  base_sha    TEXT,
  head_sha    TEXT,
  detector    TEXT NOT NULL,        -- panic:repo-deleted | name:heuristic | exfil:<class> | actor:novel
  priority    INTEGER NOT NULL,     -- lower = fetched first
  state       TEXT NOT NULL DEFAULT 'queued',  -- queued|fetched|scanned|dead|skipped
  detail      TEXT,
  created_ts  INTEGER NOT NULL,
  UNIQUE(repo_name, ref, base_sha, head_sha, detector)
);
CREATE INDEX idx_cand_state ON candidates(state, priority, created_ts);

-- Permanent. The actual output.
CREATE TABLE findings (
  id           INTEGER PRIMARY KEY,
  candidate_id INTEGER,
  repo_name    TEXT NOT NULL,
  commit_sha   TEXT,
  file_path    TEXT,
  rule         TEXT,               -- gitleaks rule id, or 'filename:<pattern>'
  secret_hash  TEXT NOT NULL,      -- sha256 of the secret; the secret itself is NOT stored
  severity     TEXT NOT NULL,      -- critical|high|medium|low
  attribution  TEXT NOT NULL,      -- in-scope:<handle> | unknown
  validated    TEXT NOT NULL DEFAULT 'no',   -- ALWAYS 'no' in v1 (see C1)
  created_ts   INTEGER NOT NULL,
  UNIQUE(secret_hash, repo_name, file_path)
);

-- Dedup + novelty. TTL-evicted alongside pushes.
CREATE TABLE seen_actors (actor TEXT PRIMARY KEY, first_ts INTEGER NOT NULL);

-- Accounting, for status and for proving the budget cap works.
CREATE TABLE api_log (
  ts INTEGER NOT NULL, endpoint TEXT NOT NULL, status INTEGER, cost INTEGER NOT NULL DEFAULT 1
);
```

### Why `pushes` is keyed on `(repo_id, ref)` and not per-event

Storing every push is ~4M rows/day, roughly 1 GB/day with indexes, which does not fit the budget.
Collapsing to one row per `(repo_id, ref)` and keeping **the earliest `before` and the latest
`head`** preserves exactly what a panic recovery needs — the full range of commits that existed
during the window — while cutting volume by roughly 6x to an estimated 600k–1M rows/day.

`UPSERT` on conflict: keep `first_before`/`first_ts` from the existing row, overwrite
`last_head`/`last_ts`, increment `push_count`.

## 5. Detectors

### Free tier — event stream only, zero API cost

Run inside `fh-ingest.sh` / `fh-detect.py` as each archive hour is decoded. These are the bulk of
the value and none of the cost.

**D1 — Panic signals (priority 10, highest).** Someone pushed, then reversed course within
`GP_FH_PANIC_WINDOW_MIN` (default 60).

> **Verified constraint — repository deletion is NOT observable.** Across 330,047 sampled events,
> `DeleteEvent.ref_type` was only ever `branch` (4,094) or `tag` (249). **Never `repository`.**
> `CreateEvent.ref_type` was likewise only ever `branch` — repo creation is not visible either.
> Do not write a detector against `ref_type=repository`; it will never fire.

| Signal | Detection | Candidate |
|---|---|---|
| Branch deleted after being pushed to | `DeleteEvent` (`ref_type=branch`) matching a `(repo_id, ref)` row in `pushes` | `panic:branch-deleted` |
| Force push | Later push whose `before` != the stored `last_head` for that ref | `panic:force-push` |
| Repo gone / went private | **Scan-time only** — 404 on the compare fetch | confirms an existing candidate; not an ingest detector |

Rationale: nobody deletes the branch they pushed to four minutes earlier for a neutral reason. Since
dangling commits stay retrievable from the parent repo indefinitely, a panic signal is *more*
actionable than a normal push, not less.

**Priority by tightness, not by presence.** Branch deletion is common — a large share is routine
PR-merge cleanup, and the reduced event timeline makes PR correlation unreliable (only ~200
`PullRequestEvent`/hour observed globally, too few to join against). So do not treat every
push→delete as equal. Score by the gap: `priority = 10 + floor(minutes_between / 5)`. A branch
deleted 90 seconds after a push sorts far above one deleted 50 minutes later, and the budget drains
top-down. Expect ~2,000 branch deletes/hour before filtering; the tightness score plus the API
budget is what makes that tractable.

**D2 — Name heuristics (priority 30).** Repo name, ref name, or actor login matching
`GP_FH_NAME_PATTERNS`. Ships with a generic default covering the careless-leak vocabulary:
`private`, `internal`, `confidential`, `backup`, `bak`, `dump`, `secret`, `cred`, `passwd`,
`password`, `prod`, `production`, `archive`, `export`.

Match is case-insensitive substring on the lowercased name. Expect noise; that is what priority
ordering and the API budget are for.

**D3 — Exfil-channel signatures (priority 5, highest precision).** Match against
`firehose/exfil-signatures.tsv`. Known malware families exfiltrate stolen credentials *to* public
GitHub repos using predictable repo names, branch names, and descriptions. Attacker infrastructure
is more regular than victim mistakes, so these detectors run at near-zero false-positive rate and
harvest live credentials in bulk.

Format (tab-separated, `#` comments), shipped at `firehose/_template/exfil-signatures.tsv` and
copied to `firehose/exfil-signatures.tsv` on first run so operator additions are never overwritten
by a `git pull`:
```
pattern<TAB>field<TAB>class<TAB>notes
```
where `field` ∈ `repo_name | ref | description`. Ship it with the publicly documented signatures
from the 2025–2026 npm worm campaigns and a comment block explaining the format so the operator can
extend it. **Generic patterns only — no operator-specific entries in the tracked file.**

**D4 — Actor novelty (priority 50, lowest).** First-ever push from an actor not in `seen_actors`,
to a repo whose name also trips D2. Catches burst/throwaway accounts.

The originally intended form of this detector — "new actor pushing to a *just-created* repo" — is
**not buildable**: repo creation is not observable (see the D1 note), so repo age cannot be derived
from the stream. Requiring a D2 name hit is the substitute that keeps precision without an extra
API call. Noisiest detector regardless; lowest priority; **disabled by default**
(`GP_FH_ENABLE_D4=0`) until D1–D3 are tuned.

**D6 — Repository opened to the public (priority 1, highest of all).** `PublicEvent` — a repo
transitioning private → public.

This is the single best cost/benefit detector in the design. Observed frequency: **2 events in
330,047**, roughly **1 per hour globally**. That is rare enough to fetch and scan *every single one
exhaustively*, with no filtering and negligible budget impact.

It is also a known high-yield leak class: when a private repo is open-sourced, every commit made
before the flip becomes publicly reachable, including credentials the author assumed were private
and any history they did not think to scrub. Published research on cross-fork object reference
recovered dozens of valid API keys from exactly this transition.

Queue a `PublicEvent` candidate covering the repo's default branch, and — unlike every other
detector — do not gate it behind name or content heuristics. Scan all of them.

### Paid tier — costs API budget

**D5 — Compare fetch + content triage.** For each queued candidate, one call:

```
GET /repos/{owner}/{repo}/compare/{base}...{head}
```

**This single call is the correct atom for the whole design.** It returns, together:
- `status: "diverged"` — force-push confirmation, replacing the `size == 0` signal that the events
  API no longer provides (see §9)
- `files[]` — filenames, for the filename detector
- `files[].patch` — inline diff content for text files under GitHub's size limit, so no clone is
  needed to scan content

Order of work per candidate, cheapest first:
1. **Filename detector** on `files[].filename` against `GP_FH_FILE_PATTERNS`, then suppressed by
   `GP_FH_FILE_EXCLUDE`. The bar is *the filename alone is the news*: dotenv variants, private keys,
   keystores, `.netrc`/`.pgpass`/`.htpasswd`, cloud CLI credential files, Terraform state, shell
   history. A filename hit alone is a `medium` finding even with no secret extracted — the CISA case
   would have fired here on file names alone. See §13 for why the original bare-word patterns
   (`credentials`, `password`, `secret`, `token`, `dump`) had to be removed, and why the exclusion
   pass is mandatory rather than optional.
2. **gitleaks** on the concatenated patches, written to a tempfile under
   `firehose/tmp/` and deleted immediately after. Never persist raw patch content.
3. Record findings. **Store `sha256(secret)`, never the secret itself.** The hash is enough for
   dedup and for the operator to confirm a match by hand; storing plaintext secrets creates a
   secondary breach on this host.

**Response classification.** The same call also reports what happened to the repository, which is
evidence of a different kind from the diff contents. One classifier (`fh_classify_compare`) owns this
so the scanner and the selftest cannot drift apart:

| Class | Response | Handling |
|---|---|---|
| `repo-gone` | 404 `Not Found` | Confirms a `panic:*` candidate at `high`; retire either way. |
| `history-replaced` | 404 `No common ancestor` | History replaced outright. Sets the force-push signal, then re-fetches the head commit so detectors can still run. |
| `takedown` | 451 | Legal takedown after a push. Reported regardless of which detector queued it. |
| `repo-empty` | 409 | Repository wiped; every candidate came from a push, so it had commits once. |
| `diff-too-large` | 422 | GitHub declines to generate the diff. Never succeeds on retry, so retire rather than requeue. |
| `diverged` | `status: diverged` | Force-push over a shared ancestor. |
| `ok` | anything else valid | Nothing structural to report. |

**GitHub answers 404 for two unrelated conditions and only the message separates them.** Keying on
the literal string `Not Found` misfiled every `No common ancestor` as a generic retryable error; see
§13.

**Deferral.** Structural signals (`panic:force-push`, `panic:history-replaced`, `bulk:mass-commit`)
report **only when a content detector also fired on the same candidate**. Alone they are routine —
people force-push, rewrite history and land large imports constantly. A force-push is housekeeping; a
force-push over a commit that just added a `.env` is scrubbing. The terminal classes (`repo-gone`,
`takedown`, `repo-empty`) cannot be gated this way because there is no diff left to detect on, so
they stand alone at `high`.

## 6. Attribution — the reason this lives in ghprowl

### Targeted markers and firehose attribution are NOT the same requirement

This distinction is load-bearing and easy to get wrong.

| | Targeted mode | Firehose attribution |
|---|---|---|
| Needs | **few, very rare** markers | **many, merely distinctive** identifiers |
| Why | markers drive global code search — a common string returns thousands of junk hits and burns the budget | the finding already exists; the only question is *whose is it*, and a domain or org name answers that |
| Failure if wrong | budget wasted on noise | programs silently unattributed → treated as `unknown` → never reviewed |

A firehose attribution index built only from targeted mode's rarest markers would attribute almost
nothing, because those markers are deliberately narrow. **Attribution wants breadth.**

### Attribution index

Build from a configurable, ordered list of sources (`GP_FH_ATTRIB_SOURCES`), all optional, deduped:

1. `$GP_ROOT/targets/*/markers.tsv` + each target's `GP_DOMAINS` / `GP_GH_ORGS` — present only when
   targeted mode is configured. Highest confidence when it hits.
2. **Engagement-directory adapter** (`GP_FH_ATTRIB_ENGAGEMENT_DIR`) — parse in-scope domains and org
   names out of per-engagement scope files. This is the breadth source and, on a host running an
   engagement workflow, will typically supply an order of magnitude more programs than (1).
   Implement as a small pluggable parser; if the directory is unset or absent, skip silently.
3. `firehose/attribution-extra.tsv` — operator-maintained free-form `identifier<TAB>handle` pairs
   for anything the automated sources miss.

Resolution, per finding:

1. Test the repo name, file path, and matched rule against the index, reusing the substring
   semantics of `matches_marker()` in `ghprowl-lib.sh`. Do **not** duplicate that logic — source
   `ghprowl-lib.sh` and call it, or factor the comparison into a shared helper.
2. Match → `attribution = "in-scope:<handle>"`, bump severity one level, `notify()` that target's
   `GP_NTFY_TOPIC` if one is configured.
3. No match → `attribution = "unknown"`, recorded locally, **no push notification**. Reviewed on
   demand via `ghprowl firehose findings`. Population-scale alerting with no attribution is how a
   channel becomes noise and stops being read — precisely the failure that let the motivating
   incident run for six months.

**Rarity discipline still applies to source (1).** An identifier that is *distinctive* but
*publicly expected* — a vendor's public SDK host, a widely-handled cookie name — will flood.
Where a ranked marker list exists, prefer it so common markers do not dominate. Sources (2) and (3)
are exempt: a scope domain is expected to be common in its own program's repos, which is the point.

**Graceful degradation is mandatory.** With no attribution sources configured at all, every finding
is `unknown` and the tool still works — it just becomes detect-only. Never fail a scan because the
attribution index is empty.

## 7. Budget and disk enforcement

**API budget.** Token-bucket in `firehose/budget.json`, refilled hourly.
`GP_FH_API_BUDGET_PER_HOUR` default **3000**, deliberately below the 5,000/hr account limit to leave
headroom for `watch`/`discover`/`sweep`, which share the same credential (C5). Before every request,
check `gh api /rate_limit` remaining; if below `GP_FH_API_FLOOR` (default 1500), stop immediately and
leave candidates queued. Queued work is never lost, only deferred.

**Disk.** `GP_FH_MAX_DISK_MB` default **8192**. Enforced in three places:
- `fh-ingest.sh` refuses to start when `du -sm firehose/` exceeds the cap, logs `DISKFULL`, exits 0
  (not an error — a full disk is an expected steady state, not a failure).
- `fh-gc.sh` evicts `pushes`/`seen_actors` older than `GP_FH_WINDOW_HOURS` (default **24**, max 48),
  `VACUUM`s, rotates the log, and clears `firehose/tmp/`.
- Raw archive retention is **off by default** (`GP_FH_KEEP_RAW=0`). Hours are streamed, decoded,
  filtered, and discarded. Enabling retention costs ~175 GB/year and is only useful for backfilling
  new detectors over history; the cap applies regardless and gc drops oldest-first.

Expected steady state with defaults: **under 1 GB.**

## 8. Commands

Register in `bin/ghprowl` following the existing `case` dispatch and `need`-guard pattern:

```
ghprowl firehose ingest [--hours N] [--dry-run]   pull + filter archive hours, queue candidates
ghprowl firehose scan   [--limit N] [--dry-run]   spend API budget on queued candidates
ghprowl firehose status                            dashboard: window, queue, budget, disk, findings
ghprowl firehose findings [--since D] [--attributed]  review findings locally
ghprowl firehose gc [-n]                           TTL evict, vacuum, enforce disk cap
ghprowl firehose selftest                          offline test suite
```

Run-level lock on **fd 7** (`$GP_ROOT/.firehose.lock`) — fd 8 and fd 9 are already taken by
`run_all` and per-target `watch.sh` respectively, and must not collide.

`--dry-run` on `ingest`, `scan`, and `gc` must perform zero writes and zero network calls, printing
what would happen. This is the primary review mechanism before the first live run.

Proposed cron once reviewed (do **not** install as part of the build):
```
7,37 * * * *  flock -n /tmp/ghprowl-fh.lock ghprowl firehose ingest >/dev/null 2>&1
*/20 * * * *  ghprowl firehose scan --limit 200 >/dev/null 2>&1
23 4 * * *    ghprowl firehose gc >/dev/null 2>&1
```

## 9. Two facts verified on 2026-07-30 that invalidate the published approach

**Both were confirmed live. Do not build against the older documented behavior.**

**Fact 1 — the events API no longer returns commits.** Published techniques for finding
force-pushed secrets key on a `PushEvent` payload with an empty `commits` array or `size == 0`.
Those fields are gone from both the archive and the live `/events` endpoint. The current payload is
exactly:

```json
{ "repository_id": 0, "push_id": 0, "ref": "refs/heads/main",
  "head": "<sha>", "before": "<sha>" }
```

Anyone porting the published approach gets **zero results and no error**, which looks identical to
"no leaks found." Do not write a detector that depends on `commits`, `size`, or `distinct_size`.

**Fact 2 — the compare endpoint replaces it and returns more.** Verified against a real diverged
push: `status`, 19 `files[]`, and inline `patch` content, in one request. Force-push detection,
filename signals, and scannable content all arrive together. Build on this.

**Fact 3 — repository create/delete are not observable.** Across 330,047 sampled events,
`DeleteEvent.ref_type` was only ever `branch` (4,094) or `tag` (249), and `CreateEvent.ref_type`
only ever `branch` (10,832). **Neither ever carried `repository`.** Any detector keyed on repo
creation or repo deletion is dead on arrival. Repo disappearance is only observable lazily, as a
404 at fetch time. `PublicEvent` (private → public) *is* present but very rare — 2 in 330,047,
about 1/hour globally — which is what makes exhaustive scanning of it affordable (detector D6).

**Measured volumes (two sampled archive hours):** 161,074 and 168,973 events/hour → ~4M/day, ~95%
`PushEvent`, ~44,000 distinct repos/hour, ~20 MB gzipped/hour. Per hour: ~2,000 branch deletes,
~5,400 branch creates, ~1 `PublicEvent`.

**Archive gaps are real.** Some hours 404 outright. `fh-ingest.sh` must treat a missing hour as
normal — log and advance the cursor, never stall or retry forever. Any claim of complete coverage
is false at the source.

## 10. Test requirements

`lib/fh-selftest.sh` must run **fully offline** with no network and no API calls, and exit non-zero
on any failure. Print one `PASS`/`FAIL` line per check and a final tally, matching the house style
of the grimnir selftest.

Minimum checks:

| # | Check |
|---|---|
| T1 | Schema creates cleanly; re-running is idempotent |
| T2 | Ingest of a fixture hour yields the expected push/candidate counts |
| T3 | `pushes` upsert keeps earliest `first_before` and latest `last_head`, increments `push_count` |
| T4 | Synthetic push→branch-delete produces exactly one `panic:branch-deleted` candidate, and its priority reflects the gap (tighter gap → lower number → fetched first) |
| T5 | Synthetic force-push (`before` != prior `last_head`) produces `panic:force-push` |
| T5b | A `PublicEvent` fixture produces a D6 candidate at priority 1, with no name/content gating |
| T5c | No detector ever matches `ref_type=repository` — a fixture containing one produces zero candidates (guards against rebuilding the dead detector) |
| T6 | Name heuristic fires on a repo named like the motivating incident, not on a control name |
| T7 | Exfil signature fires on a signature-file entry, not on a control |
| T8 | Filename detector fires on `.env` and `credentials.csv`, not on `README.md` |
| T9 | Findings store the secret **hash**, and the plaintext secret appears nowhere in the db or logs |
| T10 | Dedup: the same secret in the same repo+path twice yields one finding |
| T11 | Attribution resolves to `in-scope:<handle>` against a fixture catalog, `unknown` otherwise, and degrades to all-`unknown` (not an error) when every source is absent |
| T12 | Budget exhaustion leaves candidates `queued` and makes zero further API calls |
| T13 | Disk cap over-limit causes ingest to no-op and exit 0 |
| T14 | gc evicts beyond the TTL window and never deletes findings |
| T15 | `--dry-run` on ingest/scan/gc performs zero writes and zero network calls |

Fixtures live in `firehose/fixtures/` (gitignored). The selftest must **generate synthetic fixtures
itself** if absent, so it runs on a clean clone with no operator data. Do not commit real archive
hours — they contain real user logins.

## 11. Out of scope for v1

Explicitly do not build these. They are the next version's work.

- Credential validation of any kind (C1)
- Any outbound reporting, disclosure, or submission (C2)
- Cross-fork object reference recovery (deleted forks, pre-open-source commits) — high yield but
  clone-heavy and API-heavy, exactly the profile that caused prior disk incidents
- Gist scanning
- Full content scanning of all pushes at volume — the free-signal layer must prove itself first
- A web UI or dashboard beyond `firehose status`
- Any modification to targeted-mode behavior (C7)

## 12. Definition of done

1. All commands in §8 exist and respond to `--help`.
2. `ghprowl firehose selftest` passes every check in §10, offline, on a clean checkout.
3. `ghprowl firehose ingest --dry-run` against two live archive hours reports plausible counts and
   makes zero writes.
4. `du -sm firehose/` stays under `GP_FH_MAX_DISK_MB` across a simulated 48-hour ingest.
5. `git status` is clean of operator data; `_template.config.env` contains placeholders only.
6. No `git clone`, no `trufflehog`, no validation call anywhere in the diff.
7. Existing `lib/*.sh` files are unmodified except for the `bin/ghprowl` dispatch registration.

---

## 13. Revisions after first contact with production

The spec above is the design as written. These are the places production disagreed with it, kept here
because in each case the correction is the interesting part.

### Bare-word filename patterns are unusable (2026-07-31)

The v1 default included `credentials`, `password`, `secret`, `token` and `dump` as **substrings**.
They matched ordinary application files — `passwordreset.jsp`, `forgotcredentials.jsp`,
`mirror-credentials.js`, Kubernetes `secrets/` templates — and `dump` alone matched anything with
"dump" in the name. Result: **3,193 findings in the first 24 hours, all false positives**, 3,054 of
them from the filename detector. Removed. Content-level detection is gitleaks' job and runs on the
same patch moments later.

The revised bar is *the filename alone is the news*. It follows that certificates stay out: `.crt`,
`.cer`, `.csr` and `.der` are the public half of a keypair.

### Attribution must ignore `env-var` markers (2026-07-31)

Targeted markers and firehose attribution are different requirements (§6), and `env-var` markers are
where that bites. Generic names like `PASSWORD` or `API_KEY` are useful in code search, where they sit
beside a target's own identifiers, but as standalone substrings they attributed unrelated repositories
to real programs. `fh_attrib_build` now skips `kind=env-var`.

### Force-push alone is not a finding (2026-07-31)

Reporting every `status: diverged` produced ~138 findings a day of routine activity. Force-push became
a **deferred** signal, reported only alongside a content hit on the same candidate. Every structural
signal added since inherits that gate.

### The 404 that was not a missing repo (2026-08-02)

The original handling grepped for the literal message `Not Found`. GitHub also returns 404 with
`No common ancestor between <sha> and <sha>`, which means something entirely different: the branch's
history was **replaced**, so the new head shares no commits with the old. Those fell through to the
generic error branch, stayed `queued`, and were re-fetched every tick indefinitely.

A census of the 120 oldest queued candidates found **119 were exactly this case** — the queue had
grown past 25,000 and was consuming roughly 8,600 API calls a day, about 60% of the scan budget.

The signal being discarded was the good one. A replaced history is a *stronger* rewrite indicator than
`status: diverged`, which still shares an ancestor, and it is the canonical response to having just
pushed a secret. Because a compare cannot return files in that state, the fix re-fetches the head
commit — which survives the rewrite — so the detectors still run and the deferral gate still applies.
Two calls once, instead of one call forever.

Classification moved into `fh_classify_compare` in `fh-lib.sh` at the same time, so the scanner and
the selftest grade a single implementation.

### The selftest was grading a copy (2026-08-02)

`fh-selftest.sh` hardcoded its own `GP_FH_FILE_PATTERNS` and asserted that `credentials.yml` should
match — months after those patterns were removed from the shipped config for causing the flood above.
It stayed green throughout, because it was testing its private duplicate rather than what ships. It
now loads the rule from `firehose/_template/config.env`.

This is the failure mode that also hid the 404 bug: logic that exists twice will be verified in the
copy that does not run. Anything a test needs to grade belongs in `fh-lib.sh`, called by both.
