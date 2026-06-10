# ghprowl Disk Incident — 2026-06-10

## Summary

`~/.ghprowl/targets/*/repos/` grew to **89 GB** across 5 targets, filling `/home` (98 GB
partition at 94%). Root cause was `watch.sh` cloning **every public repo** from every account
in `extra-accounts.txt`, combined with `discover.sh` classifying individual developer accounts
as DEEP.

## Root cause chain

```
discover.sh name-sweep:   "twilio in:login" → finds 80 accounts
  → account_scan shows ONE interesting repo → account marked DEEP (high confidence)
    → account login added to extra-accounts.txt  (no "/" → it's an account, not a repo)
      → watch.sh sees account entry → gh repo list → clones ALL ~35 repos
        → 80 accounts × 35 repos = 2,790 repos = 50 GB (twilio alone)
```

Three design flaws combined:

1. **Account-level clone was all-or-nothing.** When `watch.sh` processed an account entry
   (no `/` in the name), it cloned every public repo that account owned — not just the one
   that triggered the match.

2. **Name-sweep accounts went straight to DEEP.** `discover.sh` step 3 classified any
   brand-matching account with one interesting repo as DEEP/high — the entire account,
   not the specific repo.

3. **No aggregate cap.** `GP_MAX_REPO_MB` guarded per-repo size (default 500 MB) but
   nothing guarded total repos per target or total disk consumption.

## Per-target breakdown (pre-cleanup)

| Target | Repos | Size | Root cause |
|--------|-------|------|------------|
| twilio | 2,790 | 50 GB | 80 "twilio-*" orgs + users; "twilio" appears in thousands of integration repos |
| mercadolibre | 754 | 16 GB | 17 individual LATAM devs; each had 30-50 unrelated repos |
| 23andme_bbp | 103 | 14 GB | Code-search matches on genomics datasets; many recon dumps |
| oppo_bbp | 15 | 6.6 GB | `realme-kernel-opensource` orgs cloning 1.0-1.4 GB kernel sources |
| anduril_industries | 34 | 3.8 GB | Mix; includes a 2.2 GB stats dataset repo |
| **Total** | **3,696** | **~89 GB** | |

## Changes applied

All changes are in `~/.ghprowl/` (separate git repo). `git diff` will show them.

### 1. `lib/watch.sh` — Filter account repos through interest test (LINES 28-53)

**Problem:** Account entry in `extra-accounts.txt` → `gh repo list` → ALL repos cloned.

**Fix:** Account repos are now filtered through `matches_marker()` (the same interest test
used by `account_interest()` and `account_scan()`). Only repos whose name+description match
the target's marker catalog are cloned. Falls back to cloning all if no markers are defined
(bare-minimum setup).

Specific `owner/repo` entries are unaffected — always cloned directly.

Also added a **per-target repo cap**: `GP_MAX_DEEP_REPOS=200` (overridable in `config.env`,
set to 0 to disable). If the total clone list exceeds the cap, it's truncated with a log
warning. Org repos are listed first, so the cap drops extra repos before org repos.

### 2. `lib/discover.sh` — Name-sweep accounts go to LIGHT, not DEEP (LINE 91)

**Problem:** `add_deep "$login" account high "name-pattern;interest:$hit"` — entire account
classified as DEEP because one repo matched a marker.

**Fix:** Account now goes to LIGHT (`add_light` — a tripwire, promoted by sweep if signal
continues). The specific matching repo goes to DEEP individually as `owner/repo`, so
`watch.sh` clones just that one repo.

```bash
# Before:
if [[ -n "$hit" ]]; then add_deep "$login" account high ...

# After:
if [[ -n "$hit" ]]; then
  add_light "$login" account med "name-pattern;interest:$hit" "$total"
  add_deep "$hit" repo high "name-pattern;interest" "-"
```

### 3. `targets/twilio/config.env` — Added 14 missing Twilio GitHub orgs to `GP_GH_ORGS`

These orgs were being watched via `extra-accounts.txt` account entries instead of as
first-class org repos. Now in `GP_GH_ORGS`:

```
twilio-labs, twilio-samples, twilio-professional-services, twilio-internal,
twilio-contact-center, twilio-se-anz, twilio-demos, Twilio-org,
twilio-infra-as-code, Twilio-api, Twilio-App, Twilio-Demo-Engineering,
Authy-App, sendgrid-ops, SendGrid-Windows-Tool
```

GP_GH_ORGS went from 6 to 20 entries.

### 4. `targets/twilio/extra-accounts.txt` — Removed 80 account entries

All account-only entries removed. Org accounts are now in `GP_GH_ORGS`; individual user
accounts (`mattmakai`, `eddiezane`, etc.) should be LIGHT tripwires in the ledger, not DEEP.

Kept 3 specific repos from code-search matches: `pajarori/assetlas`, `Hanagojiv/HealthQuest`,
`0xcrypto/purge`.

### 5. `targets/mercadolibre/extra-accounts.txt` — Removed 17 dev account entries

Individual LATAM developers (`arielfr`, `matiasgualino`, `imasson`, etc.) removed.
Kept 13 specific repos from code-search matches.

### 6. All repos deleted under `targets/*/repos/`

Freed 89 GB → 152 MB. Org repos will be re-cloned on the next `watch` cycle (legitimate).
Extra repos will only be re-cloned if they pass the interest test.

## Recommended changes (NOT YET APPLIED)

These follow the same pattern as the twilio cleanup. Apply before committing.

### oppo_bbp

**`targets/oppo_bbp/config.env`** — Add the `realme-*` GitHub orgs to `GP_GH_ORGS`.
These are legitimate Realme/Oppo device development orgs currently being watched via
`extra-accounts.txt`:

```
realme-kernel-opensource, realme-mt6785-devs, realme-mediatek-dev,
realme-sm8250-devs, realme-GT-Neo6-Development, realme-trinket-organization,
Realme-Pad-Dev, Realme-GT5pro-Development, Realme-GT-2-PRO, Realme-SM8250,
realme-sm6125-devs, realme-mt6893-dev, realme-mt6771-devs, Realme-C2,
realme-sm7125, realme-nashc, realme-GT-A14-Development, Realme-SM6375-devs,
Realme-GT-Neo-3, realme-G35
```

...plus any others listed in `extra-accounts.txt` that are Organizations (check each
with `gh api users/$NAME -q '.type'`).

Note: `realme-kernel-opensource` repos are 1.0-1.4 GB each (Android kernel sources
for GPL compliance). They'll be caught by `GP_MAX_REPO_MB=500` and skipped. If the
operator wants them scanned anyway, add them individually to `force-big.txt`.

**`targets/oppo_bbp/extra-accounts.txt`** — Remove all account entries (orgs move to
`GP_GH_ORGS`). Keep only the 43 specific `owner/repo` entries.

**`targets/oppo_bbp/config.env`** — Consider setting `GP_MAX_REPO_MB=300` to catch
more kernel/dataset repos before the size check API call.

### anduril_industries

**`targets/anduril_industries/extra-accounts.txt`** — One account entry (`vpuri-anduril`).
Check if it's an Organization (`gh api users/vpuri-anduril -q '.type'`). If an org,
add to `GP_GH_ORGS`; if a user, remove (should be LIGHT in the ledger). Keep the 14
specific repo entries.

### 23andme_bbp

No account entries — all 111 entries are specific repos. These are fine structurally,
but many appear to be recon dumps (`h1domains`, `scope`, `h1_assets`, `assetlas`,
`payout-targets-data`). The `discover.sh` recon-deny filter should have caught these;
verify the `GP_RECON_DENY` pattern is matching. Consider adding additional deny
patterns if recon dumps are slipping through.

### All targets

Consider setting `GP_MAX_REPO_MB` lower than the 500 MB default, especially for
targets where large datasets or kernel sources are expected noise. 200-300 MB would
still catch almost all real credential leaks (config files, dotfiles, small projects)
while skipping monorepos and datasets.

## Verification before committing

### Syntax
Both edited scripts pass `bash -n`:
```bash
bash -n lib/watch.sh      # OK
bash -n lib/discover.sh   # OK
```

### Functional review checklist

- [ ] **watch.sh account filtering**: Review the `matches_marker` call in the inner
      while loop. The process substitution `<(...)` runs in a subshell; confirm `log()`
      writes work correctly from the subshell context.
- [ ] **watch.sh safety cap**: Array truncation (`ALL=("${ALL[@]:0:$GP_MAX_DEEP_REPOS}")`)
      is lossy — confirm the log warning is sufficient for the operator to notice.
- [ ] **discover.sh name-sweep**: Confirm that adding the specific repo as DEEP
      (`add_deep "$hit" repo high`) alongside the LIGHT account doesn't create
      duplicate entries in the ledger. The `ledger_has` guard in `ledger_add` should
      prevent duplicates, but verify.
- [ ] **GP_MAX_DEEP_REPOS=200**: Is this the right default? Lower for small programs,
      higher for large ones. The operator can override in `config.env`.
- [ ] **gitleaks scan impact**: After repos are re-cloned by the next watch cycle,
      gitleaks will do full-history scans as baselines. With fewer repos this should
      complete faster, but verify the first post-fix cycle doesn't time out.

### Git hygiene

`~/.ghprowl/` is its own git repo. Before committing:
```bash
cd ~/.ghprowl
git diff --stat                    # should show only lib/ + docs/
git diff --name-only | grep targets  # should show ONLY _template changes, if any
```

The `.gitignore` already excludes `targets/*` except `_template/`. Confirm no
operator data slipped into the diff.

## Cron

Current crontab (unchanged):
```cron
*/30 * * * * /home/goz/.local/bin/ghprowl watch --all    >/dev/null 2>&1
17 5 * * *   /home/goz/.local/bin/ghprowl discover --all >/dev/null 2>&1
37 */6 * * * /home/goz/.local/bin/ghprowl sweep --all    >/dev/null 2>&1
```

The next `watch` cycle (within 30 minutes of the fix) will re-clone org repos from
scratch. This is expected and legitimate — these are the target's own repos.

If the operator wants to stage the fix before letting cron run, temporarily comment
out the cron lines, apply the remaining recommended changes, then re-enable:
```bash
crontab -e  # comment out the three ghprowl lines
# ... review, apply changes, verify ...
crontab -e  # uncomment
```

## Post-fix state

| Metric | Before | After |
|--------|--------|-------|
| `~/.ghprowl/` total | 89 GB | 152 MB |
| `/home` free | ~10 GB | 64 GB |
| twilio GP_GH_ORGS | 6 orgs | 20 orgs |
| twilio extra-accounts | 83 (80 accounts) | 3 (all repos) |
| mercadolibre extra-accounts | 30 (17 accounts) | 13 (all repos) |
| Code changes | — | watch.sh + discover.sh |

## Files changed

| File | Change |
|------|--------|
| `lib/watch.sh` | Account repo filtering + GP_MAX_DEEP_REPOS cap |
| `lib/discover.sh` | Name-sweep: DEEP→LIGHT for accounts |
| `targets/twilio/config.env` | GP_GH_ORGS: 6→20 orgs |
| `targets/twilio/extra-accounts.txt` | 83→3 entries |
| `targets/mercadolibre/extra-accounts.txt` | 30→13 entries |
| `docs/DISK-INCIDENT-2026-06-10.md` | This document |

---

## Execution addendum (applied 2026-06-10, second session)

The "Recommended (NOT YET APPLIED)" items were applied, with deviations where the doc's
heuristics proved too blunt. Disk after: `~/.ghprowl` 24 GB -> 1.6 GB; `/home` 49 -> 63 GB free.

**Cron:** watch line paused (`#PAUSED-DISK-INCIDENT`) during cleanup; backup at
`/tmp/ghprowl-cron.bak` and `~/.cache/crontab/crontab.bak`. RE-ENABLE after review.
discover/sweep left running (they don't clone).

**23andme_bbp (the live 17 GB hog — under-scoped by the original doc):** its 111
extra-accounts were all specific `owner/repo` (bypass the marker filter) and under the
200 cap, so neither applied fix touched it. Aggressively pruned 111 -> 7: kept only repos
with a plausible path to a 23andMe-AUTHENTICATING secret (1 OAuth integration +
5 API scrapers + 1 CSRF PoC); dropped 104 recon/bounty dumps, academic genomics datasets,
raw-export parsers, keyword false-positives. `GP_MAX_REPO_MB=200`. Pre-prune list backed
up to `extra-accounts.txt.pre-prune.bak`. The dropped bounty-intel dumps (H1 scope/asset/
payout lists) were catalogued to `~/.tara/github-recon-dumps.md` for TARA use. ghprowl had
logged ZERO hits from any of these, ever.

**oppo_bbp:** the doc said promote all 43 bare-account entries to `GP_GH_ORGS`, but most are
third-party community ROM/kernel-dev collectives (e.g. `realme-sm8250-devs` = "Realme SM8250
Development"), not OPPO-corporate — promoting them would re-introduce the kernel-dump disk
hog. Instead: added only credibly-official OPPO orgs (`oppo-source oppo-bigdata OPPO-Mente-Lab
OPPO-QuickApp`) to `GP_GH_ORGS`; dropped all realme-*/device/kernel/user account entries;
kept 44 specific repos. `GP_MAX_REPO_MB=300`. repos/ deleted (4.3 GB).

**anduril_industries:** `vpuri-anduril` confirmed type=User -> removed. Kept 14 repos.
`GP_MAX_REPO_MB=300`. repos/ deleted (1.6 GB).

**New code fix — `lib/watch.sh` post-clone disk guard:** the pre-clone `.size` check uses
GitHub's git-COMPRESSED size, which undercounts repos that expand on checkout (the 1.8 GB
`eurlextract` etc. passed the 500 MB compressed check). Added a post-clone `du -sm` re-check
that deletes + records any checkout exceeding `GP_MAX_REPO_MB` (force-big.txt overrides).
This is the hard disk ceiling the pre-clone check could not enforce.
