# ghprowl — GitHub Prowler

A multi-target watcher for credentials and internal references that leak into **public** GitHub.
Engineers commit tokens to sample repos, paste connection strings into gists, and push dotfiles
that point at internal hosts. ghprowl watches many programs at once, finds those leaks the moment
they appear, and pings you — without ever moving the secret off your machine.

It is config-driven: a generic engine in `lib/`, one small `config.env` + marker catalog per target.
The engine ships in this repo; **per-target data never does** (see [Hygiene](#repo-layout--hygiene)).

It runs in two modes, and they ask opposite questions. **Targeted mode** asks *is my target leaking?*
and searches outward from a marker catalog. **[Firehose mode](#firehose-mode)** asks *is anyone
leaking something that matters to me?* and reads the public event stream as it happens, letting the
same marker catalogs decide what is yours. Targeted mode is precise and narrow; the firehose is wide
and needs the catalogs to be worth anything at all.

> Built for authorized bug-bounty / security research. Public data only. See [Scope & ethics](#scope--ethics).

**The design story:** [*Rare, Not Random*](docs/WRITEUP.md) — the reasoning behind the method, the
engineering tradeoffs, and an A/B against a hand-tuned baseline (more recall, a third of the clone load).

---

## Why it works

Three ideas do most of the lifting.

### 1. Rare, not random

The naive way to find a program's leaks is to search GitHub for its name. That drowns you in
tutorials and forks. ghprowl instead builds a **marker catalog** — endpoints, internal hostnames,
env-var names, custom headers, proto packages, SDK module names — and ranks every marker by its
**global code-search frequency**, then queries the rarest first.

A marker with a global count of `0–10` is a near-perfect signal: almost the only code that contains
`internal-gateway.corp.example` is code that shouldn't be public. A marker with a count of `50k`
(`api_key`, `AUTH_TOKEN`, a vendor's public SDK URL) is noise. Rarity *is* precision.

This applies to **hand-added markers too** — "distinctive" is not the same as "rare." A public SDK
repository URL or a session-cookie name is distinctive to a target yet appears in every integrator's
build config. Rank everything; trust the rare.

### 2. Two-depth ledger

Watching every candidate by cloning it doesn't scale. ghprowl splits findings into two tiers:

- **deep** — high-confidence (a rare-marker hit). Cloned and gitleaks-scanned every cycle.
- **light** — speculative (a name-pattern match, a contributor, a fork). Tracked only; **promoted to
  deep automatically** when it later trips a marker (`sweep`).

A third state, **confidence `none`**, quarantines squatters and recon dumps so they never waste a
clone. The result: a wide net with a small, high-signal clone set. Most light entries are tripwires —
empty or unrelated accounts whose value is the day one of them fat-fingers a push.

### 3. The escape hatch

Auto-onboarding (`setup`) derives markers from **public** sources — program scope, org-repo READMEs,
on-disk recon. That reliably reconstructs a target's *service inventory*. It cannot reconstruct the
**non-public gold**: a client_id captured from traffic, an internal API-gateway id, a proto package
name. Those are the highest-signal markers, and they are added by hand as `manual` markers, which are
**always** queried regardless of the per-run budget. The escape hatch is mandatory, not optional —
but its markers get rarity-ranked like everything else.

---

## Firehose mode

Targeted mode can only find leaks belonging to programs you already thought to configure. The
firehose inverts that: it reads the **public GitHub event stream** — every push, every branch delete,
every repo going public — and asks which of those events look like a leak in progress.

The problem this solves is not detection. Detection is commodity; plenty of scanners find exposed
credentials. The 2025 CISA leak was found nine times over six months by a commercial scanner and
stayed exposed anyway, because nothing routed the detection to anyone who could act. **The firehose
finds leaks with no idea whose they are, and the marker catalogs from targeted mode say whose.** That
bridge is the entire reason this lives inside ghprowl instead of being its own tool.

### Free detectors first, paid detectors last

The event stream is far too large to fetch a diff for every push, so the pipeline is ordered by cost.
The cheap detectors run on event metadata alone and cost nothing: repo names that read like private
repos (`*-backup`, `*-internal`, `*-dump`), a push followed closely by a branch delete, a repo
flipping to public. Only the survivors get an API call.

That ordering follows from how catastrophic leaks actually look. They are careless, not clever — the
repository is named like it was never meant to be public and the filenames announce the contents.
Metadata catches those before you have spent anything.

### One call per candidate

A surviving candidate costs exactly one request to the compare endpoint, which returns the commit
range, the file list and the inline patches together. Filenames are matched first because that is
free; then gitleaks runs over the patches. Nothing is ever cloned, and raw patch content is deleted
the moment gitleaks has read it — only `sha256(secret)` is stored, never the secret.

### Structural signals, and why they stay quiet

The same response also says what happened to the repository, which is a different kind of evidence
from what was in the diff:

| Signal | Response | What it means |
|---|---|---|
| `panic:force-push` | `status: diverged` | History rewritten over a shared ancestor. |
| `panic:history-replaced` | 404 *No common ancestor* | History replaced outright — the new head shares no commits with the old. |
| `panic:takedown` | 451 | Access blocked for legal reasons after the push. |
| `panic:repo-emptied` | 409 | Repository wiped. Every candidate came from a push, so it had commits once. |
| `bulk:mass-commit` | large `total_commits` | The shape of a bulk import: an internal repo moved into a public one in one shot. |

On their own these are all routine — people force-push, rewrite history and land big imports all day,
and reporting them cost an early build roughly 138 findings a day of pure noise. So they are
**deferred**: a structural signal reports only when a content detector *also* fired on the same
candidate. A force-push is housekeeping; a force-push over a commit that just added a `.env` is
scrubbing. The gate is what makes the signal worth having.

Note that a replaced history cannot return a diff, so that path re-fetches the head commit — which
survives the rewrite — specifically so the detectors can still run and the gate still applies.

### What gets through to you

Two tiers, because most of what the firehose sees is someone else's problem:

- **Tier 1 — attributed.** The finding resolves to one of your configured targets. Always notifies,
  at any severity. These are the ones you can act on.
- **Tier 2 — universal.** High or critical severity regardless of whose repo it is: a confirmed
  panic, a critical gitleaks hit. Opt-in via a separate topic, and deliberately rare.

Everything else is written to the local database and reviewed on demand with `firehose findings`.
Silence is the default, not an error.

### Filename rules

The filename detector fires when **the filename alone is the news** — `.env` and its variants,
private keys, keystores, `.netrc`, cloud CLI credential files, Terraform state, shell history. Bare
words (`password`, `secret`, `token`, `credentials`) were tried and removed: as substrings they match
ordinary application files like `passwordreset.jsp`, and they produced 3,054 false positives in a day.
Content-level detection is gitleaks' job, and it runs on the same patch moments later.

Certificates are deliberately absent. `.crt`, `.cer`, `.csr` and `.der` are the *public* half of a
keypair and leak nothing.

Every pattern with a harmless twin needs `GP_FH_FILE_EXCLUDE`, matched case-insensitively against the
same filename: `.env.example` beside `.env`, `id_rsa.pub` beside `id_rsa`, a fixture key under
`test/`. In a 4,087-file sample of live pushes, **every single dotenv file was a template** — without
the exclusion pass the `.env` rule is unusable.

### Gists are a separate stream

`GistEvent` no longer exists in the public event stream — a census of a full GH Archive hour, 172,166
events, returned zero of them. So gists cannot be detected during ingest at all, and get their own
poller over `/gists/public`.

The economics invert compared to pushes. A listing page covers 100 gists for one metered call, and
every file in it carries a `raw_url` on `gist.githubusercontent.com` — **those raw fetches do not
consume the REST quota**, so scanning the content of every public gist costs roughly three metered
calls an hour.

The detector emphasis inverts too. On a push, a filename is strong evidence: someone committed a file
called `.env`. On a gist it is nearly worthless — GitHub names an unnamed paste `gistfile1.txt`, and
in a 107-file sample the filename rule matched nothing at all. **The signal in a gist is its
contents**, so gitleaks does the work and the filename detector rides along only because it is free.

Files are filtered by type before size. Binary media was 27 of 379 sampled gist files but 74 MB of
114 MB — two thirds of the bandwidth for zero detection value, since gitleaks cannot read it.
Dropping those by extension is what makes a generous size cap affordable for the text that actually
carries secrets.

The cap matters more than it looks, because **pasted logs are one of the better places to find a
credential** — things get printed into them that nobody intended to publish. Text coverage by cap ran
98.3% at 1 MB, 99.4% at 4 MB and 99.7% at 8 MB, for 18.7 / 24.7 / 28.8 MB of transfer per run. The
curve is flat, so the default sits at 4 MB: it buys the credential-adjacent tail (installer logs, a
base64 Kerberos blob) for about 6 MB, and going further buys one more file. Raw fetches are
unmetered, so the only cost is bandwidth and scan time.

```bash
ghprowl firehose gists              # poll and scan gists created since the last run
ghprowl firehose gists --pages 5    # walk further back
```

### Cost control

Three hard limits, because an unbounded firehose will happily eat the machine:

- **API budget** — a token-bucket cap (default 3,000/hr against GitHub's 5,000) plus a floor, so the
  firehose can never starve targeted mode.
- **Disk** — a ceiling checked before ingest, with oldest-first eviction.
- **Correlation window** — event history is kept for 24h, which is what the panic detectors need to
  match a delete against the push it deletes.

### Running it

```bash
ghprowl firehose ingest          # pull the next event-stream hour, run the free detectors
ghprowl firehose scan --limit N  # spend API budget on queued candidates
ghprowl firehose gists           # poll and scan recent public gists (separate stream)
ghprowl firehose findings        # review locally (--attributed, --since, --severity)
ghprowl firehose inspect <url>   # triage one commit or repo by hand
ghprowl firehose status          # window, queue, budget, disk, findings
ghprowl firehose gc              # evict expired events, vacuum, rotate logs
ghprowl firehose selftest        # offline suite, self-generating fixtures
```

---

## Install

Requirements: [`gh`](https://cli.github.com/) (authenticated), [`gitleaks`](https://github.com/gitleaks/gitleaks),
`jq`, `curl`. Optional: `qrencode` (for `topics qr`), `sqlite3` + a HackerOne scope cache (richer `setup`).

```bash
git clone https://github.com/DoctorGoz/ghprowl ~/.ghprowl
ln -s ~/.ghprowl/bin/ghprowl ~/.local/bin/ghprowl    # put it on PATH
ghprowl list
```

The clone *is* the install: `~/.ghprowl` is the working tree, and your per-target data lives inside
it under `targets/<handle>/` (gitignored).

---

## Quickstart

```bash
ghprowl setup acme-corp        # onboard: derive scope -> markers -> FIT check -> DRAFT config (stops for review)
#                              # REVIEW targets/acme-corp/{config.env,markers.tsv}; add manual gold markers
ghprowl discover acme-corp     # widen the net: rare-marker code-search + pivots, tiered into the ledger
ghprowl watch acme-corp        # detect: clone+gitleaks the deep set, alert on a LIVE token
ghprowl status                 # dashboard across all targets
```

`setup` deliberately **stops for review** — it produces a draft, never a live config, and reports a
**FIT verdict** (if a target has no meaningful public GitHub footprint, it says so rather than running
a dead watcher). That review step — prune noisy markers, paste in your non-public gold — is where the
precision comes from.

---

## Commands

| Command | What it does |
|---|---|
| `setup <handle>` | Onboard a target: derive scope → markers → FIT check → draft `config.env` + catalog. Stops for review. |
| `rank <target>` | (Re)rank the marker catalog by global rarity, rarest first. |
| `discover <target>` | Widen the net: rare-marker code-search + contributor/fork pivots, tiered into the ledger. |
| `sweep <target> [N]` | Promotion pass: light → deep when a tracked entity now trips a marker. |
| `watch <target>` | Detection: clone/refresh the deep set, gitleaks-scan changed repos, alert on a LIVE hit. |
| `status [target]` | No-network dashboard: per-target tiers, markers, alerts, last run. |
| `topics [target]` | List each target's ntfy topic (the subscribe key) + URL. |
| `topics qr <target>` | Render the subscribe URL as a scannable terminal QR (no phone typing). |
| `topics test <target>` | Send a harmless confirmation ping to verify a subscription end-to-end. |
| `list` | List configured targets. |
| `firehose <sub>` | Population-wide mode — see [Firehose mode](#firehose-mode). Subcommands: `ingest`, `scan`, `gists`, `findings`, `inspect`, `status`, `gc`, `selftest`. |

`watch`, `discover`, and `sweep` accept `--all` instead of a target to run every configured target —
the entry point for cron.

---

## Alerting

A hit is announced three ways, and **the secret never leaves the host**:

- **ntfy push** — a heads-up only (`"Actionable hit in <repo>. Check the local file."`). The token is
  never in the message. Each target gets a unique auto-minted topic; subscribe once
  (`ghprowl topics qr <target>` → scan).
- **`URGENT-LIVE-TOKEN.txt`** — local, LIVE hits only, with the repo, commit URL, and the exact
  `git show` command to view the secret offline.
- **`alerts/ALERTS.md`** — local append-only log of every hit.

A baseline (first) scan of a repo suppresses historical findings and alerts only on **live** tokens,
so onboarding a target doesn't bury you. `watch` exits non-zero on a hit for cron-side handling.

---

## Per-target config (`targets/<handle>/config.env`)

| Key | Purpose |
|---|---|
| `GP_GH_ORGS` | Org(s) that root discovery and are watched directly. |
| `GP_DOMAINS` | In-scope domains (host markers + issuer derivation). |
| `GP_ISSUER_SUBSTR` | JWT `iss` substrings that mark a token as this target's (the live check). |
| `GP_SOFT_KEYWORDS` | Broad relevance keywords (issuer/code detection). |
| `GP_SWEEP_KEYWORDS` | **Curated brand-coined** subset for the name-sweep + interest test. Prune generic words here. |
| `GP_NAME_PATTERNS` | Work-account login patterns to sweep (e.g. `*-acme` / `acme-*`). |
| `GP_FORK_PIVOT` | `0` by default; `1` enables bounded fork enumeration — only sane on small targets. |
| `GP_NTFY_TOPIC` | Alert topic (auto-minted; the token itself never transmitted). |
| `GP_MARKER_BUDGET` | How many of the rarest markers to spend the code-search budget on per `discover`. |
| `GP_MAX_REPO_MB` | `watch` skips repos larger than this (default 500) so one monorepo can't wedge a cycle. |

The marker catalog (`markers.tsv` → ranked `markers-ranked.tsv`) carries kinds like `endpoint`,
`internal-host`, `env-var`, `header`, `proto-pkg`, and `manual` (your hand-added gold).

> **`env-var` markers are excluded from firehose attribution.** They are useful for code search, where
> they appear alongside a target's own identifiers, but as standalone substrings they are far too
> generic: a marker like `API_KEY` or `PASSWORD` will match unrelated repositories and confidently
> attribute a stranger's leak to your program.

---

## Firehose config (`firehose/config.env`)

Copied from `firehose/_template/config.env` on first run and gitignored thereafter. Every key ships
with a working default.

| Key | Purpose |
|---|---|
| `GP_FH_API_BUDGET_PER_HOUR` | Token-bucket cap on firehose requests (default 3000 of GitHub's 5000). |
| `GP_FH_API_FLOOR` | Stop all firehose calls below this remaining core quota, so targeted mode cannot be starved. |
| `GP_FH_MAX_DISK_MB` | Hard ceiling across firehose state; ingest refuses to start above it. |
| `GP_FH_WINDOW_HOURS` | Event history retained for correlation (24h default, 48 max). |
| `GP_FH_PANIC_WINDOW_MIN` | Maximum push→branch-delete gap that still counts as a panic signal. |
| `GP_FH_NAME_PATTERNS` | Repo/ref/actor substrings for the free name heuristic. |
| `GP_FH_FILE_PATTERNS` | Filename rule — only patterns where the filename alone is the news. |
| `GP_FH_FILE_EXCLUDE` | Case-insensitive suppressor for the harmless twin of a pattern. **Leave non-empty:** an empty expression matches every filename and disables the detector rather than the filter. |
| `GP_FH_BULK_COMMIT_THRESHOLD` | `total_commits` at or above this marks a bulk import (default 100). |
| `GP_FH_GIST_PAGES` | Listing pages per `gists` run, 100 gists each. Public gist volume is ~250-300/hour. |
| `GP_FH_GIST_MAX_FILE_KB` | Skip gist files above this (default 4096). Median gist file is 2 KB; the tail is where pasted logs live, so the cap is deliberately generous. |
| `GP_FH_GIST_SKIP_EXT` | Extensions skipped at any size — binary media gitleaks cannot read. |
| `GP_FH_ATTRIB_SOURCES` | Where attribution identifiers come from. Empty means every finding is `unknown` — detect-only, no pushes. |
| `GP_FH_NTFY_TOPIC_UNIVERSAL` | Tier 2 topic. Unset by default, which means no universal alerts at all. |
| `GP_FH_SCAN_BATCH` | Candidates fetched per `scan` invocation, priority-ordered. |
| `GP_FH_ENABLE_D4` | Actor-novelty detector. Off by default; it is the noisiest one. |

---

## How a watch cycle works

For each repo in the deep set (org repos + marker-hit leaks):

1. **Big-repo guard** — check GitHub's reported size first; skip + warn if over `GP_MAX_REPO_MB`
   (override a specific repo via `force-big.txt`). Unattended cron can't prompt, so the design is
   skip-and-warn, not ask.
2. **Clone or fetch**; skip unchanged repos via a per-repo commit-set checkpoint.
3. **gitleaks** full-history scan → an issuer-aware post-filter keeps only target-relevant secrets.
4. **Alert** on a live hit (and only live hits on a baseline scan).

A concurrency `flock` per operation means a long cycle and the next cron tick never collide.

---

## Cron

```cron
# targeted mode
*/30 * * * *  ~/.local/bin/ghprowl watch --all     >/dev/null 2>&1   # detect
17 5   * * *  ~/.local/bin/ghprowl discover --all   >/dev/null 2>&1   # widen
37 */6 * * *  ~/.local/bin/ghprowl sweep --all      >/dev/null 2>&1   # promote

# firehose mode (optional) — flock so a slow ingest never overlaps the next tick
7,37 * * * *  flock -n /tmp/ghprowl-fh.lock ~/.local/bin/ghprowl firehose ingest >/dev/null 2>&1
*/20 * * * *  ~/.local/bin/ghprowl firehose scan --limit 200          >/dev/null 2>&1
51 * * * *    ~/.local/bin/ghprowl firehose gists                     >/dev/null 2>&1
23 4   * * *  ~/.local/bin/ghprowl firehose gc                        >/dev/null 2>&1
```

---

## Scope & ethics

ghprowl is a defensive / authorized-research tool, built to operate within those bounds:

- **Public data only.** It reads public repositories and public code search. Nothing else.
- **Offline verification.** Detection runs locally; a found secret is *reported*, never used.
- **The token never moves.** Push notifications say "check the host"; the secret stays on disk.
- **Logins are pivots, not people.** Account handles are search leads, not targets for profiling.

Use it on programs you are authorized to test, and follow each program's disclosure rules.

---

## Repo layout & hygiene

```
bin/ghprowl            # thin dispatcher
lib/                   # generic engine (target-agnostic), incl. fh-*.sh for the firehose
targets/_template/     # the only target dir that ships
targets/<handle>/      # YOUR per-target data — gitignored, never committed
firehose/_template/    # the only firehose config that ships
firehose/              # YOUR firehose state: config, fh.db, logs — gitignored
```

Everything operator-specific (scope, markers, ntfy topics, ledgers, clones, alerts, firehose state)
lives under `targets/<handle>/` or `firehose/` and is **gitignored**. Before committing, confirm
nothing slipped through:

```bash
git diff --cached --name-only | grep -v _template   # should list only engine/docs files
```

---

## License

MIT — see [LICENSE](LICENSE).
