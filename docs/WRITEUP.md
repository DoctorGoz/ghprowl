# Rare, Not Random: Watching for Leaked Credentials Across Many Targets

*How ghprowl finds the credentials engineers leak to public GitHub — at scale, with a small clone
set, and with precision that survives contact with the real world.*

---

## The problem

Secrets leak to public GitHub constantly. An engineer pushes a sample app with a live API token. A
contractor's dotfiles repo points `git remote` at an internal GitHub Enterprise host. A integrator
pastes a production connection string into a quickstart. These are real, recurring, and findable —
GitHub's own secret scanning catches a slice of them, but plenty slips through, and the *context*
around a leak (whose machine, which internal service) is often the more valuable find.

If you want to watch **one** program, you can hand-curate: clone its org, gitleaks it on a cron, done.
The interesting problem is watching **many** programs at once, continuously, without either (a)
drowning in false positives or (b) cloning half of GitHub. That tension — recall vs. cost vs.
precision — is the whole game. ghprowl is a study in resolving it with three ideas.

---

## Idea 1 — Rare, not random

The obvious approach is to search GitHub for a program's name. It's also the worst approach: a
popular product's name appears in thousands of tutorials, forks, and unrelated projects. You get
recall and zero precision.

Invert it. Instead of the *common* name, pivot on *rare, target-specific strings*: internal
hostnames, custom auth-header names, OAuth client ids, proto package names, env-var names. Then —
and this is the key move — **rank every candidate string by its global code-search frequency, and
spend your search budget on the rarest first.**

The intuition is information-theoretic. A string with a global count of zero carries maximum signal:
essentially the only code on Earth containing `internal-gateway.corp.example` is code that shouldn't
be public. A string with a count of 50,000 (`api_key`, `AUTH_TOKEN`, a vendor's *public* SDK URL)
carries almost none. Rarity *is* precision, and it's measurable up front, before you fetch a single
repo.

This held up remarkably well in practice. When validated marker-by-marker, count-0 to count-10
markers produced near-pure hits; the noise climbed only at the count-50+ markers, exactly as the
model predicts. Rarity isn't a heuristic you hope works — it's a dial you can read.

---

## Idea 2 — A two-depth ledger

Rare-marker search tells you *which repos and accounts* are worth attention. But watching all of them
by cloning is what blows up your disk and your API budget. So ghprowl never makes "watch" a binary.
Every entity lands in one of three states:

| Tier | Trigger | Cost |
|---|---|---|
| **deep** | a rare-marker hit (high confidence) | cloned + gitleaks-scanned every cycle |
| **light** | a name-pattern / contributor / fork match (speculative) | tracked only — never cloned |
| **none** | a squatter or a recon-dump (anti-signal) | quarantined, never touched |

The trick is that **light is not a dead end** — it's a tripwire. A promotion pass (`sweep`) re-checks
light entities and elevates one to deep the instant it trips a marker: an empty work-account that
finally publishes something, a fork that gains a config file referencing an internal host. You get to
cast a wide net (every plausibly-related account, every SDK contributor) while your *clone set* stays
small and high-signal.

In a head-to-head against a hand-tuned single-target watcher, this model deep-watched **17 repos
versus the baseline's 58 — a 3.2× lighter clone load** — while *increasing* recall (more on that
below). Cheaper and better is a rare combination; it comes directly from refusing to treat discovery
and detection as the same decision.

---

## Idea 3 — The escape hatch (and why it's mandatory)

Onboarding a new target automatically is seductive: point a script at the program's scope and org,
mine the READMEs and recon, rank the markers, done. And it *works* — for the **service inventory**.
Auto-onboarding reliably learns that a target runs a particular set of services and reconstructs
their public hostnames and env-var names.

What it *cannot* learn is the **non-public gold**: a client_id you captured from live traffic, an
internal API-gateway id you pulled from a source map, a proto package name from a decompiled app.
Those are the single highest-signal markers you can have — and they are, by definition, not derivable
from public sources. So the tool has an **escape hatch**: hand-added `manual` markers, which are
*always* queried regardless of the per-run budget.

A/B'ing auto-onboarding against a human-curated baseline made the division crisp: **automation gets
the inventory; the human supplies the gold.** Neither is optional. A purely automated watcher misses
the best markers; a purely manual one doesn't scale. The escape hatch is the seam between them.

---

## The twist — gold needs rarity discipline too

Here's the lesson that only showed up under real traffic, and it's the most interesting one.

When you hand-seed "gold" markers, it's tempting to assume that anything *distinctive to the target*
is *rare*. It isn't. Onboarding a large multinational target, two of the hand-picked gold markers
flooded the deep tier with dozens of student tutorials and scraper bots:

- a **public SDK repository URL** — distinctive to the target, yes, but present in *every*
  integrator's `build.gradle`.
- a **session-cookie name** — handled by *every* web scraper written against the site.

"Distinctive" is not "rare." Both markers had to be demoted — the same noise class as a vendor's
public API-key prefix. Meanwhile the genuinely rare gold (random-looking infra ids: API-gateway
identifiers, identity-pool ids) found *almost nothing* — which is the **healthy** steady state for a
leak canary. Silence is success; a hit is an alarm.

The takeaway folded straight back into the method: **the escape hatch must obey the same rarity
discipline as auto-derived markers.** Rank the gold too; trust the rare; treat a high-frequency
"distinctive" string as the build-config reference it almost certainly is.

---

## Did it actually work? The A/B

The method was validated against a hand-tuned, single-target watcher that had been running in
production — a real baseline, not a strawman. Onboarding the same target from scratch and running a
single discovery pass:

- **Recall.** Reproduced **85 of the baseline's 100 watched entities** automatically, **plus 14
  net-new high-confidence leaks the baseline never had** — including a class it had missed entirely:
  employees' public dotfiles that referenced an internal GitHub Enterprise host. The *one* baseline
  entry the automated run didn't surface turned out to be a bug-bounty data dump the baseline was
  wrongly deep-cloning — so the "miss" was actually correct behavior.
- **Cost.** 3.2× lighter clone load (17 deep vs. 58), as above.
- **Precision.** Honest deep-tier precision landed around 65–70% — lower than a human's hand-picked
  ~100%, but at 3× the recall and a third of the cost, and with the entire precision shortfall
  concentrated in the higher-frequency markers (exactly where the rarity model says it should be).
  Quarantining also caught several entities the baseline wrongly watched.

That's the tradeoff stated plainly: automation buys recall and cost at a modest, *predictable*
precision cost — and the rarity dial lets you tune exactly where on that curve you sit.

---

## Engineering notes

A watcher that runs unattended on cron has to be boring in all the right ways:

- **The token never moves.** A hit produces a *local* file with the secret and a push notification
  that contains only "check the host." Verification is offline. The secret is reported, never used,
  never transmitted.
- **Baseline suppression.** The first scan of a repo emits only *live* hits, not its entire history —
  otherwise onboarding a target buries you in years of long-rotated secrets.
- **A big-repo guard.** A single giant monorepo (often a false-positive from a generic marker) can
  wedge a whole cycle with a 20-minute full-history scan. The watcher checks a repo's reported size
  *before* the expensive clone and skips oversized repos with a warning and a per-repo override.
  Unattended cron can't prompt a human, so the design is *skip-and-warn*, not *ask*.
- **Concurrency.** A per-operation `flock` means a long cycle and the next cron tick never collide and
  double-write the ledger. (The baseline watcher lacked this, and its cron ticks would stack three
  deep on the same giant repo — a live demonstration of why it matters.)

None of these are clever. All of them are the difference between a demo and a thing you can leave
running.

---

## What it deliberately doesn't do

It reads public data only. It treats account handles as search pivots, not people — no profiling, no
contact, no private data. It's a tool for monitoring targets you're authorized to test, run within
each program's disclosure rules. The interesting engineering is entirely on the *finding-the-needle*
side; the *what-you-do-with-the-needle* side is governed by scope and ethics, not code.

---

## Closing

The shape of the solution generalizes past credential-watching: when you're searching a huge space
with a tight budget, **rank your probes by expected signal and spend the budget on the rarest first;
separate the cheap "is this worth a closer look" decision from the expensive "look closely" one; and
build a seam where a human can inject the few high-value priors a machine can't derive — then hold
that human input to the same standard as everything else.** Rare, not random — all the way down.
