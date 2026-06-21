#!/usr/bin/env bash
# ghprowl setup <handle> — onboard a new target.
# Auto-derives a DRAFT config + marker catalog from structured sources, assesses GitHub fit,
# and STOPS for operator review (does not go live). Sources, in order of reliability:
#   1) h1-brain scope (domains/wildcards)  -> brands, issuers, soft-keywords, host markers
#   2) the target's GitHub org(s)          -> fit verdict + env-var/header markers (README mining)
#   3) on-disk recon (~/workspace/<h>/recon)-> extra host markers (if present)
# Every candidate marker is then rarity-ranked; the operator prunes the noisy (high-count) ones.
set -uo pipefail
export PATH="/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin:$HOME/go/bin:$PATH"
GP_ROOT="${GP_ROOT:-$HOME/.ghprowl}"
# Optional: h1-brain scope DB (HackerOne scope cache). If absent, setup falls back to the
# handle as the only brand seed. Override with H1DB=/path/to/db.
H1DB="${H1DB:-$HOME/tools/h1-brain/h1_data.db}"
LIBDIR="$(cd "$(dirname "$0")" && pwd)"

handle="${1:-}"
[[ -z "$handle" ]] && { echo "usage: ghprowl setup <handle>" >&2; exit 2; }
export GP_TARGET="$handle" GP_DIR="$GP_ROOT/targets/$handle"
[[ -e "$GP_DIR/config.env" ]] && { echo "setup: target '$handle' already exists ($GP_DIR). Edit it directly or remove first." >&2; exit 2; }
mkdir -p "$GP_DIR"
. "$LIBDIR/ghprowl-lib.sh"
command -v gh >/dev/null || { echo "setup: gh required" >&2; exit 1; }
RPT="$GP_DIR/setup-report.md"; CAND=$(mktemp)
say(){ echo "$@"; }

# ---- 1) scope from h1-brain -------------------------------------------------------------
declare -A DOM=() BRAND=()
if [[ -f "$H1DB" ]] && command -v sqlite3 >/dev/null; then
  while read -r a; do
    [[ -z "$a" ]] && continue
    host=$(echo "$a" | sed -E 's#^[a-z]+://##; s#/.*$##; s/:.*$//; s/^\*\.//' | tr 'A-Z' 'a-z')
    [[ "$host" == *.* ]] || continue
    # Registrable name: compound ccTLD suffixes (.com.au, .com.ar, .co.cr, .com.ec ...) need 3
    # labels. Detect the SHAPE generically instead of enumerating every ccTLD: if the 2nd-to-last
    # label is a generic SLD (com/co/net/org/gov/edu/ac/mil) AND the last is a 2-letter ccTLD,
    # take the last 3 labels; otherwise the last 2. Covers any country without a hardcoded list.
    nlab=$(echo "$host" | awk -F. '{print NF}')
    penult=$(echo "$host" | awk -F. '{print $(NF-1)}'); tld=$(echo "$host" | awk -F. '{print $NF}')
    if [[ "$nlab" -ge 3 && "$penult" =~ ^(com|co|net|org|gov|edu|ac|mil)$ && "$tld" =~ ^[a-z]{2}$ ]]; then
      reg=$(echo "$host" | awk -F. '{print $(NF-2)"."$(NF-1)"."$NF}'); sld=$(echo "$host" | awk -F. '{print $(NF-2)}')
    else
      reg=$(echo "$host" | awk -F. '{print $(NF-1)"."$NF}'); sld=$(echo "$reg" | awk -F. '{print $1}')
    fi
    case "$sld" in com|co|org|net|gov|edu|ac|www) sld="" ;; esac   # never let a generic SLD become a brand
    [[ -n "$reg" ]] && DOM["$reg"]=1
    [[ -n "$sld" && ${#sld} -ge 3 ]] && BRAND["$sld"]=1
  done < <(sqlite3 "$H1DB" "SELECT asset_identifier FROM scopes WHERE program_handle='$handle' AND asset_type IN ('URL','WILDCARD','API');" 2>/dev/null)
fi
# fallback: nothing in h1-brain -> seed from the handle itself
[[ ${#BRAND[@]} -eq 0 ]] && { BRAND["$handle"]=1; }
domains="${!DOM[*]}"; brands="${!BRAND[*]}"

# ---- 2) GitHub org discovery + FIT verdict ----------------------------------------------
declare -A ORGS=(); fit_repos=0; orgnotes=""
for b in $brands "$handle"; do
  n=$(gh api "orgs/$b" -q '.public_repos' 2>/dev/null)
  if [[ "$n" =~ ^[0-9]+$ ]]; then ORGS["$b"]=$n; fit_repos=$((fit_repos+n)); orgnotes+="  org:$b repos=$n\n"; fi
done
orgs="${!ORGS[*]}"
if   [[ $fit_repos -ge 25 ]]; then fit="GOOD ($fit_repos public repos across ${#ORGS[@]} org(s))";
elif [[ $fit_repos -ge 1  ]]; then fit="THIN ($fit_repos repos) — usable but a small surface";
else fit="POOR — no GitHub org resolved from brands [$brands]. ghprowl may have nothing to watch; add orgs manually or skip."; fi

# ---- 3) marker mining -------------------------------------------------------------------
addc(){ printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$CAND"; }   # marker  kind  note
# host markers from scope
for d in $domains; do addc "api.$d" endpoint "api host for in-scope domain"; addc "$d" domain "in-scope domain (likely common; ranking will demote)"; done
# recon host markers — the engagement dir may be named differently than the h1 handle
# (e.g. handle 'acme_corp' but ~/workspace/acme/recon). Try the override, the
# handle, then each brand SLD. This is the richest marker source; don't lose it to a name mismatch.
recon=""
for cand in "${GP_RECON_DIR:-}" "$HOME/workspace/$handle/recon" $(for b in $brands; do echo "$HOME/workspace/$b/recon"; done); do
  [[ -n "$cand" && -d "$cand" ]] && { recon="$cand"; break; }
done
if [[ -n "$recon" ]]; then
  # Recon often holds hundreds of subdomains. Selecting alphabetically grabs templated
  # per-tenant noise (access-metrics.*, grafana.*) and misses the gems. So: drop cloud
  # artifacts, collapse by leftmost label (one access-metrics, one ghe, ...), then float
  # infra/auth/dev hosts (where leaks bite) above the rest before capping.
  grep -rhoE '([a-z0-9_-]+\.)+('"$(echo "$domains" | tr ' ' '|' | sed 's/\./\\./g')"')' "$recon" 2>/dev/null \
    | tr 'A-Z' 'a-z' | sort -u \
    | grep -vE '(amazonaws\.com|execute-api|cloudfront|\.akamai|\.cloudflare)' \
    | awk -F. '{stem=$1; sub(/[^a-z].*$/,"",stem); if(stem=="")stem=$1; if(!seen[stem]++) print}' \
    | awk '
        /(^|\.)(ghe|gitlab|keycloak|vault|jenkins|jira|artifactory|nexus|harbor|argo(cd)?|consul|nomad|okta|sso|ldap|bastion|jump|registry|vpn)(\.|-|$)/ {print "0\t"$0;next}
        /(auth|admin|internal|intranet|developer|sandbox|portal|gateway|saml|grafana|kibana|backup)/ {print "1\t"$0;next}
        {print "2\t"$0}' \
    | sort -s -k1,1 | cut -f2 | head -28 \
    | while read -r h; do addc "$h" internal-host "from on-disk recon ($recon)"; done
fi
# env-var / header markers mined from the org's flagship repos' READMEs
for o in $orgs; do
  while read -r repo; do
    [[ -z "$repo" ]] && continue
    body=$(gh api "repos/$o/$repo/readme" -q '.content' 2>/dev/null | tr -d '\n' | base64 -d 2>/dev/null)
    [[ -z "$body" ]] && continue
    # env vars: BRAND_PREFIXED or credential-suffixed uppercase identifiers
    # (drop doc placeholders — YOUR_*/EXAMPLE_*/etc. — they're in every SDK README = pure noise)
    echo "$body" | grep -oE '[A-Z][A-Z0-9_]{4,}' \
      | grep -E '(TOKEN|SECRET|_KEY|APIKEY|API_KEY|_SID|AUTH|CLIENT_ID|CLIENT_SECRET|PASSWORD|CREDENTIAL)' \
      | grep -vE '^(YOUR|MY|OUR|EXAMPLE|SAMPLE|TEST|DEMO|FOO|BAR|XXX|CHANGEME|TODO|PLACEHOLDER|SOME|THE)_' \
      | sort -u | head -12 | while read -r v; do addc "$v" env-var "README:$o/$repo"; done
    # custom headers (drop generic example headers — X-Custom/My/Request/Example-Header)
    echo "$body" | grep -oE '(X-[A-Za-z]+-[A-Za-z]+)|([A-Z][a-z]+-(Authorization|Signature|Token|Sid))' \
      | grep -viE '(custom|example|sample|my-header|your-|request-header|some-|test-|foo|bar)' \
      | sort -u | head -8 | while read -r hd; do addc "$hd" header "README:$o/$repo"; done
  done < <(gh repo list "$o" --limit 8 --no-archived --json nameWithOwner,stargazerCount \
             -q 'sort_by(.stargazerCount)|reverse|.[].nameWithOwner' 2>/dev/null | sed "s#^$o/##")
done

# Assemble a KIND-BALANCED catalog (cap keeps ranking runtime sane): always keep the few
# endpoints/domains/env-vars/headers, then add the value-ordered internal hosts up to a cap,
# so a big recon haul can't crowd the other kinds out. Hosts keep their priority order (no re-sort).
{
  grep -Pv '\tinternal-host\t' "$CAND" 2>/dev/null | sort -u
  grep -P  '\tinternal-host\t' "$CAND" 2>/dev/null | head -22
} | awk -F'\t' '!seen[$1]++' | head -42 > "$GP_DIR/markers.tsv.body"
{ echo "# ghprowl marker catalog for $handle (DRAFT — review + prune high-count rows after ranking)";
  echo "# ESCAPE HATCH: setup only derives markers from PUBLIC sources (scope, READMEs, on-disk";
  echo "#   recon). The highest-value markers are usually NOT public — traffic-captured client_ids/";
  echo "#   secrets, gRPC proto packages, BSR/SDK module names, custom auth headers. Add them here";
  echo "#   manually (one per line):   <marker><TAB>manual<TAB><note>";
  echo "# marker<TAB>kind<TAB>note"; cat "$GP_DIR/markers.tsv.body"; } > "$GP_DIR/markers.tsv"
rm -f "$GP_DIR/markers.tsv.body" "$CAND"
ncand=$(grep -vc '^#' "$GP_DIR/markers.tsv")

# ---- 4) write draft config.env ----------------------------------------------------------
namepat=""; for b in $brands; do namepat+="(^$b[-_])|([-_]$b\$)|"; done; namepat="${namepat%|}"
issuers="$brands"; soft="$brands"; sweep="$brands"   # operator prunes generic words from sweep at review
ntfy="ghprowl-$handle-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
cat > "$GP_DIR/config.env" <<EOF
# ghprowl target config for $handle — DRAFT from \`ghprowl setup\`. REVIEW before going live.
GP_HANDLE="$handle"
GP_DISPLAY="$handle"
GP_GH_ORGS="$orgs"
GP_DOMAINS="$domains"
GP_ISSUER_SUBSTR="$issuers"
GP_SOFT_KEYWORDS="$soft"
# REVIEW: prune GENERIC words (segment, stream, pay, ...) from the sweep set below — they
# match unrelated repos. Then rebuild GP_NAME_PATTERNS from the pruned list.
GP_SWEEP_KEYWORDS="$sweep"
GP_NAME_PATTERNS="$namepat"
GP_SAMPLE_GLOB="sample|quickstart|example|starter|demo"
GP_NTFY_TOPIC="$ntfy"
GP_MARKER_BUDGET=8
# Disk caps (always emitted so a target is never born unbounded). Per-repo size ceiling and a
# hard limit on how many repos the deep set may grow to under unattended cron. Tune per target.
GP_MAX_REPO_MB=200
GP_MAX_DEEP_REPOS=200
EOF
mkdir -p "$GP_DIR/repos" "$GP_DIR/state" "$GP_DIR/alerts"
ledger_init

# ---- 5) rank the candidate markers by rarity --------------------------------------------
say "[setup] ranking $ncand candidate markers by rarity (this calls code-search, ~7s each)..."
bash "$LIBDIR/rank-markers.sh" >/dev/null 2>&1 || say "[setup] ranking skipped/failed (raw catalog kept)"

# ---- 6) setup report --------------------------------------------------------------------
{
  echo "# ghprowl setup report — $handle  ($(ts))"
  echo; echo "## Fit verdict"; echo "  $fit"; [[ -n "$orgnotes" ]] && printf "%b" "$orgnotes"
  echo; echo "## Derived config"
  echo "  brands/issuers : $brands"
  echo "  domains        : $domains"
  echo "  github orgs    : ${orgs:-<none resolved>}"
  echo "  name patterns  : $namepat"
  echo; echo "## Candidate markers (rarest first — PRUNE the high-count noise before go-live)"
  if [[ -f "$MARKERS_RANKED" ]]; then
    awk -F'\t' 'NR>1{printf "  %-7s %-40s %s\n",$1,$2,$3}' "$MARKERS_RANKED"
  else grep -v '^#' "$MARKERS" | awk -F'\t' '{printf "  %-40s %s\n",$1,$2}'; fi
  echo; echo "## Next steps"
  echo "  1. Review/prune $GP_DIR/markers.tsv (drop high global-count rows = noise)."
  echo "  2. Prune GENERIC words from GP_SWEEP_KEYWORDS in config.env (e.g. segment/stream/pay)"
  echo "     then rebuild GP_NAME_PATTERNS from the kept words — this is the #1 anti-noise step."
  echo "  3. Sanity-check $GP_DIR/config.env (esp. GP_GH_ORGS — add any the brand probe missed, set GP_NTFY_TOPIC)."
  echo "  4. ghprowl discover $handle   (then: sweep / watch; wire cron)."
} > "$RPT"

echo; echo "=== ghprowl setup: $handle ==="; echo "FIT: $fit"
echo "orgs=[$orgs] domains=[$domains] brands=[$brands]  candidates=$ncand"
echo "draft config: $GP_DIR/config.env"
echo "markers:      $GP_DIR/markers.tsv  (ranked: markers-ranked.tsv)"
echo "full report:  $RPT"
echo "REVIEW the markers + config, then: ghprowl discover $handle"
