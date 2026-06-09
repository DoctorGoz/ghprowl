#!/usr/bin/env python3
# ghprowl gl-classify (generic) — post-filter gitleaks JSON into target-relevant alerts.
# Output: TAB-delimited  TAG \t ruleid \t commit \t file \t detail
#   LIVE          = target JWT with future exp   -> URGENT push
#   TARGET-EXPIRED= target JWT, expired           -> quiet on baseline
#   TARGET-SECRET = non-JWT target cred (custom rule hit)
#   INFO-SECRET   = generic high-value secret (aws/private-key) in a watched repo (log only)
# Target identity comes from $GP_ISSUER_SUBSTR (space-separated). Liveness is OFFLINE only.
import sys, os, json, re, base64, time, datetime

ISSUERS = [s.lower() for s in os.environ.get("GP_ISSUER_SUBSTR", "").split() if s]
try:
    findings = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
if not isinstance(findings, list):
    sys.exit(0)

now = time.time()
jwt_re = re.compile(r'eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}')
PLACEHOLD = ('<your', 'example', 'placeholder', 'xxxx', 'replace', 'dummy', 'changeme',
             'redacted', '...', 'your_', 'my_', 'sample', 'test-', 'fake')

def b64d(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())

def jwt_class(tok):
    try:
        p = json.loads(b64d(tok.split('.')[1]))
    except Exception:
        return None
    blob = json.dumps(p).lower()
    iss = str(p.get('iss', ''))
    if ISSUERS and not (any(i in iss.lower() for i in ISSUERS) or any(i in blob for i in ISSUERS)):
        return None
    if not ISSUERS:
        return None
    exp = p.get('exp')
    live = isinstance(exp, (int, float)) and exp > now
    try:
        expd = datetime.datetime.fromtimestamp(exp, datetime.timezone.utc).strftime('%Y-%m-%d') if exp else '?'
    except Exception:
        expd = '?'
    return ('LIVE' if live else 'TARGET-EXPIRED', f"iss={iss} exp={expd}")

GENERIC = ('aws-access-token', 'aws-secret-key', 'private-key', 'gcp-api-key',
           'github-pat', 'slack-access-token')
seen = set()
for f in findings:
    secret = (f.get('Secret') or ''); rule = (f.get('RuleID') or '')
    commit = (f.get('Commit') or '')[:12]; fpath = (f.get('File') or ''); match = (f.get('Match') or '')
    handled = False
    for tok in jwt_re.findall(secret + ' ' + match):
        c = jwt_class(tok)
        if not c: continue
        key = (commit, fpath, tok[:24])
        if key in seen: continue
        seen.add(key); tag, detail = c
        red = tok[:14] + '...' + tok[-6:]
        print(f"{tag}\t{rule}\t{commit}\t{fpath}\t{detail} token={red}"); handled = True
    if handled: continue
    low = secret.lower()
    if rule.startswith('ghprowl-') or rule.startswith('target-'):
        if any(p in low for p in PLACEHOLD): continue
        key = (commit, fpath, rule, secret[:10])
        if key in seen: continue
        seen.add(key)
        red = (secret[:6] + '...' + secret[-4:]) if len(secret) > 12 else f"len={len(secret)}"
        print(f"TARGET-SECRET\t{rule}\t{commit}\t{fpath}\tmatch={red}")
    elif rule in GENERIC:
        if any(p in low for p in PLACEHOLD): continue
        key = (commit, fpath, rule, secret[:10])
        if key in seen: continue
        seen.add(key)
        red = (secret[:4] + '...' + secret[-4:]) if len(secret) > 10 else f"len={len(secret)}"
        print(f"INFO-SECRET\t{rule}\t{commit}\t{fpath}\tmatch={red}")
