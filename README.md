# authaudit

**CYTRIX** · Authentication defense validator — validates the authentication controls
(rate limit, lockout, enumeration, cookies, MFA) that sit on top of your applications,
and measures how crackable your password hashes are.

## Two modes

### `online` — validate auth defenses on your own login endpoint

| Test | What it measures | Severity if fails |
|---|---|---|
| **Rate limit** | Does N failed logins in <Ns trigger 429, latency, or block? | HIGH |
| **Account lockout** | Does N failures on a test account trigger lockout? | HIGH |
| **Username enumeration** | Does valid-user vs invalid-user response differ? | MEDIUM–HIGH |
| **Cookie flags** | Are login-page cookies Secure, HttpOnly, SameSite? | LOW–MEDIUM |
| **MFA hints** | Does the login page mention / link to MFA? | MEDIUM |

### `offline` — measure how crackable your password hashes are

| Tier | Method | Severity if cracked |
|---|---|---|
| 1 | Dictionary (top-200 common + wordlist) | **CRITICAL** |
| 2 | Dictionary + hashcat rules (`best64`) | **HIGH** |
| 3 | Mask attack (`?l?l?l?l?l?l?l?l`) | **MEDIUM** |

Auto-detects hash type (`bcrypt`, `md5`, `ntlm`, `sha1`, `sha256`, `sha512`,
`sha512crypt`, `sha256crypt`, `md5crypt`). Tiered, time-budgeted, reports
**which accounts cracked at which tier** with evidence (the password that cracked).

## Install

```bash
git clone https://github.com/<you>/authaudit.git
cd authaudit
pip install -r requirements.txt
chmod +x authaudit.sh
# For offline mode: install hashcat
sudo apt install hashcat    # Debian/Ubuntu
brew install hashcat        # macOS
```

## Usage — online

Only test systems you own or have **written permission** to test.

```bash
# Basic — passive checks + rate limit + enumeration
./authaudit.sh online \
    --url https://staging.example.com/login \
    --valid-user test@example.com \
    --yes

# With lockout test — requires a dedicated throwaway account
./authaudit.sh online \
    --url https://staging.example.com/login \
    --valid-user test@example.com \
    --lockout-test-user throwaway@example.com \
    --yes \
    --json report.json
```

### Custom login endpoint

```bash
./authaudit.sh online \
    --url https://api.example.com/auth/login \
    --content-type json \
    --user-field email \
    --pass-field password \
    --success-status 200 \
    --valid-user test@example.com \
    --yes
```

### CSRF-protected forms

Auto-detected. If it misses:

```bash
--csrf-field csrf_token
```

### What the tool will do to your target

- Sends GET to the login page (1 request)
- Probes MFA endpoints (`/2fa`, `/mfa`, etc.) — 5 requests
- Sends 8 valid + 8 invalid login attempts (enumeration)
- Sends 20 failed login attempts (rate limit)
- Sends 20 failed attempts on `--lockout-test-user` (lockout, opt-in)

**Total: ~60 requests over ~10s.** All in target logs. Warn your SOC first.

## Usage — offline

You **must** supply your own hash dump. Nothing downloads hashes.

### Hash file format

`username:hash` (or `hash` alone):

```
alice:$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewdVxT5p7EqJxQ5e
bob:$2b$12$xyZ...
carol:$2b$12$...
```

### Run

```bash
# Basic — auto-detect hash type
./authaudit.sh offline --hashes dump.txt --yes

# With rockyou.txt
./authaudit.sh offline \
    --hashes dump.txt \
    --wordlist /usr/share/wordlists/rockyou.txt \
    --rules /usr/share/hashcat/rules/best64.rule \
    --time-budget 1800 \
    --yes \
    --json report.json

# Explicit hash type
./authaudit.sh offline --hashes ntlm.txt --type ntlm --yes
```

### What it does

1. Detects hash type from format
2. Runs hashcat in tiers with **bounded time** (default 10 min total)
3. Reports cracked accounts with the password + tier + elapsed time
4. Reports uncracked accounts (with disclaimer: uncracked ≠ strong)

**Time budget:** `--time-budget 600` (default = 10 min) split across tiers.
Budget doesn't extend past what cracking can do — if tier 1 cracks everything,
tiers 2–3 skip.

## Example output

```
╔══════════════════════════════════════════════════════════════════╗
║ AUTHAUDIT REPORT — https://staging.example.com/login            ║
╚══════════════════════════════════════════════════════════════════╝

  Mode:    online
  Started: 2026-01-15T14:23:11+00:00

FINDINGS SUMMARY
  CRITICAL: 0  HIGH: 2  MEDIUM: 2  LOW: 1  INFO: 3

HIGH · No rate limit detected
  20 failed login attempts completed in 2.1s with no throttling.
  Last attempt latency 105ms (first 102ms).
  → Implement server-side rate limiting: per-IP and per-account.

HIGH · Username enumeration (medium confidence)
  timing differs by 180ms; response body differs
  → Use a single generic error message for all auth failures.

MEDIUM · Session cookie 'JSESSIONID' missing Secure flag
  Set-Cookie for 'JSESSIONID' does not include 'Secure'.
  → Add Secure attribute so cookies only travel over HTTPS.

MEDIUM · No MFA indicators found
  → Implement MFA (TOTP / WebAuthn).
```

## Limitations (honest)

- **Online tests require the login endpoint to be HTTP-driven.** JavaScript-rendered
  forms (SPA logins via `fetch()`) won't work — the tool doesn't run a headless
  browser. Use it on SSR/API logins.
- **CSRF auto-detection** handles ~90% of common frameworks (Django, Rails, Laravel,
  Express) but custom names need `--csrf-field`.
- **Rate limit test can trip WAF/IDS.** If your target has Cloudflare, Akamai, etc.,
  the tool may get 403'd partway through. That *is* a finding (rate limit works) but
  it may hide the deeper evidence.
- **Account lockout test will lock out the test account.** Use a throwaway,
  not a real user. Do not run this in production without a maintenance window.
- **Username enumeration timing requires a load-controlled environment.** Production
  targets have jitter. Sample more (increase `--samples` — default 8) or run
  multiple times.
- **Offline cracking depends on hashcat and wordlists.** Without a real wordlist
  (rockyou.txt, SecLists), tier 1 is thin.
- **Bcrypt is slow to crack.** A 5-min budget on bcrypt cracks ~300K candidates.
  That catches top-10K passwords but not much more. Realistically you need hours
  or a GPU.
- **"Uncracked" ≠ "strong".** A password that survives 10 min of hashcat could be
  cracked in 10 hours. MFA is the only defense against password-only compromise.
- **Not a zero-day finder.** Detects control failures, not novel vulnerabilities.

## Authorization

- Online: only against systems you own or have **written** permission to test.
- Offline: only against hash dumps you own.
- Running against third-party systems without authorization is illegal in most
  jurisdictions. You accept full responsibility for how you use this tool.

## Correlation with your other CYTRIX tools

```bash
# recon_scanner finds endpoints → paramhunt finds params → authaudit validates auth
python3 recon_scanner.py target.example.com --yes --json recon.json
./paramhunt.sh https://target.example.com --body-types all --json params.json
./authaudit.sh online \
    --url https://target.example.com/login \
    --valid-user test@example.com \
    --yes --json auth.json
```

## License

MIT