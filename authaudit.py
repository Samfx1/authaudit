#!/usr/bin/env python3
"""
authaudit v1.0 — authentication defense validator
─────────────────────────────────────────────────
Online: rate limit, account lockout, username enumeration,
        cookie flags, MFA hints, CAPTCHA detection.
Offline: hash type detection + tiered hashcat cracking with
         per-tier reporting and time-to-crack evidence.

Defensive. For authorized security testing and incident response only.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import httpx

try:
    from rich.console import Console
    from rich.table import Table
    RICH = True
    console = Console()
except ImportError:
    RICH = False
    console = None


VERSION = "1.0"

BANNER = r"""
  █████╗ ██╗   ██╗████████╗██╗  ██╗ █████╗ ██╗   ██╗██████╗ ██╗████████╗
 ██╔══██╗██║   ██║╚══██╔══╝██║  ██║██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
 ███████║██║   ██║   ██║   ███████║███████║██║   ██║██║  ██║██║   ██║
 ██╔══██║██║   ██║   ██║   ██╔══██║██╔══██║██║   ██║██║  ██║██║   ██║
 ██║  ██║╚██████╔╝   ██║   ██║  ██║██║  ██║╚██████╔╝██████╔╝██║   ██║
 ╚═╝  ╚═╝ ╚═════╝    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝
"""

DESCRIPTION = f"""
  CYTRIX  //  AUTHAUDIT  v{VERSION}
  ─────────────────────────────────────────────────────────────
  Authentication defense validator.

  Online:  rate limit · lockout · enumeration · cookies · MFA hints
  Offline: hash type detect · tiered hashcat cracking · time-to-crack

  For authorized testing and incident response only.
"""

CSRF_FIELD_CANDIDATES = [
    "csrf", "csrf_token", "csrfmiddlewaretoken", "_csrf", "_token",
    "authenticity_token", "token", "__RequestVerificationToken",
]

MFA_KEYWORDS = [
    "mfa", "2fa", "two-factor", "two factor", "totp", "authenticator",
    "verification code", "verify code", "2-step", "one-time",
    "security code", "google authenticator", "authy", "duo",
]

CAPTCHA_KEYWORDS = [
    "captcha", "recaptcha", "hcaptcha", "g-recaptcha", "h-captcha",
    "cf-turnstile", "turnstile", "challenge-platform",
]

LOCKOUT_KEYWORDS = [
    "locked", "lockout", "too many", "try again later", "account is locked",
    "temporarily blocked", "exceeded", "suspended", "attempts exceeded",
    "quota exceeded", "rate limit",
]

HASHCAT_MODES = {
    "md5": 0, "md5crypt": 500, "sha1": 100, "ntlm": 1000,
    "sha256": 1400, "sha512": 1700, "sha512crypt": 1800,
    "bcrypt": 3200, "sha256crypt": 7400,
}


# ── Data models ──────────────────────────────────────────────────────────────
@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    recommendation: str = ""
    category: str = ""


@dataclass
class AuthResult:
    target: str
    mode: str
    version: str = VERSION
    started: str = ""
    finished: str = ""
    findings: list = field(default_factory=list)
    cookies: dict = field(default_factory=dict)
    rate_limit: dict = field(default_factory=dict)
    enumeration: dict = field(default_factory=dict)
    lockout: dict = field(default_factory=dict)
    mfa: dict = field(default_factory=dict)
    captcha: dict = field(default_factory=dict)
    cracked: list = field(default_factory=list)
    uncracked: list = field(default_factory=list)
    total_hashes: int = 0
    hash_type: str = ""

    def add(self, severity: str, title: str, detail: str,
            rec: str = "", cat: str = "") -> None:
        self.findings.append(Finding(severity, title, detail, rec, cat))


# ── Login target ─────────────────────────────────────────────────────────────
class LoginTarget:
    def __init__(self, url: str, user_field: str = "username",
                 pass_field: str = "password", content_type: str = "form",
                 csrf_field: Optional[str] = None,
                 success_status: Optional[int] = None,
                 success_body_pattern: Optional[str] = None,
                 failure_body_pattern: Optional[str] = None):
        self.url = url
        self.user_field = user_field
        self.pass_field = pass_field
        self.content_type = content_type
        self.csrf_field = csrf_field
        self.success_status = success_status
        self.success_body_pattern = success_body_pattern
        self.failure_body_pattern = failure_body_pattern

    async def fetch_csrf(self, client: httpx.AsyncClient) -> Optional[tuple]:
        if not self.csrf_field:
            return None
        try:
            r = await client.get(self.url)
            html = r.text
            name = self.csrf_field
            m = re.search(
                rf'<input[^>]+name=["\']{re.escape(name)}["\'][^>]*value=["\']([^"\']+)["\']',
                html, re.I)
            if not m:
                m = re.search(
                    rf'<input[^>]+value=["\']([^"\']+)["\'][^>]*name=["\']{re.escape(name)}["\']',
                    html, re.I)
            if m:
                return name, m.group(1)
        except Exception:
            pass
        return None

    async def attempt(self, client: httpx.AsyncClient, user: str,
                      password: str, csrf: Optional[tuple] = None) -> httpx.Response:
        data = {self.user_field: user, self.pass_field: password}
        if csrf:
            data[csrf[0]] = csrf[1]
        if self.content_type == "json":
            return await client.post(self.url, json=data)
        return await client.post(self.url, data=data)


def detect_csrf_field(html: str) -> Optional[str]:
    for name in CSRF_FIELD_CANDIDATES:
        if re.search(rf'name=["\']{re.escape(name)}["\']', html, re.I):
            return name
    m = re.search(r'name=["\']([^"\']*csrf[^"\']*)["\']', html, re.I)
    if m:
        return m.group(1)
    return None


# ── Online tests ─────────────────────────────────────────────────────────────
async def get_baseline(client: httpx.AsyncClient, target: LoginTarget,
                       csrf: Optional[tuple]) -> dict:
    r = await target.attempt(client, "definitely_invalid_user_xyz_a1b2c3",
                             "wrongpass_wrongpass", csrf)
    return {
        "status": r.status_code,
        "length": len(r.text),
        "body_hash": hashlib.md5(r.text.encode("utf-8", "replace")).hexdigest(),
        "elapsed": 0.0,
        "headers": {k.lower(): v for k, v in r.headers.items()},
        "body": r.text[:4000],
        "response": r,
    }


def is_likely_success(r: httpx.Response, baseline: dict,
                      target: LoginTarget) -> bool:
    if target.success_status:
        return r.status_code == target.success_status
    if target.success_body_pattern:
        return re.search(target.success_body_pattern, r.text) is not None
    # Auto: any material deviation from baseline
    if r.status_code != baseline["status"]:
        return True
    body_hash = hashlib.md5(r.text.encode("utf-8", "replace")).hexdigest()
    if body_hash != baseline["body_hash"]:
        if abs(len(r.text) - baseline["length"]) > 100:
            return True
    return False


def detect_lockout_in_response(r: httpx.Response) -> Optional[str]:
    body = r.text.lower()
    for kw in LOCKOUT_KEYWORDS:
        if kw in body:
            return kw
    return None


async def test_cookie_flags(client: httpx.AsyncClient, target: LoginTarget,
                            result: AuthResult) -> None:
    print("  [*] Cookie flags test...")
    try:
        r = await client.get(target.url)
    except Exception as e:
        result.add("INFO", "Cookie test skipped", f"GET failed: {e}")
        return

    set_cookies = r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") else \
        [v for k, v in r.headers.items() if k.lower() == "set-cookie"]

    if not set_cookies:
        result.cookies = {"present": False}
        result.add("INFO", "No cookies set on login page",
                   "GET login page returned no Set-Cookie headers.")
        return

    cookies_info = {}
    for sc in set_cookies:
        parts = [p.strip() for p in sc.split(";")]
        if "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0]
        attrs = {p.lower().split("=", 1)[0]: (p.split("=", 1)[1] if "=" in p else True)
                 for p in parts[1:]}
        info = {
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite", None),
        }
        cookies_info[name] = info

        is_session_like = any(
            kw in name.lower()
            for kw in ("session", "sess", "auth", "token", "csrf", "jsessionid", "phpsessid")
        )
        severity = "MEDIUM" if is_session_like else "LOW"
        if not info["secure"]:
            result.add(severity,
                       f"Cookie '{name}' missing Secure flag",
                       f"Set-Cookie for '{name}' does not include 'Secure'.",
                       "Add Secure attribute so cookies only travel over HTTPS.",
                       cat="cookies")
        if not info["httponly"] and is_session_like:
            result.add(severity,
                       f"Session cookie '{name}' missing HttpOnly",
                       f"Set-Cookie for '{name}' does not include 'HttpOnly'.",
                       "Add HttpOnly to prevent JavaScript access to session cookies.",
                       cat="cookies")
        if info["samesite"] is None and is_session_like:
            result.add("LOW",
                       f"Session cookie '{name}' missing SameSite",
                       f"Set-Cookie for '{name}' does not set SameSite.",
                       "Set SameSite=Lax (or Strict) to reduce CSRF risk.",
                       cat="cookies")

    result.cookies = cookies_info
    if cookies_info:
        result.add("INFO", f"Cookie inventory: {len(cookies_info)} cookie(s)",
                   "See 'cookies' section for details.")


async def test_mfa_hints(client: httpx.AsyncClient, target: LoginTarget,
                         result: AuthResult) -> None:
    print("  [*] MFA hints...")
    hints = {"login_page_keywords": [], "endpoints_checked": [], "endpoints_live": []}
    try:
        r = await client.get(target.url)
        body_low = r.text.lower()
        for kw in MFA_KEYWORDS:
            if kw in body_low:
                hints["login_page_keywords"].append(kw)
    except Exception:
        pass

    base = target.url.rsplit("/", 1)[0] if "/" in target.url.split("://", 1)[1] else target.url
    endpoints = [f"{base}/2fa", f"{base}/mfa", f"{base}/auth/2fa",
                 f"{base}/auth/mfa", f"{base}/account/mfa"]
    for ep in endpoints:
        hints["endpoints_checked"].append(ep)
        try:
            r = await client.get(ep, follow_redirects=False)
            if r.status_code in (200, 401, 403):
                hints["endpoints_live"].append({"url": ep, "status": r.status_code})
        except Exception:
            pass

    result.mfa = hints
    if not hints["login_page_keywords"] and not hints["endpoints_live"]:
        result.add("MEDIUM", "No MFA indicators found",
                   "Login page contains no MFA keywords; common MFA endpoints "
                   "returned 404/unreachable.",
                   "Implement MFA (TOTP / WebAuthn). Password-only auth is "
                   "compromised by any credential leak.",
                   cat="mfa")
    elif hints["endpoints_live"]:
        result.add("INFO", "MFA endpoints present",
                   f"{len(hints['endpoints_live'])} MFA endpoint(s) reachable. "
                   "Verify enforcement via authenticated testing.",
                   cat="mfa")


async def test_enumeration(client: httpx.AsyncClient, target: LoginTarget,
                           valid_user: str, csrf: Optional[tuple],
                           result: AuthResult, samples: int = 8) -> None:
    print(f"  [*] Username enumeration (valid={valid_user}, samples={samples})...")
    if not valid_user:
        result.add("INFO", "Enumeration skipped", "No --valid-user supplied.")
        return

    invalid_user = "invalid_user_" + hashlib.md5(
        str(time.time()).encode()).hexdigest()[:8]

    valid_times, invalid_times = [], []
    valid_bodies, invalid_bodies = set(), set()
    valid_statuses, invalid_statuses = set(), set()

    for _ in range(samples):
        try:
            t0 = time.monotonic()
            r = await target.attempt(client, valid_user, "wrongpass_wrongpass", csrf)
            valid_times.append(time.monotonic() - t0)
            valid_statuses.add(r.status_code)
            valid_bodies.add(hashlib.md5(r.text.encode()).hexdigest())
        except Exception:
            pass
        await asyncio.sleep(0.05)

    for _ in range(samples):
        try:
            t0 = time.monotonic()
            r = await target.attempt(client, invalid_user, "wrongpass_wrongpass", csrf)
            invalid_times.append(time.monotonic() - t0)
            invalid_statuses.add(r.status_code)
            invalid_bodies.add(hashlib.md5(r.text.encode()).hexdigest())
        except Exception:
            pass
        await asyncio.sleep(0.05)

    if not valid_times or not invalid_times:
        result.add("INFO", "Enumeration test failed", "No responses received.")
        return

    valid_mean = statistics.mean(valid_times) * 1000
    invalid_mean = statistics.mean(invalid_times) * 1000
    delta_ms = abs(valid_mean - invalid_mean)

    signals = []
    confidence = "low"

    if valid_statuses != invalid_statuses:
        signals.append(f"status differs: valid={sorted(valid_statuses)} "
                       f"invalid={sorted(invalid_statuses)}")
        confidence = "high"

    if valid_bodies != invalid_bodies and len(valid_bodies) == len(invalid_bodies) == 1:
        signals.append("response body differs")
        confidence = "high"

    if delta_ms > 100:
        signals.append(f"timing differs by {delta_ms:.0f}ms")
        if confidence != "high":
            confidence = "medium"

    result.enumeration = {
        "tested": True,
        "valid_user": valid_user,
        "invalid_user": invalid_user,
        "valid_mean_ms": round(valid_mean, 1),
        "invalid_mean_ms": round(invalid_mean, 1),
        "delta_ms": round(delta_ms, 1),
        "valid_statuses": sorted(valid_statuses),
        "invalid_statuses": sorted(invalid_statuses),
        "body_differs": valid_bodies != invalid_bodies,
        "signals": signals,
        "confidence": confidence,
    }

    if signals:
        result.add(
            "HIGH" if confidence == "high" else "MEDIUM",
            f"Username enumeration ({confidence} confidence)",
            "; ".join(signals),
            "Use a single generic error message for all auth failures "
            "('Invalid credentials'). Equalize response time between "
            "valid and invalid users.",
            cat="enumeration")
    else:
        result.add("INFO", "No username enumeration detected",
                   f"Response times: valid={valid_mean:.0f}ms, "
                   f"invalid={invalid_mean:.0f}ms (delta {delta_ms:.0f}ms).")


async def test_rate_limit(client: httpx.AsyncClient, target: LoginTarget,
                          user: str, csrf: Optional[tuple],
                          result: AuthResult, attempts: int = 20,
                          delay: float = 0.1) -> None:
    print(f"  [*] Rate limit ({attempts} attempts, delay {delay}s)...")
    if not user:
        result.add("INFO", "Rate limit test skipped", "No --valid-user.")
        return

    timings = []
    statuses = []
    lockout_at = None
    first_429 = None
    first_captcha = None

    for i in range(attempts):
        try:
            t0 = time.monotonic()
            r = await target.attempt(client, user, "wrongpass_wrongpass", csrf)
            elapsed = time.monotonic() - t0
            timings.append(elapsed)
            statuses.append(r.status_code)

            if r.status_code == 429 and first_429 is None:
                first_429 = i + 1
            if detect_lockout_in_response(r) and lockout_at is None:
                lockout_at = i + 1
            if any(kw in r.text.lower() for kw in CAPTCHA_KEYWORDS) and first_captcha is None:
                first_captcha = i + 1
        except Exception as e:
            result.add("INFO", "Rate limit test interrupted",
                       f"At attempt {i+1}: {e}")
            break
        await asyncio.sleep(delay)

    if not timings:
        return

    baseline_ms = timings[0] * 1000
    last_ms = timings[-1] * 1000
    increasing = last_ms > baseline_ms * 2 and last_ms > baseline_ms + 500

    result.rate_limit = {
        "attempts_sent": len(timings),
        "first_attempt_ms": round(baseline_ms, 1),
        "last_attempt_ms": round(last_ms, 1),
        "first_429_at": first_429,
        "lockout_at_attempt": lockout_at,
        "captcha_at_attempt": first_captcha,
        "latency_increasing": increasing,
        "total_elapsed_s": round(sum(timings), 2),
        "all_statuses": sorted(set(statuses)),
    }

    protections = []
    if first_429: protections.append(f"HTTP 429 at attempt #{first_429}")
    if lockout_at: protections.append(f"lockout msg at attempt #{lockout_at}")
    if first_captcha: protections.append(f"CAPTCHA at attempt #{first_captcha}")
    if increasing: protections.append(f"latency {baseline_ms:.0f}ms → {last_ms:.0f}ms")

    if protections:
        result.add("INFO", "Rate limiting enforced",
                   "Protection detected: " + "; ".join(protections),
                   cat="rate_limit")
    else:
        result.add(
            "HIGH", "No rate limit detected",
            f"{attempts} failed login attempts completed in "
            f"{sum(timings):.1f}s with no throttling, no 429, no CAPTCHA. "
            f"Last attempt latency {last_ms:.0f}ms (first {baseline_ms:.0f}ms).",
            "Implement server-side rate limiting: per-IP and per-account. "
            "Exponential backoff after 5–10 failures, hard lockout after "
            "15–20. Return 429 with Retry-After.",
            cat="rate_limit")


async def test_lockout(client: httpx.AsyncClient, target: LoginTarget,
                       test_user: str, csrf: Optional[tuple],
                       result: AuthResult, attempts: int = 20) -> None:
    print(f"  [*] Account lockout (test_user={test_user}, {attempts} attempts)...")
    if not test_user:
        return

    print(f"      WARNING: account '{test_user}' will be locked out if lockout is active.")

    lockout_at = None
    lockout_msg = None
    for i in range(attempts):
        try:
            r = await target.attempt(client, test_user, f"wrongpass_{i}", csrf)
            msg = detect_lockout_in_response(r)
            if msg:
                lockout_at = i + 1
                lockout_msg = msg
                break
        except Exception as e:
            result.add("INFO", "Lockout test error", f"Attempt {i+1}: {e}")
            break
        await asyncio.sleep(0.05)

    result.lockout = {
        "tested": True,
        "test_user": test_user,
        "attempts_sent": attempts,
        "lockout_detected": lockout_at is not None,
        "lockout_at_attempt": lockout_at,
        "lockout_message": lockout_msg,
    }

    if lockout_at:
        result.add("INFO", f"Account lockout active (attempt #{lockout_at})",
                   f"Lockout triggered after {lockout_at} failed attempts. "
                   f"Message: '{lockout_msg}'.",
                   cat="lockout")
    else:
        result.add(
            "HIGH", "No account lockout detected",
            f"{attempts} failed login attempts on '{test_user}' did not "
            "trigger a lockout message. Brute-force protection relies solely "
            "on rate limiting (if any).",
            "Implement account lockout after N failures (typically 5–10). "
            "Balance with DoS risk — use progressive delays and CAPTCHA "
            "instead of hard lockout for high-value services.",
            cat="lockout")


# ── Offline cracking ─────────────────────────────────────────────────────────
def looks_like_hash(s: str) -> bool:
    if not s: return False
    if s.startswith(("$2a$", "$2b$", "$2y$", "$6$", "$5$", "$1$", "$argon")):
        return True
    return all(c in "0123456789abcdefABCDEF" for c in s) and len(s) in (32, 40, 64, 96, 128)


def parse_hash_file(path: str) -> list:
    entries = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                parts = line.split(":", 1)
                if looks_like_hash(parts[0]):
                    h, u = parts[0], parts[1]
                else:
                    u, h = parts[0], parts[1]
                entries.append((u.strip(), h.strip()))
            else:
                entries.append((None, line))
    return entries


def detect_hash_type(entries: list) -> tuple:
    if not entries:
        return "unknown", 0, 0
    sample = entries[0][1]
    if sample.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt", HASHCAT_MODES["bcrypt"], 100
    if sample.startswith("$6$"):
        return "sha512crypt", HASHCAT_MODES["sha512crypt"], 100
    if sample.startswith("$5$"):
        return "sha256crypt", HASHCAT_MODES["sha256crypt"], 100
    if sample.startswith("$1$"):
        return "md5crypt", HASHCAT_MODES["md5crypt"], 100
    if looks_like_hash(sample):
        n = len(sample)
        if n == 32: return "md5-or-ntlm", 0, 50  # ambiguous
        if n == 40: return "sha1", HASHCAT_MODES["sha1"], 90
        if n == 64: return "sha256", HASHCAT_MODES["sha256"], 90
        if n == 128: return "sha512", HASHCAT_MODES["sha512"], 90
    return "unknown", 0, 0


def hashcat_available() -> bool:
    return shutil.which("hashcat") is not None


def run_hashcat_tier(entries: list, mode: int, hashfile: str,
                     wordlist: Optional[str] = None,
                     rules: Optional[str] = None,
                     mask: Optional[str] = None,
                     runtime: int = 120) -> dict:
    """Run one hashcat tier; return {cracked: {hash: password}, elapsed_s, ...}."""
    pot = tempfile.mktemp(suffix=".pot")
    outf = tempfile.mktemp(suffix=".txt")

    cmd = ["hashcat", "-m", str(mode), hashfile,
           "-o", outf, "--potfile-path", pot,
           "--quiet", "--force", "--runtime", str(runtime)]

    if mask:
        cmd += ["-a", "3", mask]
    else:
        cmd += ["-a", "0", wordlist]
        if rules:
            cmd += ["-r", rules]

    t0 = time.monotonic()
    try:
        subprocess.run(cmd, capture_output=True, text=True,
                       timeout=runtime + 60)
    except subprocess.TimeoutExpired:
        pass
    elapsed = time.monotonic() - t0

    cracked = {}
    try:
        show = subprocess.run(
            ["hashcat", "--show", "-m", str(mode), hashfile,
             "--potfile-path", pot, "--quiet"],
            capture_output=True, text=True, timeout=30)
        for line in show.stdout.splitlines():
            if ":" in line:
                h, p = line.split(":", 1)
                cracked[h] = p
    except Exception:
        pass

    for f in (pot, outf):
        try:
            Path(f).unlink()
        except Exception:
            pass

    return {"cracked": cracked, "elapsed_s": round(elapsed, 1),
            "mode": mode}


async def run_offline(entries: list, result: AuthResult, args) -> None:
    if not hashcat_available():
        result.add(
            "HIGH", "hashcat not installed",
            "Offline cracking requires hashcat.",
            "Install: sudo apt install hashcat (Debian/Ubuntu) "
            "or brew install hashcat (macOS).")
        return

    result.total_hashes = len(entries)
    detected, mode, conf = detect_hash_type(entries)
    result.hash_type = detected
    print(f"  [*] Detected hash type: {detected} (mode {mode}, confidence {conf}%)")

    if detected == "md5-or-ntlm":
        print("  [!] Ambiguous: trying both MD5 and NTLM modes.")
        modes_to_try = [HASHCAT_MODES["md5"], HASHCAT_MODES["ntlm"]]
    elif detected == "unknown":
        if args.type and args.type.lower() in HASHCAT_MODES:
            modes_to_try = [HASHCAT_MODES[args.type.lower()]]
        else:
            result.add("HIGH", "Hash type not recognized",
                       "Could not detect hash type. Use --type md5|ntlm|bcrypt|...")
            return
    else:
        modes_to_try = [mode]

    # Write hashes to temp file
    with tempfile.NamedTemporaryFile("w", suffix=".hash", delete=False) as f:
        for _, h in entries:
            f.write(h + "\n")
        hashfile = f.name

    # Locate wordlist
    wordlist = args.wordlist
    if not wordlist:
        wl_path = Path(__file__).parent / "wordlists" / "common.txt"
        if wl_path.exists():
            wordlist = str(wl_path)
    if not wordlist or not Path(wordlist).exists():
        result.add("INFO", "No wordlist available",
                   "Pass --wordlist PATH (e.g. rockyou.txt). Skipping dict tiers.")
        wordlist = None

    rules = args.rules
    if not rules:
        for rp in ("/usr/share/hashcat/rules/best64.rule",
                   "/usr/local/share/hashcat/rules/best64.rule"):
            if Path(rp).exists():
                rules = rp; break

    # Tiered runs
    time_budget = args.time_budget
    remaining = time_budget

    tiers = []
    if wordlist:
        tiers.append({"name": "dict", "wordlist": wordlist,
                      "runtime": min(120, remaining // 3 or 60)})
        remaining -= tiers[-1]["runtime"]
    if wordlist and rules:
        tiers.append({"name": "dict+rules", "wordlist": wordlist,
                      "rules": rules, "runtime": min(300, remaining // 2 or 120)})
        remaining -= tiers[-1]["runtime"]
    tiers.append({"name": "mask", "mask": "?l?l?l?l?l?l?l?l",
                  "runtime": min(300, remaining or 120)})

    all_cracked = {}  # hash → (password, tier, elapsed)
    for mode in modes_to_try:
        for tier in tiers:
            print(f"  [*] Tier '{tier['name']}' (mode {mode}, "
                  f"runtime {tier['runtime']}s)...")
            r = run_hashcat_tier(
                entries, mode, hashfile,
                wordlist=tier.get("wordlist"),
                rules=tier.get("rules"),
                mask=tier.get("mask"),
                runtime=tier["runtime"])
            for h, p in r["cracked"].items():
                if h not in all_cracked:
                    all_cracked[h] = {
                        "password": p,
                        "tier": tier["name"],
                        "elapsed_s": r["elapsed_s"],
                    }

    # Build report
    for user, h in entries:
        if h in all_cracked:
            info = all_cracked[h]
            result.cracked.append({
                "username": user or "(unknown)",
                "hash": h[:20] + "…" if len(h) > 20 else h,
                "password": info["password"],
                "tier": info["tier"],
                "elapsed_s": info["elapsed_s"],
            })
        else:
            result.uncracked.append({
                "username": user or "(unknown)",
                "hash": h[:20] + "…" if len(h) > 20 else h,
            })

    # Findings
    by_tier = {}
    for c in result.cracked:
        by_tier.setdefault(c["tier"], []).append(c)

    if by_tier.get("dict"):
        result.add(
            "CRITICAL",
            f"{len(by_tier['dict'])} account(s) cracked by dictionary",
            f"Passwords cracked against the dictionary: "
            + ", ".join(f"{c['username']}='{c['password']}'"
                        for c in by_tier["dict"][:5])
            + ("…" if len(by_tier["dict"]) > 5 else ""),
            "Force password reset for these accounts immediately. "
            "Block dictionary passwords via a breached-password list "
            "(HIBP, Pwned Passwords).",
            cat="cracked")

    if by_tier.get("dict+rules"):
        result.add(
            "HIGH",
            f"{len(by_tier['dict+rules'])} account(s) cracked by dictionary+rules",
            "Passwords cracked with rule mutations (e.g. 'password' → "
            "'P@ssword1!').",
            "Enforce password policies that don't rely on predictable "
            "patterns. Add length (12+) and forbid common substitutions.",
            cat="cracked")

    if by_tier.get("mask"):
        result.add(
            "MEDIUM",
            f"{len(by_tier['mask'])} account(s) cracked by mask",
            "Passwords matched predictable masks (e.g. 8 lowercase letters).",
            "Require longer passwords (14+) and mix of character classes.",
            cat="cracked")

    if result.uncracked:
        pct = len(result.uncracked) / max(result.total_hashes, 1) * 100
        result.add(
            "INFO",
            f"{len(result.uncracked)} account(s) not cracked "
            f"({pct:.0f}%)",
            f"Uncracked within {time_budget}s budget. "
            f"This does NOT prove passwords are strong — only that they "
            f"survived {time_budget}s on this hardware.",
            "For residual risk, enforce MFA (eliminates password-only risk).")

    try:
        Path(hashfile).unlink()
    except Exception:
        pass


# ── Reporting ────────────────────────────────────────────────────────────────
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def print_report(result: AuthResult) -> None:
    if RICH and console:
        console.print("\n[bold cyan]" + "=" * 70 + "[/bold cyan]")
        console.print(f"[bold cyan] AUTHAUDIT REPORT — {result.target}[/bold cyan]")
        console.print("[bold cyan]" + "=" * 70 + "[/bold cyan]")
        console.print(f"  Mode:    {result.mode}")
        console.print(f"  Started: {result.started}")
        console.print(f"  Finished:{result.finished}")
        if result.mode == "offline":
            console.print(f"  Hashes:  {result.total_hashes} "
                          f"(type: {result.hash_type})")
            console.print(f"  Cracked: {len(result.cracked)}  "
                          f"Uncracked: {len(result.uncracked)}")
    else:
        print("\n" + "=" * 70)
        print(f" AUTHAUDIT REPORT — {result.target}")
        print("=" * 70)
        print(f"  Mode: {result.mode}  Started: {result.started}")

    findings = sorted(result.findings,
                      key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    if RICH and console:
        console.print("\n[bold]FINDINGS SUMMARY[/bold]")
        parts = []
        colors = {"CRITICAL": "red bold", "HIGH": "red",
                  "MEDIUM": "yellow", "LOW": "blue", "INFO": "grey50"}
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            parts.append(f"[{colors[sev]}]{sev}: {counts.get(sev, 0)}[/{colors[sev]}]")
        console.print("  " + "  ".join(parts))
    else:
        print("\nFINDINGS SUMMARY:",
              " ".join(f"{s}:{counts.get(s,0)}" for s in SEVERITY_ORDER))

    for f in findings:
        if f.severity == "INFO":
            continue
        if RICH and console:
            console.print(f"\n[bold]{f.severity}[/bold] · {f.title}")
            console.print(f"  {f.detail}")
            if f.recommendation:
                console.print(f"  [green]→ {f.recommendation}[/green]")
        else:
            print(f"\n[{f.severity}] {f.title}")
            print(f"  {f.detail}")
            if f.recommendation:
                print(f"  → {f.recommendation}")

    # Cracked table
    if result.cracked and RICH and console:
        console.print("\n[bold red]════ CRACKED ACCOUNTS ════[/bold red]")
        t = Table()
        t.add_column("Username", style="cyan")
        t.add_column("Password", style="red")
        t.add_column("Tier", style="yellow")
        t.add_column("Elapsed", style="grey")
        for c in result.cracked:
            t.add_row(c["username"], c["password"], c["tier"],
                      f"{c['elapsed_s']}s")
        console.print(t)

    info = [f for f in findings if f.severity == "INFO"]
    if info and not (RICH and console):
        print(f"\n(+ {len(info)} informational notes)")
    elif info and RICH and console:
        console.print(f"\n[grey50](+ {len(info)} informational notes)[/grey50]")


# ── Authorization ────────────────────────────────────────────────────────────
def confirm_authorization(target: str, assume_yes: bool) -> bool:
    print(f"\n  {chr(27)}[33m{chr(27)}[1mAUTHORIZATION CHECK{chr(27)}[0m"
          if sys.stdout.isatty() else "\n  AUTHORIZATION CHECK")
    print("  Online mode performs rate-limit / lockout / enumeration tests.")
    print("  These are DETECTABLE in target logs and may trip alerts.")
    print(f"  Target: {target}")
    if assume_yes:
        print("  (--yes supplied; proceeding)")
        return True
    try:
        ans = input("  Do you have authorization to test this target? [y/N]: ")
    except (EOFError, KeyboardInterrupt):
        print(); return False
    return ans.strip().lower() in ("y", "yes")


# ── Main ─────────────────────────────────────────────────────────────────────
async def run_online(args, result: AuthResult) -> None:
    print(f"[*] Online mode → {args.url}")
    target = LoginTarget(
        url=args.url,
        user_field=args.user_field,
        pass_field=args.pass_field,
        content_type=args.content_type,
        csrf_field=args.csrf_field,
        success_status=args.success_status,
        success_body_pattern=args.success_body_pattern,
    )

    async with httpx.AsyncClient(verify=False, timeout=args.timeout,
                                 follow_redirects=False) as client:
        # CSRF auto-detect
        csrf = None
        if args.csrf_field:
            csrf = await target.fetch_csrf(client)
        else:
            try:
                r = await client.get(args.url)
                detected = detect_csrf_field(r.text)
                if detected:
                    target.csrf_field = detected
                    csrf = await target.fetch_csrf(client)
                    if csrf:
                        print(f"  [*] CSRF field auto-detected: {detected}")
            except Exception:
                pass

        baseline = await get_baseline(client, target, csrf)
        print(f"  [*] Baseline: HTTP {baseline['status']}, "
              f"{baseline['length']} bytes")

        await test_cookie_flags(client, target, result)
        await test_mfa_hints(client, target, result)

        if args.valid_user:
            await test_enumeration(client, target, args.valid_user, csrf, result)
            await test_rate_limit(client, target, args.valid_user, csrf, result,
                                  attempts=args.rate_limit_attempts,
                                  delay=args.rate_limit_delay)

        if args.lockout_test_user:
            print("\n  ⚠ WARNING: lockout test will lock out "
                  f"'{args.lockout_test_user}' if lockout is active.")
            await test_lockout(client, target, args.lockout_test_user, csrf,
                               result, attempts=args.lockout_attempts)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="authaudit — authentication defense validator")
    sub = ap.add_subparsers(dest="mode", required=True)

    # ── online ──
    on = sub.add_parser("online", help="Test online auth defenses")
    on.add_argument("--url", required=True, help="Login URL")
    on.add_argument("--user-field", default="username")
    on.add_argument("--pass-field", default="password")
    on.add_argument("--content-type", choices=["form", "json"], default="form")
    on.add_argument("--csrf-field", help="CSRF field name (auto-detected if omitted)")
    on.add_argument("--success-status", type=int,
                    help="HTTP status that indicates success (auto if omitted)")
    on.add_argument("--success-body-pattern", help="Regex for success body")
    on.add_argument("--valid-user", help="A valid username for enum/rate tests")
    on.add_argument("--lockout-test-user",
                    help="DEDICATED TEST ACCOUNT for lockout testing "
                         "(will be locked if lockout is active)")
    on.add_argument("--rate-limit-attempts", type=int, default=20)
    on.add_argument("--rate-limit-delay", type=float, default=0.1,
                    help="Seconds between rate-limit test attempts")
    on.add_argument("--lockout-attempts", type=int, default=20)
    on.add_argument("--timeout", type=float, default=10.0)
    on.add_argument("--yes", action="store_true")
    on.add_argument("--json", help="Save JSON results")

    # ── offline ──
    off = sub.add_parser("offline", help="Tiered hash cracking")
    off.add_argument("--hashes", required=True,
                     help="Hash file: user:hash or hash-only, one per line")
    off.add_argument("--type",
                     choices=list(HASHCAT_MODES.keys()) + ["auto"],
                     default="auto")
    off.add_argument("--wordlist", help="Wordlist path (default: bundled common.txt)")
    off.add_argument("--rules", help="Hashcat rules path (e.g. best64.rule)")
    off.add_argument("--time-budget", type=int, default=600,
                     help="Total time budget across tiers (seconds)")
    off.add_argument("--yes", action="store_true")
    off.add_argument("--json", help="Save JSON results")

    args = ap.parse_args()

    # Banner
    if RICH and console:
        console.print(f"[bold red]{BANNER}[/bold red]")
        console.print(DESCRIPTION, style="cyan")
    else:
        print(BANNER); print(DESCRIPTION)

    # ── Dispatch ──
    if args.mode == "online":
        if not confirm_authorization(args.url, args.yes):
            print("Aborted.")
            return 1
        result = AuthResult(target=args.url, mode="online")
        result.started = datetime.now(timezone.utc).isoformat()
        asyncio.run(run_online(args, result))
        result.finished = datetime.now(timezone.utc).isoformat()
    else:
        if not Path(args.hashes).exists():
            print(f"ERROR: {args.hashes} not found", file=sys.stderr)
            return 2
        if not args.yes:
            try:
                ans = input(f"  Confirm you own this hash dump "
                            f"({args.hashes})? [y/N]: ")
            except (EOFError, KeyboardInterrupt):
                return 1
            if ans.strip().lower() not in ("y", "yes"):
                print("Aborted."); return 1
        result = AuthResult(target=args.hashes, mode="offline")
        result.started = datetime.now(timezone.utc).isoformat()
        entries = parse_hash_file(args.hashes)
        if not entries:
            print("ERROR: no hashes in file", file=sys.stderr); return 2
        print(f"[*] Loaded {len(entries)} hash entries from {args.hashes}")
        asyncio.run(run_offline(entries, result, args))
        result.finished = datetime.now(timezone.utc).isoformat()

    print_report(result)

    if args.json:
        with open(args.json, "w") as fh:
            json.dump(asdict(result), fh, indent=2, default=str)
        print(f"\n[+] JSON → {args.json}")

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted", file=sys.stderr)
        sys.exit(130)