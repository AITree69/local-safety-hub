"""URL safety checker (offline heuristic).

Looks at the *structure* of a URL — scheme, host, TLD, length, IDN,
shortener, credential, suspicious subdomains. We never make outbound
requests, so this is safe to call from a public form.

Each finding is one of:
    severity: ok | info | low | medium | high
    code:     machine-readable slug
    message:  human-readable explanation (Chinese)
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, asdict
from typing import List
from urllib.parse import urlparse


# ---- lookup tables ---------------------------------------------------------

# Common URL shorteners / link-wrappers. The list is curated, not exhaustive.
SHORTENERS = {
    "bit.ly", "goo.gl", "t.co", "tinyurl.com", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "short.io", "t.cn", "url.cn",
    "suo.im", "sina.lt", "fb.me", "youtu.be", "lnkd.in",
}

# TLDs that are statistically over-represented in phishing reports.
# (PhishTank / Spamhaus style, no claim to be exhaustive.)
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "loan", "work",
    "support", "rest", "country", "kim", "science", "tk", "ml",
    "ga", "cf", "gq", "buzz", "surf", "cyou", "monster",
}

# Brand names that attackers frequently typo-squat. We only flag, never block.
BRAND_KEYWORDS = {
    "paypal", "apple", "google", "microsoft", "amazon", "facebook",
    "instagram", "netflix", "binance", "coinbase", "stripe",
    "github", "office365", "outlook", "wellsfargo", "chase",
    "citibank", "dhl", "fedex", "ups", "usps", "icbc", "alipay",
    "wechat", "tencent", "taobao",
}


# ---- finding model ---------------------------------------------------------

@dataclass
class Finding:
    severity: str   # ok | info | low | medium | high
    code: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


# ---- helpers ---------------------------------------------------------------

_HOST_HAS_DIGIT_SUB = re.compile(r"[a-z]\d|\d[a-z]")
_IDN_PREFIX = "xn--"


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _levenshtein(a: str, b: str) -> int:
    """Tiny pure-Python Levenshtein for one-off comparisons."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            curr[j] = min(
                curr[j - 1] + 1,        # insert
                prev[j] + 1,            # delete
                prev[j - 1] + (ca != cb)  # substitute
            )
        prev = curr
    return prev[-1]


def _close_to_brand(host: str) -> str | None:
    """If a subdomain / host segment is within edit distance 2 of a brand
    keyword, return that keyword.  We only return one to avoid spam."""
    parts = re.split(r"[\.\-]", host.lower())
    best = None
    best_dist = 99
    for p in parts:
        for brand in BRAND_KEYWORDS:
            d = _levenshtein(p, brand)
            if 0 < d <= 2 and d < best_dist:
                best_dist = d
                best = brand
    return best


# ---- public API ------------------------------------------------------------

def analyze(raw: str) -> dict:
    """Return a verdict dict for a URL string.

    Output shape:
        {
          "input":   str,
          "scheme":  str,
          "host":    str,
          "score":   int 0..100,  higher = safer
          "verdict": str,         "safe" | "suspicious" | "risky" | "dangerous"
          "findings": [Finding]
        }
    """
    findings: List[Finding] = []

    raw = raw.strip()
    if not raw:
        return {
            "input": raw,
            "scheme": "",
            "host": "",
            "score": 0,
            "verdict": "dangerous",
            "findings": [Finding("high", "empty", "URL is empty").to_dict()],
        }

    # Auto-prepend scheme for parsing convenience, but flag if missing.
    # Only auto-add http:// when there's no recognised scheme prefix.
    known_executable = ("javascript:", "data:", "file:", "vbscript:", "about:")
    if any(raw.lower().startswith(p) for p in known_executable):
        had_scheme = True
        parsed_url = raw
    else:
        had_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", raw))
        parsed_url = raw if had_scheme else "http://" + raw
    try:
        p = urlparse(parsed_url)
    except ValueError:
        return {
            "input": raw,
            "scheme": "",
            "host": "",
            "score": 0,
            "verdict": "dangerous",
            "findings": [Finding("high", "parse-fail", "URL cannot be parsed").to_dict()],
        }

    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    path = p.path or ""
    query = p.query or ""
    userinfo = p.username or ""

    # 1. Scheme
    if not had_scheme:
        findings.append(Finding(
            "low", "no-scheme",
            "URL has no explicit scheme. Modern browsers will default to https,"
            " but a link with no scheme in plain text is suspicious."
        ))
    if scheme == "http":
        findings.append(Finding(
            "high", "http-only",
            "URL uses unencrypted HTTP. Any credentials or session cookies sent"
            " here can be intercepted on the network path."
        ))
    elif scheme in ("https", ""):
        # OK / not-applicable
        pass
    elif scheme in ("javascript", "data", "file", "vbscript"):
        findings.append(Finding(
            "high", f"scheme-{scheme}",
            f"Scheme '{scheme}://' can execute code in the browser. Verify the"
            f" source very carefully before clicking."
        ))

    # 2. Host shape
    if not host:
        findings.append(Finding("high", "no-host", "URL has no host part."))
    else:
        # 2a. IP address as host
        if _is_ip(host):
            findings.append(Finding(
                "high", "ip-host",
                "Host is a raw IP address. Legitimate services almost never"
                " expose a public URL by IP — this is a common phishing pattern."
            ))

        # 2b. IDN / punycode
        if _IDN_PREFIX in host:
            label = host.split(".")[0]
            findings.append(Finding(
                "high", "punycode",
                f"Host uses Punycode (e.g. '{label}'). This often hides an"
                " internationalised domain whose characters mimic a real brand"
                " (homoglyph attack)."
            ))

        # 2c. URL shortener
        bare = host.split(".")[-2:]  # last two labels
        short_host = ".".join(bare)
        if host in SHORTENERS or short_host in SHORTENERS:
            findings.append(Finding(
                "medium", "shortener",
                f"Host '{host}' is a known link shortener. The actual"
                " destination is hidden until you click — never trust a"
                " shortener with credentials or payment."
            ))

        # 2d. Suspicious TLD
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            findings.append(Finding(
                "medium", "suspicious-tld",
                f"Top-level domain '.{tld}' is over-represented in phishing"
                " reports. Treated as a soft signal, not a hard block."
            ))

        # 2e. Excessive subdomain depth
        labels = host.split(".")
        if len(labels) >= 5:
            findings.append(Finding(
                "low", "deep-subdomain",
                f"Host has {len(labels)} labels, e.g. '{labels[0]}.{labels[1]}...'"
                " Long subdomain chains are used to hide the real registered"
                " domain in the middle."
            ))

        # 2f. Brand-like word embedded in subdomain
        brand = _close_to_brand(host)
        if brand:
            findings.append(Finding(
                "high", "brand-typosquat",
                f"Host contains a label that looks like '{brand}' with"
                " small typos. Classic typosquatting technique — verify the"
                " registered domain carefully."
            ))

        # 2g. Digit-letter mix in any label (g00gle, paypa1)
        for label in labels:
            if _HOST_HAS_DIGIT_SUB.search(label):
                findings.append(Finding(
                    "medium", "digit-substitution",
                    f"Label '{label}' mixes digits and letters in suspicious"
                    " ways. Common in 'paypa1' / 'g00gle' style spoofs."
                ))
                break

        # 2h. Hyphen spam
        if host.count("-") >= 3:
            findings.append(Finding(
                "low", "hyphen-spam",
                f"Host contains {host.count('-')} hyphens. Phishers often"
                " pack brand names and keywords with hyphens (e.g."
                " paypal-secure-login-verify.com)."
            ))

    # 3. Path / query
    if "@" in parsed_url.split("://", 1)[-1].split("/", 1)[0]:
        # userinfo @ inside the authority (foo@bar.com/...)
        findings.append(Finding(
            "high", "userinfo",
            "URL contains '@' inside the authority part. Browsers treat"
            " everything before the '@' as userinfo and ignore it for the"
            " actual host — this is one of the oldest phishing tricks."
        ))

    if userinfo and scheme in ("http", "https"):
        findings.append(Finding(
            "high", "credential-in-url",
            "URL embeds a username (and possibly a password). Real sites"
            " never put credentials in the URL — capture them via a form."
        ))

    if len(path) > 200:
        findings.append(Finding(
            "low", "long-path",
            f"Path is {len(path)} chars. Very long paths can hide the real"
            " landing page or carry exploit payloads."
        ))

    if query and re.search(r"(?:^|[&;])(?:q|search|keyword|url|redirect|goto|next|return|continue)=", query, re.I):
        findings.append(Finding(
            "low", "open-redirect-key",
            "Query string contains a parameter that looks like an open-"
            " redirect target (e.g. ?url=, ?next=). The link may follow you"
            " to a malicious site after a benign-looking click."
        ))

    # 4. Score
    weights = {"ok": 0, "info": 0, "low": 5, "medium": 14, "high": 25}
    penalty = sum(weights.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)

    if score >= 85:
        verdict = "safe"
    elif score >= 60:
        verdict = "suspicious"
    elif score >= 35:
        verdict = "risky"
    else:
        verdict = "dangerous"

    return {
        "input": raw,
        "scheme": scheme,
        "host": host,
        "score": score,
        "verdict": verdict,
        "findings": [f.to_dict() for f in findings],
    }
