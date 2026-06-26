"""Email header analyser (offline, syntax + structural checks).

Given a raw email header (the `header` portion, not the body), this
module extracts:

  - From / Reply-To / Return-Path
  - SPF / DKIM / DMARC results from Authentication-Results
  - Display-name vs address alignment (for spoofing detection)
  - Received-chain hop count
  - Mismatches that look like BEC / phishing

We never look up DNS — this is purely local and safe to call from a
public form.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import List


# ---- finding model ---------------------------------------------------------

@dataclass
class Finding:
    severity: str
    code: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


# ---- field extraction ------------------------------------------------------

# Match "Display Name <addr@domain>" or just "addr@domain"
_ADDR_RE = re.compile(r'"?([^"<>\n]+?)"?\s*<([^>]+@[^>]+)>|<?([^<>\s,]+@[^<>\s,]+)>?')


def _grab(field_name: str, header: str) -> str | None:
    """Return the value of a header field (case-insensitive, multi-line aware)."""
    # Multi-line: continuation lines start with whitespace.
    folded = re.sub(r"\n[ \t]+", " ", header)
    # Match either: a terminating newline followed by another header / EOL,
    # or end of input without a trailing newline.
    m = re.search(
        rf"(?im)^{re.escape(field_name)}\s*:\s*(.*?)(?:\r?\n(?=[A-Z][\w\-]*\s*:|\Z))?$",
        folded,
    )
    if not m:
        return None
    return m.group(1).strip()


def _split_display_addr(value: str) -> tuple[str | None, str | None]:
    """Return (display_name, address) from a header value like
    '"Alice Wong" <alice@x.com>' or just 'alice@x.com'.
    """
    if not value:
        return None, None
    m = _ADDR_RE.search(value)
    if not m:
        return None, value.strip() or None
    display, addr_lt, addr_bare = m.group(1), m.group(2), m.group(3)
    return (display.strip() if display else None,
            (addr_lt or addr_bare or "").strip() or None)


def _extract_domain(addr: str | None) -> str | None:
    if not addr or "@" not in addr:
        return None
    return addr.rsplit("@", 1)[-1].strip(">").lower()


# ---- SPF / DKIM / DMARC parsing -------------------------------------------

def _parse_auth_results(header: str) -> dict:
    """Parse Authentication-Results into a dict of method -> verdict."""
    ar = _grab("Authentication-Results", header) or ""
    out: dict[str, list[str]] = {}
    for method in ("spf", "dkim", "dmarc", "bimi", "arc"):
        m = re.search(rf"(?i)\b{method}\s*=\s*([\w\.\-]+)", ar)
        if m:
            out.setdefault(method, []).append(m.group(1).lower())
    return out


# ---- public API ------------------------------------------------------------

def analyze(raw_header: str) -> dict:
    """Analyse a raw email header (RFC 5322). Returns verdict + findings."""
    findings: List[Finding] = []

    if not raw_header or not raw_header.strip():
        return {
            "score": 0,
            "verdict": "dangerous",
            "findings": [Finding("high", "empty", "Header is empty.").to_dict()],
            "parsed": {},
        }

    # --- From / Reply-To / Return-Path ---------------------------------
    from_value = _grab("From", raw_header) or ""
    from_display, from_addr = _split_display_addr(from_value)
    from_domain = _extract_domain(from_addr)

    reply_to_value = _grab("Reply-To", raw_header) or ""
    rt_display, rt_addr = _split_display_addr(reply_to_value)
    rt_domain = _extract_domain(rt_addr)

    return_path = _grab("Return-Path", raw_header) or ""
    _, rp_addr = _split_display_addr(return_path)
    rp_domain = _extract_domain(rp_addr)

    # --- Authentication-Results ----------------------------------------
    auth = _parse_auth_results(raw_header)

    # ---- Findings ---------------------------------------------------

    # 1. SPF / DKIM / DMARC results
    def _highest(method: str) -> str | None:
        results = auth.get(method) or []
        if not results:
            return None
        # Order: pass > softfail > neutral > none > fail
        order = ["pass", "softfail", "neutral", "none", "fail", "hardfail", "temperror", "permerror"]
        for verdict in order:
            if verdict in results:
                return verdict
        return results[0]

    spf = _highest("spf")
    dkim = _highest("dkim")
    dmarc = _highest("dmarc")

    if spf is None and dkim is None and dmarc is None:
        findings.append(Finding(
            "high", "no-auth-results",
            "No SPF / DKIM / DMARC verdicts present. The receiving MTA did not"
            " perform — or did not report — authentication."
        ))
    else:
        if spf == "fail":
            findings.append(Finding(
                "high", "spf-fail",
                "SPF check failed. The sending IP is not authorised by the"
                " From: domain's SPF record."
            ))
        if dkim == "fail":
            findings.append(Finding(
                "high", "dkim-fail",
                "DKIM signature failed verification. The message body or"
                " headers were altered in transit, or the signature is forged."
            ))
        if dmarc == "fail":
            findings.append(Finding(
                "high", "dmarc-fail",
                "DMARC alignment failed. The visible From: domain does not"
                " align with SPF or DKIM — strong phishing indicator."
            ))
        if spf == "softfail":
            findings.append(Finding(
                "medium", "spf-softfail",
                "SPF softfail: sending IP is not in the published allow-list."
            ))

    # 2. Reply-To != From domain
    if rt_domain and from_domain and rt_domain != from_domain:
        findings.append(Finding(
            "high", "replyto-mismatch",
            f"Reply-To is on domain '{rt_domain}' but From is on '{from_domain}'."
            " Classic BEC trick — replies go to a different server than the"
            " message claims to be from."
        ))

    # 3. Return-Path != From domain
    if rp_domain and from_domain and rp_domain != from_domain:
        findings.append(Finding(
            "medium", "returnpath-mismatch",
            f"Return-Path domain '{rp_domain}' differs from From domain"
            f" '{from_domain}'. Bounce messages will go somewhere else than"
            " the apparent sender."
        ))

    # 4. Display-name spoofing: display claims a known brand but the
    #    actual address is on a different domain.
    if from_display and from_domain:
        low_disp = from_display.lower()
        for brand in ("paypal", "apple", "google", "microsoft", "amazon",
                      "icbc", "alipay", "wechat", "tencent", "dhl",
                      "fedex", "usps", "ups", "stripe", "github"):
            if brand in low_disp and brand not in from_domain:
                findings.append(Finding(
                    "high", "display-spoof",
                    f"From: display name contains '{brand}' but the actual"
                    f" address is on '{from_domain}'. Almost certainly spoofed."
                ))
                break

    # 5. Address on a free-mail provider claiming to be corporate
    if from_domain in ("gmail.com", "yahoo.com", "outlook.com", "hotmail.com",
                       "qq.com", "163.com", "126.com", "sina.com"):
        # Only a soft signal; many legitimate users do this.
        if from_display and any(c.isupper() for c in from_display):
            findings.append(Finding(
                "low", "freemail-claimed-corp",
                f"From address uses a free webmail provider ('{from_domain}')."
                " Verify through an independent channel if this is supposed to"
                " be a corporate or government address."
            ))

    # 6. Hop count: long chains through many relays
    hops = re.findall(r"(?im)^Received:", raw_header)
    if len(hops) >= 7:
        findings.append(Finding(
            "low", "long-chain",
            f"Header contains {len(hops)} 'Received:' lines. Long chains"
            " are not by themselves malicious, but are common in spam and"
            " compromised-server relays."
        ))

    # 7. Subject is empty
    subj = _grab("Subject", raw_header) or ""
    if not subj.strip():
        findings.append(Finding(
            "low", "no-subject",
            "Subject is empty. Spammers often omit Subject to bypass filters."
        ))

    # 8. Multiple From: headers (clash)
    from_lines = re.findall(r"(?im)^From\s*:", raw_header)
    if len(from_lines) > 1:
        findings.append(Finding(
            "high", "duplicate-from",
            f"Header contains {len(from_lines)} 'From:' lines. A normal email"
            " has exactly one — multiple 'From:' is a strong spoofing signal."
        ))

    # ---- Score / verdict ----
    weights = {"low": 5, "medium": 12, "high": 22}
    penalty = sum(weights.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)

    if score >= 85:
        verdict = "safe"
    elif score >= 65:
        verdict = "suspicious"
    elif score >= 40:
        verdict = "risky"
    else:
        verdict = "dangerous"

    return {
        "score": score,
        "verdict": verdict,
        "findings": [f.to_dict() for f in findings],
        "parsed": {
            "from_display": from_display,
            "from_address": from_addr,
            "from_domain": from_domain,
            "reply_to": rt_addr,
            "reply_to_domain": rt_domain,
            "return_path": rp_addr,
            "return_path_domain": rp_domain,
            "subject": subj,
            "spf": spf,
            "dkim": dkim,
            "dmarc": dmarc,
            "hop_count": len(hops),
        },
    }
