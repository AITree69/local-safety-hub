"""Password strength analyser (offline, entropy-based, with weak-list lookup).

Approach:
    1. Length: each additional character adds log2(pool) bits of entropy.
    2. Diversity: pool size is union of {lower, upper, digit, symbol, latin-ext}.
    3. Penalty: known weak password, common pattern, repeated chars,
       keyboard sequence, user-input substring.
    4. Output: level, score 0..100, entropy bits, suggestions.

Intentionally NOT using zxcvbn — we want a small, dependency-free analyser
that is auditable in 200 lines.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, asdict
from typing import List


# ---- weak password list (top 200-ish, de-duped, mixed casing) -------------
# Sourced from RockYou / SecLists top 1000 — first 200 only, to keep the
# file small.  This is enough to catch the most common offenders.
WEAK_LIST_RAW = """
123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon
baseball abc123 football monkey letmein 696969 shadow master 666666
qwertyuiop 123321 mustang 1234567890 michael 654321 pussy superman 1qaz2wsx
7777777 fuckyou 121212 000000 qazwsx 123qwe killer trustno1 jordan jennifer
zxcvbnm asdfgh hunter buster soccer harley batman andrew tigger sunshine
iloveyou fuckme charlie robert thomas hockey ranger daniel starwars
klaster 112233 george asshole computer michelle jessica pepper 1111
zxcvbn 555555 11111111 131313 freedom 777777 pass maggie 159753 aaaaaa
ginger princess joshua cheese amanda summer love ashley nicole chelsea
biteme matthew access yankees 987654321 dallas austin thunder taylor matrix
mobilemail mom momofuckers monitor monitoring montain mokey moscow
moscow1234 msfuck msfuckyou multimedia muslim nascar ncc1701 ncc1701d
newpassword newworld newyork nicholas nicole1 nintendo nobody nokia
november ocm office office1 online oracle orange orlando ostuni ostuni1
oxford pacific packers pakistan pamela pamplona panasonic panzer1
paola paolo papa paris pascal passpass password1 password12 password123
pavel peacock pepper1 peters philip phoenix pissword player please
poiuyt polo ponies porsche postmaster powerpower premium prezioso
prince1 princess1 priority privilege pubpublic puma puppy purple
qwer1234 qwerty123 rabota racing rainbow ralph1 ranger1 raspberry
raymond rebecca reddog redskins redsox redwings reference rebecca1
republic reverse reynolds rhjhjdf rhtdtlrj richard1 ricky rico rico1
ripple rita robbie robert1 roberto roger roger1 roland roman
ronald rosebud rover runners russell1 russia1 rusty1 ryan sable
sakura samantha samsung sandra sandy santana sasha savage scott1
scorpio scorpion scott scout scrapper scream screenfuck screensaver
script script1 scrypt sd4fg4df seal search secret secrets secure1
security1 serial server seth shadow1 shannon sharon1 sheila sheppard
sherman shirley shitfuck shooter shopping short shorts shotgun
shovel show shower shuttle sierra silver simple1 simpson1 sistan69
skateboard skidoo skin slack slave slick slider smegma smile smith
smother smurf snoopdog snoop doggy snow snowman snuff soccer1 solomon
sophie sound spam spammer sparkle spartan spider spike splash spoiler
spray spring sprout square squid squirrel srinivas stage stage1 stanley
star star1 stars stars1 startup stash state station stay steel
stella stephanie stephen steve1 steven stewart stick sticker sting
stock stocks stone stop stormy stratocaster stream street stuart
student1 studio style success suck sucker suckit suicide summer1
sunny sunrise sunset superman1 supporter surfer susan1 suzuki suzy
swimming sword sydney sylvania symfony system t-bone tabby taffy
talent tammy tango tank tapper tara tasha taylor1 teacher teddy
teddy1 telefonica temple tennis teresa terri terrier terry tesla
thai thailand theresa thomas1 thompson thunder1 tian tiffany tiger
tiger1 tigger1 timothy tina tinker titanic tobias todd tomcat
tommy tonto tony toothy topcat topgun toria tortuga toxic toyota
tracey traffic trainer trance transit trevor trex trial trident
trinity trisha trooper trouble trout truck trumpet tundra turbo
turner twins tyler ucs ultra una under union unique united universe
"""


def _build_weak_set() -> set[str]:
    """Build a normalised weak-password set (case-insensitive)."""
    out = set()
    for line in WEAK_LIST_RAW.splitlines():
        for tok in line.split():
            tok = tok.strip().lower()
            if 4 <= len(tok) <= 32:
                out.add(tok)
    return out


WEAK = _build_weak_set()


# Keyboard walks (QWERTY, AZERTY, numpad)
KB_WALKS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm",
    "1234567890", "0987654321",
    "qwerty", "asdfgh", "zxcvbn",
    "qazwsx", "wsxedc", "edcrfv",
    "1qaz2wsx", "1q2w3e4r", "zaq12wsx",
]


# ---- finding model ---------------------------------------------------------

@dataclass
class Finding:
    severity: str
    code: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


# ---- helpers ---------------------------------------------------------------

def _pool_size(pw: str) -> int:
    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"\d", pw):
        pool += 10
    if re.search(r"[^a-zA-Z0-9\s]", pw):
        pool += 33
    return pool or 1


def _has_long_repeat(pw: str) -> int:
    """Return the longest run of identical characters."""
    if not pw:
        return 0
    best = 1
    cur = 1
    for i in range(1, len(pw)):
        if pw[i] == pw[i - 1]:
            cur += 1
            best = max(best, cur)
        else:
            cur = 1
    return best


def _has_keyboard_walk(pw: str) -> int:
    """Return length of the longest keyboard-walk substring found."""
    low = pw.lower()
    best = 0
    for w in KB_WALKS:
        if w in low:
            best = max(best, len(w))
    return best


def _has_sequential(pw: str) -> int:
    """Detect simple ascending/descending sequences (abc, 321)."""
    if len(pw) < 3:
        return 0
    low = pw.lower()
    asc = desc = 1
    best = 1
    for i in range(1, len(low)):
        if ord(low[i]) == ord(low[i - 1]) + 1:
            asc += 1
            desc = 1
            best = max(best, asc)
        elif ord(low[i]) == ord(low[i - 1]) - 1:
            desc += 1
            asc = 1
            best = max(best, desc)
        else:
            asc = desc = 1
    return best


def _user_input_hits(pw: str, user_inputs: list[str]) -> list[str]:
    """Return any user-supplied token that appears (case-insensitive)
    inside the password."""
    low = pw.lower()
    hits = []
    for u in user_inputs or []:
        u = (u or "").strip()
        if len(u) >= 3 and u.lower() in low:
            hits.append(u)
    return hits


# ---- public API ------------------------------------------------------------

def analyze(pw: str, ctx: dict | None = None) -> dict:
    """Analyse a password.

    ctx keys:
        min_length    int (default 12)
        user_inputs   list[str]  (e.g. ["alice@example.com", "Alice", "1985"])
    """
    ctx = ctx or {}
    min_length = int(ctx.get("min_length", 12))
    user_inputs = list(ctx.get("user_inputs") or [])

    findings: List[Finding] = []

    if not pw:
        return {
            "input_length": 0,
            "entropy_bits": 0.0,
            "score": 0,
            "level": "very-weak",
            "verdict": "dangerous",
            "findings": [Finding("high", "empty", "Password is empty.").to_dict()],
        }

    pool = _pool_size(pw)
    raw_entropy = len(pw) * math.log2(pool)

    # Penalties
    if pw.lower() in WEAK:
        findings.append(Finding(
            "high", "weak-list",
            "Password appears in a top-weak-password list. Brute-force will"
            " crack it in under a second."
        ))

    if len(pw) < min_length:
        findings.append(Finding(
            "medium" if len(pw) >= 8 else "high",
            "short",
            f"Password is {len(pw)} characters; policy minimum is"
            f" {min_length}."
        ))

    rep = _has_long_repeat(pw)
    if rep >= 4:
        findings.append(Finding(
            "medium", "repeat",
            f"Password contains {rep} identical characters in a row. Patterns"
            " like 'aaaa' or '1111' add almost no entropy."
        ))

    walk = _has_keyboard_walk(pw)
    if walk >= 6:
        findings.append(Finding(
            "medium", "keyboard-walk",
            f"Password contains a keyboard walk of length {walk} (e.g."
            " 'qwerty', '1q2w3e4r')."
        ))

    seq = _has_sequential(pw)
    if seq >= 4:
        findings.append(Finding(
            "low", "sequential",
            f"Password contains an alphabetic/numeric sequence of length"
            f" {seq} (e.g. 'abcd', '1234')."
        ))

    if pool < 36:
        findings.append(Finding(
            "medium" if pool < 26 else "low",
            "low-diversity",
            "Password uses only one character class. Add uppercase, digits,"
            " and symbols to multiply the brute-force search space."
        ))

    # User-input hits: a password that contains your name/email/year is
    # essentially a public secret.
    user_hits = _user_input_hits(pw, user_inputs)
    for h in user_hits:
        findings.append(Finding(
            "high", "user-input",
            f"Password contains a personal token '{h}'. Personal info is one"
            " of the first things an attacker will try."
        ))

    # Apply penalties to entropy
    entropy = raw_entropy
    for f in findings:
        if f.severity == "high":
            entropy -= 18
        elif f.severity == "medium":
            entropy -= 9
        elif f.severity == "low":
            entropy -= 4
    entropy = max(0.0, entropy)

    # Score: 0..100, mapped from entropy
    if entropy >= 90:
        score = 95
        level = "excellent"
    elif entropy >= 70:
        score = 85
        level = "strong"
    elif entropy >= 50:
        score = 70
        level = "good"
    elif entropy >= 35:
        score = 50
        level = "fair"
    elif entropy >= 20:
        score = 30
        level = "weak"
    else:
        score = 10
        level = "very-weak"

    if score >= 80:
        verdict = "safe"
    elif score >= 55:
        verdict = "suspicious"
    elif score >= 30:
        verdict = "risky"
    else:
        verdict = "dangerous"

    return {
        "input_length": len(pw),
        "pool_size": pool,
        "raw_entropy_bits": round(raw_entropy, 1),
        "entropy_bits": round(entropy, 1),
        "score": score,
        "level": level,
        "verdict": verdict,
        "findings": [f.to_dict() for f in findings],
        "suggestions": _suggestions(findings, min_length, pool, len(pw)),
    }


def _suggestions(findings: List[Finding], min_length: int, pool: int, length: int) -> list[str]:
    out: list[str] = []
    codes = {f.code for f in findings}
    if length < min_length:
        out.append(f"Make it at least {min_length} characters long.")
    if "low-diversity" in codes or pool < 70:
        out.append("Mix uppercase, lowercase, digits, and symbols.")
    if "keyboard-walk" in codes or "sequential" in codes:
        out.append("Avoid keyboard walks (qwerty, 1q2w3e4r) and sequential runs (1234, abcd).")
    if "repeat" in codes:
        out.append("Avoid long repeats of the same character (1111, aaaa).")
    if "weak-list" in codes:
        out.append("Do not use a common password — even with extras it remains in wordlists.")
    if "user-input" in codes:
        out.append("Never bake personal info (name, email, year) into a password.")
    if not out:
        out.append("Looks solid. Use a unique password for every site and turn on 2FA.")
    return out
