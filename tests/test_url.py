"""Tests for the URL safety checker."""
from app.checkers import url as url_mod


def test_safe_https_url_scores_high():
    r = url_mod.analyze("https://www.google.com/search?q=python")
    assert r["scheme"] == "https"
    assert r["host"] == "www.google.com"
    assert r["score"] >= 85
    assert r["verdict"] == "safe"


def test_http_only_is_high_risk():
    r = url_mod.analyze("http://example.com/login")
    codes = [f["code"] for f in r["findings"]]
    assert "http-only" in codes
    assert r["verdict"] in ("risky", "dangerous", "suspicious")


def test_ip_host_is_flagged():
    r = url_mod.analyze("http://192.168.1.1/admin")
    codes = [f["code"] for f in r["findings"]]
    assert "ip-host" in codes


def test_typosquatting_brand_detected():
    r = url_mod.analyze("https://www.paypa1.com/login")
    codes = [f["code"] for f in r["findings"]]
    assert "brand-typosquat" in codes or "digit-substitution" in codes
    # Should not be "safe" — at minimum suspicious
    assert r["verdict"] in ("suspicious", "risky", "dangerous")


def test_punycode_host_is_high_risk():
    # xn-- forms encode Cyrillic / other non-ASCII letters
    r = url_mod.analyze("https://xn--80ak6aa92e.com/login")
    codes = [f["code"] for f in r["findings"]]
    assert "punycode" in codes


def test_url_shortener_detected():
    r = url_mod.analyze("https://bit.ly/3xPhish")
    codes = [f["code"] for f in r["findings"]]
    assert "shortener" in codes


def test_suspicious_tld_detected():
    r = url_mod.analyze("https://login-verify.tk/")
    codes = [f["code"] for f in r["findings"]]
    assert "suspicious-tld" in codes


def test_userinfo_in_url_flagged():
    r = url_mod.analyze("https://paypal.com@evil.tk/login")
    codes = [f["code"] for f in r["findings"]]
    assert "userinfo" in codes


def test_credential_in_url_flagged():
    r = url_mod.analyze("https://user:pass@example.com/")
    codes = [f["code"] for f in r["findings"]]
    assert "credential-in-url" in codes


def test_open_redirect_key_flagged():
    r = url_mod.analyze("https://example.com/redirect?url=http://evil.com")
    codes = [f["code"] for f in r["findings"]]
    assert "open-redirect-key" in codes


def test_empty_url_dangerous():
    r = url_mod.analyze("")
    assert r["verdict"] == "dangerous"
    assert r["score"] == 0


def test_url_without_scheme_gets_info():
    r = url_mod.analyze("example.com/path")
    codes = [f["code"] for f in r["findings"]]
    assert "no-scheme" in codes


def test_javascript_scheme_high_risk():
    r = url_mod.analyze("javascript:alert(1)")
    codes = [f["code"] for f in r["findings"]]
    assert any(c.startswith("scheme-") for c in codes)


def test_phishing_url_low_score():
    """Realistic phishing URL should score very low."""
    r = url_mod.analyze(
        "http://paypal-secure-login-verify.tk/account/reset?redirect=http://evil.cn"
    )
    assert r["score"] < 60
    assert r["verdict"] in ("suspicious", "risky", "dangerous")
    # Multiple red flags expected
    codes = [f["code"] for f in r["findings"]]
    assert "http-only" in codes
    assert "suspicious-tld" in codes
