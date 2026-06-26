"""Tests for the email header analyser."""
from app.checkers import email_header as eh


GOOD_HEADER = """\
Delivered-To: alice@example.com
Received: from mx.example.com by mail.example.com with ESMTPS id A1B2C3
        for <alice@example.com>; Mon, 26 Jun 2026 10:00:00 +0800
Authentication-Results: mx.example.com;
        spf=pass smtp.mailfrom=alice@gmail.com;
        dkim=pass header.d=gmail.com;
        dmarc=pass header.from=gmail.com
From: Alice Wong <alice@gmail.com>
To: Bob <bob@example.com>
Subject: lunch tomorrow?
Return-Path: <alice@gmail.com>
Message-ID: <abc123@gmail.com>
Date: Mon, 26 Jun 2026 09:55:00 +0800
"""

PHISHY_HEADER = """\
Delivered-To: alice@example.com
Received: from unknown (HELO mail.phishing.tk) (203.0.113.5)
        by mx.example.com; Mon, 26 Jun 2026 10:00:00 +0800
Authentication-Results: mx.example.com;
        spf=fail smtp.mailfrom=service@paypa1.com;
        dkim=none;
        dmarc=fail
From: "PayPal Security" <service@paypa1.com>
To: alice@example.com
Reply-To: support@phishing.tk
Subject: URGENT: verify your account
Return-Path: <bounce@phishing.tk>
"""


def test_good_header_scores_high():
    r = eh.analyze(GOOD_HEADER)
    assert r["verdict"] in ("safe", "suspicious")
    assert r["score"] >= 70
    assert r["parsed"]["spf"] == "pass"
    assert r["parsed"]["dkim"] == "pass"
    assert r["parsed"]["dmarc"] == "pass"


def test_phishy_header_scores_low():
    r = eh.analyze(PHISHY_HEADER)
    assert r["score"] < 50
    assert r["verdict"] in ("risky", "dangerous")

    codes = [f["code"] for f in r["findings"]]
    # We expect a stack of red flags
    assert "spf-fail" in codes
    assert "dmarc-fail" in codes
    assert "replyto-mismatch" in codes
    assert "display-spoof" in codes
    assert "returnpath-mismatch" in codes


def test_replyto_mismatch_alone():
    r = eh.analyze(
        'From: "CEO" <ceo@example.com>\n'
        'Reply-To: finance@evil.tk\n'
    )
    codes = [f["code"] for f in r["findings"]]
    assert "replyto-mismatch" in codes


def test_display_spoof_brand():
    r = eh.analyze(
        'From: "PayPal Security" <service@paypa1.com>\n'
    )
    codes = [f["code"] for f in r["findings"]]
    assert "display-spoof" in codes


def test_no_auth_results_is_red_flag():
    r = eh.analyze('From: x@example.com\n')
    codes = [f["code"] for f in r["findings"]]
    assert "no-auth-results" in codes


def test_duplicate_from_high_risk():
    r = eh.analyze(
        'From: alice@a.com\n'
        'From: bob@b.com\n'
    )
    codes = [f["code"] for f in r["findings"]]
    assert "duplicate-from" in codes


def test_long_received_chain_flagged():
    chain = "\n".join([f"Received: from hop{i} by mx" for i in range(10)])
    r = eh.analyze("From: a@b.com\n" + chain)
    codes = [f["code"] for f in r["findings"]]
    assert "long-chain" in codes


def test_empty_header():
    r = eh.analyze("")
    assert r["verdict"] == "dangerous"
    assert r["score"] == 0


def test_parsed_fields_present():
    r = eh.analyze(GOOD_HEADER)
    p = r["parsed"]
    assert p["from_address"] == "alice@gmail.com"
    assert p["from_domain"] == "gmail.com"
    assert p["subject"] == "lunch tomorrow?"
