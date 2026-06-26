"""Tests for the password strength checker."""
from app.checkers import password as pw_mod


def test_empty_password_is_dangerous():
    r = pw_mod.analyze("")
    assert r["verdict"] == "dangerous"
    assert r["level"] == "very-weak"
    assert r["score"] == 0


def test_known_weak_password_flagged():
    r = pw_mod.analyze("123456")
    codes = [f["code"] for f in r["findings"]]
    assert "weak-list" in codes
    assert r["level"] in ("very-weak", "weak")


def test_strong_password_scores_high():
    r = pw_mod.analyze("Tr0ub4dor&3-9xKz!pV2m")
    assert r["entropy_bits"] >= 50
    assert r["verdict"] in ("safe", "suspicious")
    assert r["level"] in ("good", "strong", "excellent")


def test_short_password_flagged():
    r = pw_mod.analyze("Ab1!", {"min_length": 12})
    codes = [f["code"] for f in r["findings"]]
    assert "short" in codes


def test_keyboard_walk_detected():
    r = pw_mod.analyze("qwerty12345")
    codes = [f["code"] for f in r["findings"]]
    assert "keyboard-walk" in codes


def test_sequential_run_detected():
    r = pw_mod.analyze("abcdefgh1234")
    codes = [f["code"] for f in r["findings"]]
    assert "sequential" in codes


def test_repeat_detected():
    r = pw_mod.analyze("aaaaaaAAAAAA1!")
    codes = [f["code"] for f in r["findings"]]
    assert "repeat" in codes


def test_user_input_hit_detected():
    r = pw_mod.analyze("Alice1985!@#", {"user_inputs": ["Alice", "1985"]})
    codes = [f["code"] for f in r["findings"]]
    assert "user-input" in codes
    assert any("Alice" in f["message"] or "1985" in f["message"] for f in r["findings"])


def test_low_diversity_detected():
    r = pw_mod.analyze("allowercase")
    codes = [f["code"] for f in r["findings"]]
    assert "low-diversity" in codes


def test_entropy_increases_with_length():
    r1 = pw_mod.analyze("CorrectHorse!")
    r2 = pw_mod.analyze("CorrectHorseBatteryStaple!")
    assert r2["raw_entropy_bits"] > r1["raw_entropy_bits"]


def test_passphrase_scores_better_than_complex_short():
    """A long passphrase should out-score a short complex one."""
    long_pp = pw_mod.analyze("correct horse battery staple fox wand")
    short_complex = pw_mod.analyze("Ab1!@#")
    assert long_pp["entropy_bits"] > short_complex["entropy_bits"]


def test_suggestions_present():
    r = pw_mod.analyze("123")
    assert len(r["suggestions"]) >= 1


def test_score_within_0_100():
    for pw in ["", "a", "123456", "StrongP@ssw0rd!2026", "x" * 200]:
        r = pw_mod.analyze(pw)
        assert 0 <= r["score"] <= 100
