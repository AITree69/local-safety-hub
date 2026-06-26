"""Tests for the data layer — risk counts, structure, bilingual coverage."""
from app import AI_RISKS, INTERNET_RISKS


def test_internet_risks_count():
    assert len(INTERNET_RISKS) == 10


def test_ai_risks_count():
    assert len(AI_RISKS) == 10


def test_internet_ids_unique():
    ids = [r.id for r in INTERNET_RISKS]
    assert len(ids) == len(set(ids))


def test_ai_ids_unique():
    ids = [r.id for r in AI_RISKS]
    assert len(ids) == len(set(ids))


def test_internet_severities_valid():
    valid = {"info", "low", "medium", "high", "critical"}
    for r in INTERNET_RISKS:
        assert r.severity in valid, r.id
        assert r.category == "internet"
        # Bilingual content must be present
        assert r.title_zh and r.title_en
        assert r.summary_zh and r.summary_en
        assert r.details_zh and r.details_en
        assert r.example_zh and r.example_en


def test_ai_severities_valid():
    valid = {"info", "low", "medium", "high", "critical"}
    for r in AI_RISKS:
        assert r.severity in valid, r.id
        assert r.category == "ai"
        assert r.title_zh and r.title_en
        assert r.summary_zh and r.summary_en
        assert r.details_zh and r.details_en
        assert r.example_zh and r.example_en


def test_ai_risks_cover_owasp_top10():
    """We expect all 10 OWASP LLM Top 10 (2025) to be present."""
    expected_prefixes = [
        "llm01", "llm02", "llm03", "llm04", "llm05",
        "llm06", "llm07", "llm08", "llm09", "llm10",
    ]
    actual = [r.id for r in AI_RISKS]
    for p in expected_prefixes:
        assert any(a.startswith(p) for a in actual), f"Missing OWASP LLM item {p}"


def test_to_dict_serialises():
    r = INTERNET_RISKS[0]
    d = r.to_dict()
    for k in ("id", "category", "severity", "title_zh", "title_en",
              "summary_zh", "summary_en", "details_zh", "details_en"):
        assert k in d
