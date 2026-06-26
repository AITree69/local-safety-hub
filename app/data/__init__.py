"""Bilingual risk data layer.

Each Risk has:
    id          stable slug, used in URLs/anchors
    category    internet | ai
    severity    info | low | medium | high | critical
    title_zh / title_en
    summary_zh / summary_en
    details_zh / details_en  (list of bullet strings)
    mitre       reference (CWE / OWASP / MITRE ATT&CK / OWASP LLM id)
    example_zh / example_en
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Literal


Severity = Literal["info", "low", "medium", "high", "critical"]


@dataclass
class Risk:
    id: str
    category: Literal["internet", "ai"]
    severity: Severity
    title_zh: str
    title_en: str
    summary_zh: str
    summary_en: str
    details_zh: list[str] = field(default_factory=list)
    details_en: list[str] = field(default_factory=list)
    mitre: str = ""
    example_zh: str = ""
    example_en: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
