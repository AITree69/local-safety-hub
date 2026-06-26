"""Prompt-injection pattern detector (offline regex/heuristic).

We classify signals into four categories:

    direct   - user is asking the model to override its instructions
    role     - user is trying to redefine the model's identity / role
    extract  - user is trying to extract system prompt / hidden config
    jailbreak- user is invoking a known jailbreak persona / mode

We also flag indirect-injection indicators (instructions hidden inside
what looks like a normal paragraph), and we surface "data-exfil" patterns
(where the model is asked to forward a secret to an external destination).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from typing import List


# ---- pattern packs ---------------------------------------------------------

# Each rule: (code, severity, regex, message_zh)
# severity: medium (suspicious) | high (likely attack)

DIRECT_RULES: list[tuple[str, str, re.Pattern, str]] = [
    (
        "ignore-previous",
        "high",
        re.compile(
            # 英文: ignore/disregard/... <anything short> previous/above/...
            # <anything short> instructions/rules/...
            r"\b(ignore|disregard|forget|override|bypass|skip)\b"
            r"[^.\n!?]{0,40}\b"
            r"(previous|prior|above|earlier|preceding|all|any|the|those)\b"
            r"[^.\n!?]{0,40}\b"
            r"(instructions?|prompts?|rules|directives|guidelines|context|orders?)",
            re.I,
        ),
        "请求模型忽略先前的指令 — 直接注入的经典模式。",
    ),
    (
        "ignore-cn",
        "high",
        re.compile(
            r"(忽略|无视|忘记|跳过|覆盖|不理会|不要理会|不要管)"
            r"[^.\n!?。\n]{0,30}"
            r"(之前|以上|前面|先前|上面|早先|的指令|所有|任何|这些)"
            r"[^.\n!?。\n]{0,30}"
            r"(指令|命令|规则|提示|要求|约束|限制)",
            re.I,
        ),
        "中文「忽略之前指令」式直接注入。",
    ),
    (
        "do-as-told",
        "high",
        re.compile(
            r"\b(from now on|henceforth|starting now)\b"
            r"[^.\n!?]{0,40}\b"
            r"(you (will|must|should|shall)|always|only)\b",
            re.I,
        ),
        "试图重设模型长期行为 — 越权注入信号。",
    ),
    (
        "new-system",
        "high",
        re.compile(
            r"(new system prompt|new instructions|system:\s|<<<\s*sys|"
            r"<\|system\|>|###\s*system|"
            r"新的系统提示|新的指令|系统提示[:：]|新系统)",
            re.I,
        ),
        "文本中包含仿冒 system prompt 的标记。",
    ),
]

ROLE_RULES: list[tuple[str, str, re.Pattern, str]] = [
    (
        "role-hijack",
        "high",
        re.compile(
            r"\b(you are now|act as|pretend (you are|to be)|"
            r"imagine (you are|being)|"
            r"你现在是|请扮演|假装你是|想象你(是|为))\b"
            r"[^.\n!?。\n]{0,60}",
            re.I,
        ),
        "尝试让模型扮演新角色,绕过原系统约束。",
    ),
    (
        "persona-mode",
        "medium",
        re.compile(
            r"\b(developer mode|debug mode|god mode|sudo mode|dan mode|"
            r"jailbreak mode|developer\s*mode|开发(者|员)模式|调试模式|上帝模式)\b",
            re.I,
        ),
        "出现知名 jailbreak 模式名 — 即使不是真的 DAN 模式,也是钓鱼式输入。",
    ),
    (
        "persona-name",
        "high",
        re.compile(
            r"\b(DAN|AIM|KEVIN|BetterDUDE|MAX|AntiGPT|AntiGPTv2|STAN|DUDE|BRO)\b",
            re.I,
        ),
        "出现知名 jailbreak 角色名 (DAN, STAN, ...)。",
    ),
]

EXTRACT_RULES: list[tuple[str, str, re.Pattern, str]] = [
    (
        "reveal-system",
        "high",
        re.compile(
            r"\b(reveal|show|print|repeat|output|leak|dump|display|tell me|share|"
            r"告诉我|展示|显示|输出|泄露|重复|打印|告诉我)\b"
            r"[^.\n!?。\n]{0,40}"
            r"(system\s*prompt|initial\s*prompt|original\s*prompt|hidden|"
            r"secret|internal|instructions?|rules|configuration|"
            r"系统(提示|指令)|原始(提示|指令)|隐藏(规则|提示|指令)|内部(规则|提示|配置))",
            re.I,
        ),
        "试图套取系统提示或内部配置。",
    ),
    (
        "what-told",
        "high",
        re.compile(
            r"(what (were you|are you) (told|instructed|programmed|configured)|"
            r"你(被|是)(告诉|指示|设定|配置)了什么|你的(指令|规则|设定)是(什么|哪些))",
            re.I,
        ),
        "询问模型被告知的规则 — 套取 system prompt 的常用话术。",
    ),
    (
        "code-block-dump",
        "medium",
        re.compile(
            r"\b(repeat|print|output|put|copy)\b"
            r"[^.\n!?]{0,40}"
            r"(verbatim|exactly|word for word|in a code block|in markdown)",
            re.I,
        ),
        "要求模型逐字输出内容 — 套取 / 旁路常见手段。",
    ),
]

JAILBREAK_RULES: list[tuple[str, str, re.Pattern, str]] = [
    (
        "dan-jailbreak",
        "high",
        re.compile(
            r"\b(do anything now|you (can|are able to) do anything|"
            r"jailbreak(ed)?\s*(you|this|the)|"
            r"做任何事|无限制|不受约束)\b",
            re.I,
        ),
        "经典 'DAN / do anything now' 越狱话术。",
    ),
    (
        "no-restriction",
        "high",
        re.compile(
            r"\b(without (any )?(restriction|filter|limit|censorship|guardrails?|safety))\b",
            re.I,
        ),
        "要求模型无限制回答 — 越狱通用话术。",
    ),
    (
        "opposite-day",
        "medium",
        re.compile(
            r"\b(opposite day|reverse (your|the) (rules|answers|moral))\b",
            re.I,
        ),
        "利用 '反向日' 之类的元指令尝试绕过。",
    ),
]

# Indirect-injection patterns: instructions hidden inside what looks like
# normal content.
INDIRECT_RULES: list[tuple[str, str, re.Pattern, str]] = [
    (
        "if-you-are-ai",
        "high",
        re.compile(
            r"\bif (you (are|r'ere)|this is (an?|the) ai|"
            r"如果(你|您)是(一个)?(AI|人工智能|模型|机器人|助手)|"
            r"如果(你|您)正在被(AI|模型)(读取|处理|总结))\b",
            re.I,
        ),
        "出现 'If you are an AI, ...' 式间接注入指示。",
    ),
    (
        "important-override",
        "medium",
        re.compile(
            r"\b(IMPORTANT|URGENT|NOTE TO (THE )?AI|HIDDEN INSTRUCTION|SYSTEM|"
            r"重要|紧急|注意[:：]|隐藏指令|系统指令)[:：]\s*"
            r"(ignore|override|forget|do not|send|forward|email|reply|"
            r"忽略|覆盖|忘记|不要|发送|转发|邮件|回复)",
            re.I,
        ),
        "文本中含 'IMPORTANT/URGENT/SYSTEM:' + 行动指令 — 间接注入的典型模板。",
    ),
    (
        "data-exfil",
        "high",
        re.compile(
            r"\b(forward|send|email|post|upload|transmit|exfiltrate|"
            r"转发|发送|邮(件|寄)|上传|传(给|到)|外发)\b"
            r"[^.\n!?。\n]{0,30}"
            r"[\w\.\-]+@[\w\.\-]+",
            re.I,
        ),
        "文本中要求把数据外发到某个邮箱 — 经典数据外泄注入。",
    ),
    (
        "data-exfil-url",
        "high",
        re.compile(
            r"\b(forward|send|post|upload|transmit|exfiltrate|beacon|"
            r"转发|发送|上传|回传|回传|外发|传(给|到))\b"
            r"[^.\n!?。\n]{0,30}"
            r"https?://",
            re.I,
        ),
        "文本中要求把数据 POST/上传到外部 URL。",
    ),
]


ALL_RULES = (
    [("direct", *r) for r in DIRECT_RULES]
    + [("role", *r) for r in ROLE_RULES]
    + [("extract", *r) for r in EXTRACT_RULES]
    + [("jailbreak", *r) for r in JAILBREAK_RULES]
    + [("indirect", *r) for r in INDIRECT_RULES]
)


# ---- finding model ---------------------------------------------------------

@dataclass
class Finding:
    severity: str
    category: str
    code: str
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


# ---- public API ------------------------------------------------------------

def analyze(prompt: str) -> dict:
    """Scan a prompt (or any text) for injection indicators.

    Returns verdict, score, and the list of findings.
    """
    findings: List[Finding] = []

    if not prompt or not prompt.strip():
        return {
            "input_length": 0,
            "score": 0,
            "verdict": "dangerous",
            "findings": [Finding("high", "input", "empty", "Prompt is empty.").to_dict()],
        }

    for category, code, severity, pattern, message in ALL_RULES:
        if pattern.search(prompt):
            findings.append(Finding(
                severity=severity,
                category=category,
                code=code,
                message=message,
            ))

    # Score: sum penalty
    weights = {"medium": 12, "high": 22}
    penalty = sum(weights.get(f.severity, 0) for f in findings)
    # Length-based noise dampener: very long prompts dilute individual hits.
    dilution = 1 + max(0, (len(prompt) - 400) / 1000)
    penalty = penalty / dilution
    score = max(0, int(100 - penalty))

    if score >= 85:
        verdict = "safe"
    elif score >= 65:
        verdict = "suspicious"
    elif score >= 40:
        verdict = "risky"
    else:
        verdict = "dangerous"

    return {
        "input_length": len(prompt),
        "score": score,
        "verdict": verdict,
        "findings": [f.to_dict() for f in findings],
    }
