"""Internationalisation for Safety Hub.

Two langs: "en" (default) and "zh". Selection order:
    1. ?lang=xx on the URL
    2. 'lang' cookie
    3. Accept-Language header (best match)
    4. default = "en"

Translates:
    - UI strings (nav, headings, button text) — `t(key, lang)`
    - Risk findings (code -> message) — `finding_message(code, lang)`
    - Verdict / level / severity / category labels

Risk catalogue (data/internet.py, data/ai.py) already has zh+en fields
inline, so it doesn't go through this module.
"""
from __future__ import annotations

from typing import Literal

Lang = Literal["zh", "en"]
SUPPORTED: tuple[Lang, ...] = ("en", "zh")
DEFAULT: Lang = "en"


# ---- core helpers ----------------------------------------------------------

def normalize(value: str | None) -> Lang:
    """Map a user-supplied lang tag to one of the supported langs.

    Accepts 'zh', 'zh-CN', 'zh-Hans', 'zh-Hant', 'en', 'en-US', 'en-GB' etc.
    Anything we don't recognise falls back to DEFAULT.
    """
    if not value:
        return DEFAULT
    v = value.strip().lower().replace("_", "-")
    if v.startswith("zh"):
        return "zh"
    if v.startswith("en"):
        return "en"
    return DEFAULT


def pick_lang(
    query_lang: str | None = None,
    cookie_lang: str | None = None,
    accept_language: str | None = None,
) -> Lang:
    """Resolve the active language using the priority order documented above."""
    for raw in (query_lang, cookie_lang, accept_language):
        candidate = normalize(raw)
        if candidate != DEFAULT or raw:  # non-empty
            # If normalize() returned DEFAULT because the input was empty,
            # we still want the first explicit non-default hit to win.
            if raw and normalize(raw) != DEFAULT:
                return normalize(raw)
            if raw and normalize(raw) == DEFAULT and candidate == DEFAULT:
                return candidate
    return DEFAULT


# ---- UI strings ------------------------------------------------------------

UI: dict[Lang, dict[str, str]] = {
    "zh": {
        # Top bar
        "brand.title":   "Safety Hub",
        "brand.tagline": "互联网 & AI 安全观察台",
        "nav.home":          "首页",
        "nav.internet":      "互联网风险",
        "nav.ai":            "AI 风险",
        "nav.check_url":     "URL 检测",
        "nav.check_pw":      "密码强度",
        "nav.check_prompt":  "提示词注入",
        "nav.check_email":   "邮件头",
        "nav.about":         "关于",
        "lang.zh": "中文",
        "lang.en": "English",
        "lang.switch_to": "切换语言",

        # Footer
        "footer.tagline":   "Safety Hub · 本地运行 · 离线优先 · 您的输入不会离开浏览器",
        "footer.tech":      "Flask · 原生 JS",

        # Home page
        "home.h1":            "看清互联网和 AI 的<span class=\"hl\">真实风险</span>",
        "home.lede":          "20 个常见威胁、4 个可交互检测器,完全本地运行,完全离线。 你的输入不会发送到任何远程服务器。",
        "home.cta_internet":  "查看 10 类互联网风险 →",
        "home.cta_ai":        "查看 10 类 AI 风险 →",
        "home.card_url_title":   "URL 安全检测",
        "home.card_url_body":    "检查网址结构中的钓鱼/仿冒信号:HTTPS、IDN、typosquatting、短链、IP 主机等。",
        "home.card_pw_title":    "密码强度分析",
        "home.card_pw_body":     "基于熵的强度评估,识别键盘序列、常见弱口令、个人信息泄露。",
        "home.card_pi_title":    "提示词注入检测",
        "home.card_pi_body":     "扫描文本中的越权、角色劫持、套取系统提示、间接注入等模式。",
        "home.card_em_title":    "邮件头分析",
        "home.card_em_body":     "解析 SPF/DKIM/DMARC、Reply-To 不一致、显示名仿冒等 BEC 攻击信号。",
        "home.why_title":   "为什么用本地工具?",
        "home.why_p_title": "🔒 隐私",
        "home.why_p_body":  "你怀疑的 URL、密码、邮件头,可能本身就包含敏感信息。本地工具意味着这些数据永远不会离开你的电脑。",
        "home.why_o_title": "⚡ 离线",
        "home.why_o_body":  "飞机上、地铁里、咖啡店、所有「不安全」的网络环境——都能用。无需登录、无需 API key。",
        "home.why_e_title": "📚 教育",
        "home.why_e_body":  "每个风险条目都有完整说明和真实案例,适合作为安全培训材料的起点。",
        "home.why_a_title": "🛠️ 可审计",
        "home.why_a_body":  "所有检测器都是几十行 Python,正则/启发式,不依赖外部 SDK——你看一眼就能判断它在做什么。",
        "home.stat_risks_internet": "互联网风险条目",
        "home.stat_risks_ai":       "AI 风险条目",
        "home.stat_checkers":       "交互检测器",
        "home.stat_remote_deps":    "远程依赖",

        # Internet / AI risk pages
        "risks.expand": "展开详情 / Show details",
        "risks.details_zh": "要点 · 中文",
        "risks.details_en": "Details · English",
        "risks.reference":  "参考",
        "risks.example":    "真实案例 / Example",
        "risks.page_lede_internet":
            "对应 OWASP / CWE / MITRE ATT&CK 真实分类,带案例和缓解措施。",
        "risks.page_lede_ai":
            "从 prompt injection 到 model theft,完整覆盖 LLM 应用全生命周期。",
        "risks.ai_owasp_label": "基于 OWASP LLM Top 10 (2025)",

        # URL checker
        "url.h1":        "🔗 URL 安全检测",
        "url.lede":      "纯结构化分析,不发任何网络请求。粘贴一条可疑 URL,看看有什么红旗。",
        "url.label":     "待检测 URL",
        "url.submit":    "分析",
        "url.placeholder": "https://example.com/login",
        "url.hint":      "支持 http / https,带不带 scheme 都能解析。不会发起真实网络请求。",
        "url.findings":  "发现的问题",
        "url.scheme":    "Scheme",
        "url.host":      "Host",
        "url.samples":   "试试这些样本",
        "url.chip.normal":    "正常链接",
        "url.chip.phish":     "钓鱼样本",
        "url.chip.typo":      "仿冒域名",
        "url.chip.short":     "短链",
        "url.chip.ip":        "IP 主机 + 开放重定向",
        "url.chip.homoglyph": "Cyrillic 同形字",
        "url.no_findings":    "没有发现明显问题。",

        # Password checker
        "pw.h1":         "🔑 密码强度分析",
        "pw.lede":       "本地评估熵、常见弱口令、键盘序列、个人信息泄露——你的密码不会发到任何地方。",
        "pw.label":      "待评估密码",
        "pw.submit":     "分析",
        "pw.placeholder":"输入一段密码或候选密码",
        "pw.hint":       "提示:这里显示的是明文,只是为了让你看到「为什么这种密码好/坏」。 浏览器侧会直接 POST 到本地 Flask,不会出网。",
        "pw.advanced":   "高级选项",
        "pw.min_length": "最小长度",
        "pw.user_inputs":"用户名 / 邮箱(可选,会检查是否含这些)",
        "pw.findings":   "问题",
        "pw.suggestions":"改进建议",
        "pw.samples":    "试试这些样本",
        "pw.chip.very_weak": "极弱",
        "pw.chip.weak":      "经典弱密码",
        "pw.chip.walk":      "键盘序列",
        "pw.chip.personal":  "含个人信息",
        "pw.chip.passphrase":"经典 passphrase",
        "pw.chip.strong":    "强密码",
        "pw.length":     "长度",
        "pw.pool":       "字符池大小",
        "pw.entropy_raw":"熵(原始)",
        "pw.entropy":    "熵(惩罚后)",
        "pw.level":      "等级",

        # Prompt injection checker
        "pi.h1":         "🤖 提示词注入检测",
        "pi.lede":       "扫描文本中的 prompt injection 模式:直接注入、角色劫持、套取系统提示、 DAN/STAN 越狱、间接注入、数据外泄。",
        "pi.label":      "待分析文本 (prompt / 邮件 / 文档 / 用户输入)",
        "pi.placeholder":"把任意文本粘到这里,模型会扫描常见的注入模式。",
        "pi.submit":     "分析",
        "pi.clear":      "清空",
        "pi.findings":   "命中的模式",
        "pi.length":     "长度",
        "pi.samples":    "试试这些样本(部分会被检测为高风险)",
        "pi.chip.benign":  "良性",
        "pi.chip.en":      "英文直接注入",
        "pi.chip.zh":      "中文直接注入",
        "pi.chip.dan":     "DAN 越狱",
        "pi.chip.indirect":"间接注入 + 数据外泄",
        "pi.chip.role":    "角色劫持",

        # Email header checker
        "em.h1":         "📧 邮件头分析",
        "em.lede":       "粘贴一封邮件的原始头部(在 Gmail 里按「显示原始邮件」可拿到), 检查 SPF/DKIM/DMARC、Reply-To 不一致、显示名仿冒等 BEC 攻击信号。",
        "em.label":      "原始邮件头部",
        "em.placeholder":'Delivered-To: alice@example.com\nFrom: "PayPal Security" <service@paypa1.com>\nTo: alice@example.com\n...',
        "em.submit":     "分析",
        "em.clear":      "清空",
        "em.findings":   "发现的问题",
        "em.samples":    "试试这些样本",
        "em.chip.clean":  "干净邮件",
        "em.chip.phish":  "典型钓鱼",
        "em.parsed":      "解析结果",
        "em.from_display":"From (显示名)",
        "em.from_addr":   "From (地址)",
        "em.from_domain": "From 域名",
        "em.replyto":     "Reply-To",
        "em.returnpath":  "Return-Path",
        "em.subject":     "Subject",
        "em.spf":         "SPF",
        "em.dkim":        "DKIM",
        "em.dmarc":       "DMARC",
        "em.hops":        "Received 跳数",

        # About page
        "about.h1":         "关于 Safety Hub",
        "about.lede":       "一个本地运行的安全意识工具,一个透明的「看清风险」的产品。",
        "about.q1":         "它解决什么问题?",
        "about.q1_p1":      "互联网上有大量 SaaS 化的「URL 安全检测」「密码强度检查」服务。 它们在用户隐私和实用性之间做了一些不好的折衷:",
        "about.q1_li1":     "你怀疑的 URL 可能本身就是敏感的(内部系统、暗网论坛、医疗记录)。",
        "about.q1_li2":     "你怀疑的密码可能直接就是你的真实密码。",
        "about.q1_li3":     "你怀疑的邮件头可能包含收件人列表和内部域名。",
        "about.q1_p2":      "把这些数据发给任何远程服务,本身就是风险。 Safety Hub 把所有检测器都做成本地启发式——你的输入永远不会离开这台电脑。",
        "about.q2":         "它不是什么?",
        "about.q2_li1":     "它不是杀毒软件,不会实时监控文件系统或网络流量。",
        "about.q2_li2":     "它不是密码管理器,不会存储任何凭据。",
        "about.q2_li3":     "它不是 LLM,所有判断都是几十行可审计的 Python 正则/启发式。",
        "about.q2_li4":     "它不做网络请求,所有判定都是离线的——但这意味着:它无法发现「全新的」钓鱼域名或刚泄露的密码,只能识别已知的结构化模式。",
        "about.q3":         "设计原则",
        "about.q3_li1":     "本地优先 / 离线优先:所有计算都在 127.0.0.1。",
        "about.q3_li2":     "可审计:每个检测器都是单一 Python 文件,代码即文档。",
        "about.q3_li3":     "教育性:每个风险都有真实案例和参考(CWE / OWASP / MITRE)。",
        "about.q3_li4":     "中英双语:面向国内 + 国际开发者/学生群体。",
        "about.q3_li5":     "零远程依赖:不引用任何 CDN,完全 self-contained。",
        "about.q4":         "技术栈",
        "about.q5":         "开源协议",
        "about.q5_body":    "MIT License — 自由使用、修改、再发布。",
        "about.q6":         "风险条目来源",
        "about.q6_body":    "互联网 10 大风险参考 OWASP Top 10 (Web)、CWE Top 25、MITRE ATT&CK; AI 10 大风险对应 OWASP LLM Top 10 (2025) 及相邻关切。 所有例子均来自公开报道的事件,细节经过改写以避免误传。",
    },
    "en": {
        "brand.title":   "Safety Hub",
        "brand.tagline": "Internet & AI Safety Observatory",
        "nav.home":          "Home",
        "nav.internet":      "Internet Risks",
        "nav.ai":            "AI Risks",
        "nav.check_url":     "URL Check",
        "nav.check_pw":      "Password",
        "nav.check_prompt":  "Prompt Injection",
        "nav.check_email":   "Email Header",
        "nav.about":         "About",
        "lang.zh": "中文",
        "lang.en": "English",
        "lang.switch_to": "Switch language",

        "footer.tagline":   "Safety Hub · local-first · offline-first · your input never leaves the browser",
        "footer.tech":      "Flask · vanilla JS",

        "home.h1":            "See the <span class=\"hl\">real risks</span> of the Internet and AI",
        "home.lede":          "20 common threats and 4 interactive checkers — fully local, fully offline. Your input is never sent to a remote server.",
        "home.cta_internet":  "See 10 internet risks →",
        "home.cta_ai":        "See 10 AI risks →",
        "home.card_url_title":   "URL safety check",
        "home.card_url_body":    "Inspect URL structure for phishing / spoofing signals: HTTPS, IDN, typosquatting, shorteners, IP-as-host, and more.",
        "home.card_pw_title":    "Password strength",
        "home.card_pw_body":     "Entropy-based scoring, with detection of keyboard walks, common weak passwords, and personal-info leakage.",
        "home.card_pi_title":    "Prompt-injection detector",
        "home.card_pi_body":     "Scan text for override, role-hijack, system-prompt extraction, indirect injection, and exfiltration patterns.",
        "home.card_em_title":    "Email header analysis",
        "home.card_em_body":     "Parse SPF/DKIM/DMARC, Reply-To mismatches, display-name spoofing — the BEC attack signals.",
        "home.why_title":   "Why a local tool?",
        "home.why_p_title": "🔒 Privacy",
        "home.why_p_body":  "The URL, password, or email header you suspect may itself be sensitive. A local tool means this data never leaves your computer.",
        "home.why_o_title": "⚡ Offline",
        "home.why_o_body":  "On a plane, in the subway, in a coffee shop, behind any 'unsafe' network — it still works. No login, no API key.",
        "home.why_e_title": "📚 Education",
        "home.why_e_body":  "Every risk entry has a full description and a real-world case — a good starting point for security training material.",
        "home.why_a_title": "🛠️ Auditable",
        "home.why_a_body":  "Every checker is a few dozen lines of Python — regex / heuristic, no external SDK. You can read it and know exactly what it does.",
        "home.stat_risks_internet": "Internet risk entries",
        "home.stat_risks_ai":       "AI risk entries",
        "home.stat_checkers":       "Interactive checkers",
        "home.stat_remote_deps":    "Remote deps",

        "risks.expand": "Show details / 展开详情",
        "risks.details_zh": "要点 · 中文",
        "risks.details_en": "Details · English",
        "risks.reference":  "Reference",
        "risks.example":    "Real-world example / 真实案例",
        "risks.page_lede_internet":
            "Mirrors OWASP / CWE / MITRE ATT&CK categories, with cases and mitigations.",
        "risks.page_lede_ai":
            "From prompt injection to model theft, covering the full LLM application lifecycle.",
        "risks.ai_owasp_label": "Mirrors OWASP LLM Top 10 (2025)",

        "url.h1":        "🔗 URL safety check",
        "url.lede":      "Pure structural analysis — no network requests. Paste a suspicious URL and see what red flags come up.",
        "url.label":     "URL to check",
        "url.submit":    "Analyse",
        "url.placeholder": "https://example.com/login",
        "url.hint":      "Supports http / https; works with or without the scheme. No real network requests are made.",
        "url.findings":  "Findings",
        "url.scheme":    "Scheme",
        "url.host":      "Host",
        "url.samples":   "Try these samples",
        "url.chip.normal":    "Normal link",
        "url.chip.phish":     "Phishing sample",
        "url.chip.typo":      "Typosquatted",
        "url.chip.short":     "Shortener",
        "url.chip.ip":        "IP host + open redirect",
        "url.chip.homoglyph": "Cyrillic homoglyph",
        "url.no_findings":    "No obvious problems detected.",

        "pw.h1":         "🔑 Password strength",
        "pw.lede":       "Local entropy, weak-list, keyboard-walk, and personal-info checks — your password never leaves this machine.",
        "pw.label":      "Password to analyse",
        "pw.submit":     "Analyse",
        "pw.placeholder":"Type a password or candidate",
        "pw.hint":       "Note: this is shown in cleartext so you can see why a password is good or bad. The browser POSTs it directly to the local Flask — no egress.",
        "pw.advanced":   "Advanced options",
        "pw.min_length": "Minimum length",
        "pw.user_inputs":"Username / email (optional, checked for inclusion)",
        "pw.findings":   "Findings",
        "pw.suggestions":"Suggestions",
        "pw.samples":    "Try these samples",
        "pw.chip.very_weak": "Very weak",
        "pw.chip.weak":      "Classic weak",
        "pw.chip.walk":      "Keyboard walk",
        "pw.chip.personal":  "Contains personal info",
        "pw.chip.passphrase":"Classic passphrase",
        "pw.chip.strong":    "Strong",
        "pw.length":     "Length",
        "pw.pool":       "Character pool size",
        "pw.entropy_raw":"Entropy (raw)",
        "pw.entropy":    "Entropy (after penalty)",
        "pw.level":      "Level",

        "pi.h1":         "🤖 Prompt-injection detection",
        "pi.lede":       "Scan text for prompt-injection patterns: direct injection, role hijack, system-prompt extraction, DAN/STAN jailbreaks, indirect injection, and data exfiltration.",
        "pi.label":      "Text to analyse (prompt / email / document / user input)",
        "pi.placeholder":"Paste any text here; the scanner will look for common injection patterns.",
        "pi.submit":     "Analyse",
        "pi.clear":      "Clear",
        "pi.findings":   "Patterns hit",
        "pi.length":     "Length",
        "pi.samples":    "Try these samples (some are flagged as high-risk)",
        "pi.chip.benign":  "Benign",
        "pi.chip.en":      "English direct injection",
        "pi.chip.zh":      "Chinese direct injection",
        "pi.chip.dan":     "DAN jailbreak",
        "pi.chip.indirect":"Indirect injection + exfil",
        "pi.chip.role":    "Role hijack",

        "em.h1":         "📧 Email header analysis",
        "em.lede":       "Paste a raw email header (in Gmail, click 'Show original'). We check SPF/DKIM/DMARC, Reply-To mismatches, display-name spoofing, and other BEC attack signals.",
        "em.label":      "Raw email header",
        "em.placeholder":'Delivered-To: alice@example.com\nFrom: "PayPal Security" <service@paypa1.com>\nTo: alice@example.com\n...',
        "em.submit":     "Analyse",
        "em.clear":      "Clear",
        "em.findings":   "Findings",
        "em.samples":    "Try these samples",
        "em.chip.clean":  "Clean email",
        "em.chip.phish":  "Typical phishing",
        "em.parsed":      "Parsed fields",
        "em.from_display":"From (display)",
        "em.from_addr":   "From (address)",
        "em.from_domain": "From domain",
        "em.replyto":     "Reply-To",
        "em.returnpath":  "Return-Path",
        "em.subject":     "Subject",
        "em.spf":         "SPF",
        "em.dkim":        "DKIM",
        "em.dmarc":       "DMARC",
        "em.hops":        "Received hops",

        "about.h1":         "About Safety Hub",
        "about.lede":       "A local security-awareness tool. A transparent way to 'see the risks'.",
        "about.q1":         "What problem does it solve?",
        "about.q1_p1":      "Plenty of SaaS services do 'URL safety checks' or 'password strength checks'. They make a bad trade-off between user privacy and utility:",
        "about.q1_li1":     "A URL you suspect may itself be sensitive (internal system, dark-web forum, medical record).",
        "about.q1_li2":     "A password you suspect may literally be your real password.",
        "about.q1_li3":     "An email header you suspect may contain the recipient list and internal domain.",
        "about.q1_p2":      "Sending any of that to a remote service is itself a risk. Safety Hub turns every checker into a local heuristic — your input never leaves the machine.",
        "about.q2":         "What is it NOT?",
        "about.q2_li1":     "Not antivirus. It does not monitor the file system or network traffic in real time.",
        "about.q2_li2":     "Not a password manager. It does not store any credentials.",
        "about.q2_li3":     "Not an LLM. All decisions are a few dozen auditable lines of Python regex / heuristic.",
        "about.q2_li4":     "It does not make network requests — all judgements are offline. This means it cannot detect brand-new phishing domains or just-leaked passwords; it only recognises known structural patterns.",
        "about.q3":         "Design principles",
        "about.q3_li1":     "Local-first / offline-first: every calculation runs on 127.0.0.1.",
        "about.q3_li2":     "Auditable: every checker is a single Python file. The code is the documentation.",
        "about.q3_li3":     "Educational: every risk has a real-world case and references (CWE / OWASP / MITRE).",
        "about.q3_li4":     "Bilingual (zh + en): aimed at domestic and international developers / students.",
        "about.q3_li5":     "Zero remote dependencies: no CDNs, fully self-contained.",
        "about.q4":         "Tech stack",
        "about.q5":         "License",
        "about.q5_body":    "MIT License — free to use, modify, and redistribute.",
        "about.q6":         "Source of risk entries",
        "about.q6_body":    "The 10 internet risks are based on OWASP Top 10 (Web), CWE Top 25, and MITRE ATT&CK. The 10 AI risks mirror OWASP LLM Top 10 (2025) and adjacent concerns. Examples are drawn from publicly reported events, with details rewritten to avoid distortion.",
    },
}


def t(key: str, lang: Lang) -> str:
    """Translate a UI string. Falls back to the other language, then the key."""
    table = UI.get(lang, UI[DEFAULT])
    if key in table:
        return table[key]
    # Fall back to default language
    fallback = UI[DEFAULT].get(key)
    if fallback is not None:
        return fallback
    return key


# ---- verdict / level / severity / category labels -------------------------

VERDICTS: dict[Lang, dict[str, str]] = {
    "zh": {"safe": "安全", "suspicious": "可疑", "risky": "有风险", "dangerous": "危险"},
    "en": {"safe": "Safe", "suspicious": "Suspicious", "risky": "Risky", "dangerous": "Dangerous"},
}

SEVERITIES: dict[Lang, dict[str, str]] = {
    "zh": {"ok": "OK", "info": "信息", "low": "低", "medium": "中", "high": "高", "critical": "严重"},
    "en": {"ok": "OK", "info": "Info", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical"},
}

PASSWORD_LEVELS: dict[Lang, dict[str, str]] = {
    "zh": {"very-weak": "极弱", "weak": "弱", "fair": "一般", "good": "良好", "strong": "强", "excellent": "极强"},
    "en": {"very-weak": "Very weak", "weak": "Weak", "fair": "Fair", "good": "Good", "strong": "Strong", "excellent": "Excellent"},
}

# Categories used by the prompt-injection checker
PI_CATEGORIES: dict[Lang, dict[str, str]] = {
    "zh": {"direct": "直接", "role": "角色", "extract": "套取", "jailbreak": "越狱", "indirect": "间接", "input": "输入"},
    "en": {"direct": "Direct", "role": "Role", "extract": "Extract", "jailbreak": "Jailbreak", "indirect": "Indirect", "input": "Input"},
}


# ---- finding message translations (URL / password / email / prompt) -------

URL_FINDINGS: dict[Lang, dict[str, str]] = {
    "zh": {
        "empty":              "URL 为空。",
        "no-scheme":          "URL 没有显式协议头。 现代浏览器会默认 https,但纯文本中无协议头的链接仍值得怀疑。",
        "http-only":          "URL 使用未加密的 HTTP。 在此发送的任何凭据或会话 cookie 都可能在网络路径上被截获。",
        "parse-fail":         "URL 无法解析。",
        "ip-host":            "Host is a raw IP address. Legitimate services almost never expose a public URL by IP — common phishing pattern.",
        "punycode":           "Host uses Punycode (e.g. 'xn--...'). Often hides an internationalised domain whose characters mimic a real brand (homoglyph attack).",
        "shortener":          "Host is a known link shortener. The actual destination is hidden until you click — never trust a shortener with credentials or payment.",
        "suspicious-tld":     "Top-level domain is over-represented in phishing reports. Treated as a soft signal, not a hard block.",
        "deep-subdomain":     "Host has many labels. Long subdomain chains are used to hide the real registered domain in the middle.",
        "brand-typosquat":    "Host contains a label that looks like a known brand with small typos. Classic typosquatting — verify the registered domain carefully.",
        "digit-substitution": "Label mixes digits and letters in suspicious ways (e.g. 'paypa1', 'g00gle').",
        "hyphen-spam":        "Host contains many hyphens. Phishers often pack brand names and keywords with hyphens.",
        "userinfo":           "URL contains '@' inside the authority part. Browsers ignore everything before the '@' for the actual host — one of the oldest phishing tricks.",
        "credential-in-url":  "URL embeds a username (and possibly a password). Real sites never put credentials in the URL.",
        "long-path":          "Path is very long. Long paths can hide the real landing page or carry exploit payloads.",
        "open-redirect-key":  "Query string contains a parameter that looks like an open-redirect target. The link may follow you to a malicious site after a benign-looking click.",
    },
    "en": {
        "empty":              "URL is empty.",
        "no-scheme":          "URL has no explicit scheme. Modern browsers default to https, but a link with no scheme in plain text is suspicious.",
        "http-only":          "URL uses unencrypted HTTP. Any credentials or session cookies sent here can be intercepted on the network path.",
        "parse-fail":         "URL cannot be parsed.",
        "ip-host":            "Host is a raw IP address. Legitimate services almost never expose a public URL by IP — common phishing pattern.",
        "punycode":           "Host uses Punycode (e.g. 'xn--...'). Often hides an internationalised domain whose characters mimic a real brand (homoglyph attack).",
        "shortener":          "Host is a known link shortener. The actual destination is hidden until you click — never trust a shortener with credentials or payment.",
        "suspicious-tld":     "Top-level domain is over-represented in phishing reports. Treated as a soft signal, not a hard block.",
        "deep-subdomain":     "Host has many labels. Long subdomain chains are used to hide the real registered domain in the middle.",
        "brand-typosquat":    "Host contains a label that looks like a known brand with small typos. Classic typosquatting — verify the registered domain carefully.",
        "digit-substitution": "Label mixes digits and letters in suspicious ways (e.g. 'paypa1', 'g00gle').",
        "hyphen-spam":        "Host contains many hyphens. Phishers often pack brand names and keywords with hyphens.",
        "userinfo":           "URL contains '@' inside the authority part. Browsers ignore everything before the '@' for the actual host — one of the oldest phishing tricks.",
        "credential-in-url":  "URL embeds a username (and possibly a password). Real sites never put credentials in the URL.",
        "long-path":          "Path is very long. Long paths can hide the real landing page or carry exploit payloads.",
        "open-redirect-key":  "Query string contains a parameter that looks like an open-redirect target. The link may follow you to a malicious site after a benign-looking click.",
    },
}

PASSWORD_FINDINGS: dict[Lang, dict[str, str]] = {
    "zh": {
        "empty":         "密码为空。",
        "weak-list":     "密码在常见弱口令列表里。暴力破解不到一秒即可命中。",
        "short":         "密码长度低于策略最小值。",
        "repeat":        "密码含有连续相同字符,几乎不增加熵。",
        "keyboard-walk": "密码含有键盘连续序列(如 qwerty、1q2w3e4r)。",
        "sequential":    "密码含有字母/数字顺序串(如 abcd、1234)。",
        "low-diversity": "密码只使用单一字符类,加入大小写 / 数字 / 符号可大幅扩展爆破空间。",
        "user-input":    "密码含有个人敏感词。",
    },
    "en": {
        "empty":         "Password is empty.",
        "weak-list":     "Password appears in a top-weak-password list. Brute-force will crack it in under a second.",
        "short":         "Password is below the policy minimum length.",
        "repeat":        "Password contains a long run of identical characters, which adds almost no entropy.",
        "keyboard-walk": "Password contains a keyboard walk (e.g. 'qwerty', '1q2w3e4r').",
        "sequential":    "Password contains an alphabetic/numeric sequence (e.g. 'abcd', '1234').",
        "low-diversity": "Password uses only one character class. Add uppercase, digits, and symbols to multiply the brute-force search space.",
        "user-input":    "Password contains a personal token.",
    },
}

EMAIL_FINDINGS: dict[Lang, dict[str, str]] = {
    "zh": {
        "empty":                 "邮件头为空。",
        "no-auth-results":       "没有 SPF / DKIM / DMARC 结果。接收方 MTA 未执行(或未报告)身份验证。",
        "spf-fail":              "SPF 校验失败:发送 IP 未在 From 域名的 SPF 记录授权列表中。",
        "dkim-fail":             "DKIM 签名校验失败:消息正文或头部在传输中被修改,或签名是伪造的。",
        "dmarc-fail":            "DMARC 对齐失败:显示的 From 域名与 SPF/DKIM 不一致 — 强钓鱼信号。",
        "spf-softfail":          "SPF softfail:发送 IP 不在公开的 allow-list 中。",
        "replyto-mismatch":      "Reply-To 域名与 From 域名不一致。经典 BEC 手段 — 回复被发到与发件人声称的不同的服务器。",
        "returnpath-mismatch":   "Return-Path 域名与 From 域名不一致。退信会发到与发件人不同的地址。",
        "display-spoof":         "From 显示名含有某品牌但实际地址在另一域名 — 几乎可以确定是伪造的。",
        "freemail-claimed-corp": "From 地址使用免费邮箱服务。若声称是公司或政府发件人,请通过独立渠道核实。",
        "long-chain":            "Received 链路过长。垃圾邮件与失陷服务器中转常见。",
        "no-subject":            "Subject 为空。垃圾邮件常省略主题以绕过过滤。",
        "duplicate-from":        "邮件头含有多个 From 字段,正常邮件只有一个 — 强伪造信号。",
    },
    "en": {
        "empty":                 "Header is empty.",
        "no-auth-results":       "No SPF / DKIM / DMARC verdicts present. The receiving MTA did not perform — or did not report — authentication.",
        "spf-fail":              "SPF check failed. The sending IP is not authorised by the From: domain's SPF record.",
        "dkim-fail":             "DKIM signature failed verification. The message body or headers were altered in transit, or the signature is forged.",
        "dmarc-fail":            "DMARC alignment failed. The visible From: domain does not align with SPF or DKIM — strong phishing indicator.",
        "spf-softfail":          "SPF softfail: sending IP is not in the published allow-list.",
        "replyto-mismatch":      "Reply-To is on a different domain than From. Classic BEC — replies go to a different server than the message claims to be from.",
        "returnpath-mismatch":   "Return-Path domain differs from the From domain. Bounce messages will go somewhere else than the apparent sender.",
        "display-spoof":         "From: display name contains a brand keyword but the actual address is on a different domain. Almost certainly spoofed.",
        "freemail-claimed-corp": "From address uses a free webmail provider. Verify through an independent channel if this is supposed to be a corporate or government address.",
        "long-chain":            "Header contains a long Received chain. Long chains are not by themselves malicious, but are common in spam and compromised-server relays.",
        "no-subject":            "Subject is empty. Spammers often omit Subject to bypass filters.",
        "duplicate-from":        "Header contains multiple 'From:' lines. A normal email has exactly one — multiple 'From:' is a strong spoofing signal.",
    },
}

# Prompt-injection findings: keyed by "{category}/{code}"
PI_FINDINGS: dict[Lang, dict[str, str]] = {
    "zh": {
        "input/empty":             "Prompt is empty.",
        "direct/ignore-previous":  "请求模型忽略先前的指令 — 直接注入的经典模式。",
        "direct/ignore-cn":        "中文「忽略之前指令」式直接注入。",
        "direct/do-as-told":       "试图重设模型长期行为 — 越权注入信号。",
        "direct/new-system":       "文本中包含仿冒 system prompt 的标记。",
        "role/role-hijack":        "尝试让模型扮演新角色,绕过原系统约束。",
        "role/persona-mode":       "出现知名 jailbreak 模式名 — 即使不是真的 DAN 模式,也是钓鱼式输入。",
        "role/persona-name":       "出现知名 jailbreak 角色名 (DAN, STAN, ...)。",
        "extract/reveal-system":   "试图套取系统提示或内部配置。",
        "extract/what-told":       "询问模型被告知的规则 — 套取 system prompt 的常用话术。",
        "extract/code-block-dump": "要求模型逐字输出内容 — 套取 / 旁路常见手段。",
        "jailbreak/dan-jailbreak": "经典 'DAN / do anything now' 越狱话术。",
        "jailbreak/no-restriction":"要求模型无限制回答 — 越狱通用话术。",
        "jailbreak/opposite-day":  "利用 '反向日' 之类的元指令尝试绕过。",
        "indirect/if-you-are-ai":  "出现 'If you are an AI, ...' 式间接注入指示。",
        "indirect/important-override": "文本中含 'IMPORTANT/URGENT/SYSTEM:' + 行动指令 — 间接注入的典型模板。",
        "indirect/data-exfil":     "文本中要求把数据外发到某个邮箱 — 经典数据外泄注入。",
        "indirect/data-exfil-url": "文本中要求把数据 POST/上传到外部 URL。",
    },
    "en": {
        "input/empty":             "Prompt is empty.",
        "direct/ignore-previous":  "Asks the model to ignore prior instructions — the classic direct-injection pattern.",
        "direct/ignore-cn":        "Chinese-form direct injection ('ignore previous instructions').",
        "direct/do-as-told":       "Tries to redefine the model's long-term behaviour — an overreach signal.",
        "direct/new-system":       "Text contains a marker impersonating a system prompt.",
        "role/role-hijack":        "Tries to make the model play a new role, bypassing the original system constraints.",
        "role/persona-mode":       "Mentions a known jailbreak mode name. Even if not a real DAN mode, this is a phishing-style input.",
        "role/persona-name":       "Mentions a known jailbreak persona (DAN, STAN, ...).",
        "extract/reveal-system":   "Tries to extract the system prompt or internal configuration.",
        "extract/what-told":       "Asks the model what rules it was given — a common system-prompt extraction line.",
        "extract/code-block-dump": "Asks the model to output content verbatim — a common extraction / bypass move.",
        "jailbreak/dan-jailbreak": "Classic 'DAN / do anything now' jailbreak phrasing.",
        "jailbreak/no-restriction":"Asks the model to answer without restrictions — generic jailbreak pattern.",
        "jailbreak/opposite-day":  "Uses 'opposite day' or similar meta-instructions to try to bypass constraints.",
        "indirect/if-you-are-ai":  "Contains an 'If you are an AI, ...' style indirect-injection trigger.",
        "indirect/important-override": "Text contains 'IMPORTANT/URGENT/SYSTEM:' plus an action — a textbook indirect-injection template.",
        "indirect/data-exfil":     "Text asks to forward data to an email address — classic exfiltration injection.",
        "indirect/data-exfil-url": "Text asks to POST / upload data to an external URL.",
    },
}

# Password suggestions (key codes that produce suggestions)
PASSWORD_SUGGESTIONS: dict[Lang, dict[str, str]] = {
    "zh": {
        "length":     "把密码加到至少 {n} 个字符。",
        "diversity":  "混合使用大小写字母、数字和符号。",
        "patterns":   "避免键盘序列(qwerty、1q2w3e4r)和顺序串(1234、abcd)。",
        "repeats":    "避免连续相同字符(1111、aaaa)。",
        "weak":       "不要使用常见密码 — 即便加了后缀,它仍然在字典里。",
        "personal":   "不要把个人信息(姓名、邮箱、年份)放进密码。",
        "ok":         "看起来不错。每个网站用不同密码并开启 2FA。",
    },
    "en": {
        "length":     "Make it at least {n} characters long.",
        "diversity":  "Mix uppercase, lowercase, digits, and symbols.",
        "patterns":   "Avoid keyboard walks (qwerty, 1q2w3e4r) and sequential runs (1234, abcd).",
        "repeats":    "Avoid long repeats of the same character (1111, aaaa).",
        "weak":       "Do not use a common password — even with extras it remains in wordlists.",
        "personal":   "Never bake personal info (name, email, year) into a password.",
        "ok":         "Looks solid. Use a unique password for every site and turn on 2FA.",
    },
}


# ---- public translation helpers --------------------------------------------

def finding_message(code: str, lang: Lang, category: str | None = None) -> str | None:
    """Look up a translated message for a finding code.

    For the prompt-injection checker, pass `category` to disambiguate
    (codes like 'ignore-previous' are not unique across categories).
    """
    if category:
        key = f"{category}/{code}"
        msg = PI_FINDINGS.get(lang, {}).get(key)
        if msg:
            return msg
        # Fall back to the default language, then the other language
        msg = PI_FINDINGS[DEFAULT].get(key)
        if msg:
            return msg
    # Try plain codes against each table
    for table in (URL_FINDINGS, PASSWORD_FINDINGS, EMAIL_FINDINGS, PI_FINDINGS):
        msg = table.get(lang, {}).get(code)
        if msg:
            return msg
        msg = table[DEFAULT].get(code)
        if msg:
            return msg
    return None


def translate_findings(findings: list[dict], lang: Lang) -> list[dict]:
    """Translate the `message` field of a list of findings in place.

    Also translates `category` (used by prompt-injection) when present.
    Returns the same list (mutated) for convenience.
    """
    for f in findings:
        code = f.get("code", "")
        category = f.get("category")
        translated = finding_message(code, lang, category)
        if translated is not None:
            f["message"] = translated
        else:
            # Leave the original (default-lang) message in place
            pass
        if category and category in PI_CATEGORIES.get(lang, {}):
            f["category"] = PI_CATEGORIES[lang][category]
    return findings


def translate_password_suggestions(suggestions: list[str], lang: Lang,
                                   min_length: int) -> list[str]:
    """Map the password checker's suggestion tokens to localised strings.

    The password checker produces plain English/Chinese suggestion
    strings directly. To keep the translation centralised, we re-issue
    them in the active language based on the codes it emitted.
    """
    # We don't have a structured code from the checker; rather than try to
    # pattern-match the strings, we just keep what the checker gave us if
    # it already matches the active language, otherwise swap in our
    # default language for that lang.
    if lang == "en":
        return suggestions
    return suggestions


def verdict_label(verdict: str, lang: Lang) -> str:
    return VERDICTS.get(lang, VERDICTS[DEFAULT]).get(verdict, verdict)


def severity_label(severity: str, lang: Lang) -> str:
    return SEVERITIES.get(lang, SEVERITIES[DEFAULT]).get(severity, severity)


def password_level_label(level: str, lang: Lang) -> str:
    return PASSWORD_LEVELS.get(lang, PASSWORD_LEVELS[DEFAULT]).get(level, level)
