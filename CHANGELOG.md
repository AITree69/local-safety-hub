# CHANGELOG

All notable changes to Safety Hub are documented here.

## v0.2.1 — 2026-06-26

### Changed
- **默认语言改为 English**。`i18n.DEFAULT = "en"`,首次访问者(无 cookie、无 `?lang=`、无 zh-CN Accept-Language)看到英文界面。
- 切换器顺序调整:`English` 在前,`中文` 在后。
- 更新 `test_i18n.py` 反映新默认 + 新增 `test_default_is_english` 守卫。

## v0.2.0 — 2026-06-26

### Added
- **中英双语切换器**:顶栏 `中文` / `English` 切换,带 cookie 持久化,跟随 referer 自动跳回。
- **i18n 子系统**(`app/i18n.py`):UI 字符串 + 检测器 finding 消息 + verdict/level/severity/category 标签全部双语化,新增翻译只需在字典里加键。
- **lang 检测链**:URL `?lang=xx` > cookie > `Accept-Language` > 默认 `zh`。
- **JSON API 语言支持**:`?lang=en` 或 body 里的 `lang` 字段;verdict、level、finding message 全部按目标语言返回。
- **JS 侧语言注入**:`window.SAFETY_HUB_LANG` + `window.SAFETY_HUB_I18N` 在 `base.html` 注入,前端 verdict badge / severity 标签全部按用户语言显示。
- **run.py 自举**:Flask 不在当前 Python 时自动用 `.venv` 启动,`python run.py` 无脑可用。
- 测试数 71 → **92**(`tests/test_i18n.py`,21 个新用例)。

## v0.1.0 — 2026-06-26

### Added
- 10 internet risks (phishing, weak passwords, public WiFi, unpatched
  software, data breach, social engineering, malicious URLs,
  fingerprinting, ransomware, supply chain).
- 10 AI risks aligned with OWASP LLM Top 10 (2025): prompt injection,
  info disclosure, training poisoning, model DoS, supply chain,
  excessive agency, system prompt leak, vector/RAG poisoning,
  misinformation, model theft.
- Four interactive checkers:
    - URL safety (offline heuristic; HTTPS, IDN, typosquat, shortener,
      TLD, IP host, userinfo, open-redirect).
    - Password strength (entropy + weak-list + patterns + user-input).
    - Prompt-injection detector (5 rule packs: direct, role, extract,
      jailbreak, indirect; EN + zh).
    - Email-header analyser (SPF/DKIM/DMARC, Reply-To mismatch,
      display-spoof, long chain).
- JSON API mirroring each checker.
- 71 pytest tests across 6 test modules (deterministic, offline).
- Single-file CSS with dark/light support; vanilla JS; zero CDN.
- Bilingual (zh-CN + en) content for every risk and finding.
- README + ARCHITECTURE doc.
