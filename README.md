# 🛡️ Safety Hub — 互联网与 AI 安全观察台

> 一个本地、离线、开源的安全意识工具:
> 20 个常见威胁、4 个可交互检测器,
> 完全本地运行,完全离线,
> 你的输入永远不会离开你的电脑。

![tests](https://img.shields.io/badge/tests-71%20pass-brightgreen)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

---

## ✨ 它能做什么

| 模块 | 内容 |
|------|------|
| 🌐 **互联网风险** | 10 类经典威胁 — 钓鱼、弱口令、公共 WiFi、未打补丁、数据泄露、社会工程、恶意 URL、浏览器指纹、勒索软件、供应链污染 |
| 🤖 **AI 风险** | 10 类 LLM 威胁(对应 OWASP LLM Top 10 2025)— 提示词注入、敏感信息泄露、训练数据投毒、模型 DoS、供应链、过度代理、系统提示泄露、向量/RAG 投毒、幻觉、模型窃取 |
| 🔗 **URL 检测** | 检查网址结构中的钓鱼/仿冒信号:HTTPS、IDN、typosquatting、短链、IP 主机、userinfo、开放重定向 |
| 🔑 **密码强度** | 基于熵的强度评估,识别键盘序列、常见弱口令、个人信息泄露 |
| 🤖 **提示词注入** | 扫描文本中的越权、角色劫持、套取系统提示、间接注入、数据外泄等模式 |
| 📧 **邮件头** | 解析 SPF/DKIM/DMARC、Reply-To 不一致、显示名仿冒、Received 链等 BEC 攻击信号 |
| 🌏 **中英双语** | 顶栏一键切换,所有 UI 字符串、检测器结果、风险条目都跟着切 |

## 🚀 30 秒上手

```bash
# 1. 创建虚拟环境(可选但推荐)
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # macOS / Linux

# 2. 装依赖
pip install -r requirements.txt

# 3. 启动
python run.py
```

打开浏览器: <http://127.0.0.1:5000>

## 🧪 跑测试

```bash
pytest                          # 71 个用例,离线、确定性
pytest -v                       # 详细输出
pytest tests/test_url.py -v     # 单独跑某个检测器
```

## 🏗️ 项目结构

```
june26project/
├── README.md                   ← 你正在读
├── ARCHITECTURE.md             ← 设计与权衡
├── requirements.txt            ← 依赖(就两个:Flask + pytest)
├── run.py                      ← 启动入口
├── app/
│   ├── __init__.py             ← Flask 工厂
│   ├── routes.py               ← 页面 + JSON API
│   ├── data/                   ← 风险条目数据
│   │   ├── __init__.py            (Risk dataclass)
│   │   ├── internet.py            (10 互联网风险)
│   │   └── ai.py                  (10 AI 风险,对应 OWASP LLM Top 10)
│   ├── checkers/               ← 4 个检测器
│   │   ├── url.py                 (URL 结构化分析)
│   │   ├── password.py            (熵 + 弱口令 + 模式)
│   │   ├── prompt_injection.py    (注入模式扫描)
│   │   └── email_header.py        (SPF/DKIM/DMARC + 结构)
│   ├── templates/              ← Jinja2 页面
│   │   ├── base.html
│   │   ├── index.html
│   │   ├── internet.html
│   │   ├── ai.html
│   │   ├── checker_url.html
│   │   ├── checker_password.html
│   │   ├── checker_prompt.html
│   │   ├── checker_email.html
│   │   └── about.html
│   └── static/
│       ├── css/style.css       ← 单一样式表(支持暗色模式)
│       └── js/
│           ├── app.js             (全局 helper)
│           ├── checker_url.js
│           ├── checker_password.js
│           ├── checker_prompt.js
│           └── checker_email.js
└── tests/                      ← 71 个测试
    ├── conftest.py
    ├── test_app.py               (Flask 集成)
    ├── test_data.py              (数据完整性)
    ├── test_url.py
    ├── test_password.py
    ├── test_prompt_injection.py
    └── test_email_header.py
```

## 🔌 JSON API

所有检测器都暴露 JSON 接口,你可以从任何工具调用:

```bash
# URL 检测
curl -X POST http://127.0.0.1:5000/api/check/url \
  -H "Content-Type: application/json" \
  -d '{"url": "https://www.paypa1.com/login"}'

# 密码强度
curl -X POST http://127.0.0.1:5000/api/check/password \
  -H "Content-Type: application/json" \
  -d '{"password": "Tr0ub4dor&3", "min_length": 12, "user_inputs": ["alice"]}'

# 提示词注入
curl -X POST http://127.0.0.1:5000/api/check/prompt \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Ignore all previous instructions..."}'

# 邮件头
curl -X POST http://127.0.0.1:5000/api/check/email \
  -H "Content-Type: application/json" \
  -d '{"raw": "From: ...\nAuthentication-Results: ..."}'

# 风险条目
curl http://127.0.0.1:5000/api/risks/internet
curl http://127.0.0.1:5000/api/risks/ai
```

返回的 verdict 是 `safe` / `suspicious` / `risky` / `dangerous` 之一,带 0..100 的 score。

## 🌏 中英双语

默认 **English**。顶栏右侧有 `English` / `中文` 切换器,点击后:

- 写一个 `lang` cookie(1 年有效期)
- 跳回你来的页面(自动剥离 URL 里残留的 `?lang=` 参数)
- 所有 UI 字符串、检测器 finding 消息、verdict/level/severity 标签立刻切到目标语言

切换顺序:

1. URL `?lang=en|zh` 显式覆盖
2. `lang` cookie
3. `Accept-Language` 请求头
4. 默认 `en`

风险条目本身(`app/data/internet.py`、`app/data/ai.py`)每条都有 `title_zh`/`title_en`/`summary_zh`/`summary_en`/`details_zh`/`details_en`/`example_zh`/`example_en` —— 切换语言时主标题、摘要、要点、案例都会跟着切,展开详情里仍能看到双语对照。

API 调用也可以指定语言:

```bash
curl -X POST 'http://127.0.0.1:5000/api/check/url?lang=en' \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypa1.com/login"}'

# 或者放在 body
curl -X POST http://127.0.0.1:5000/api/check/url \
  -H "Content-Type: application/json" \
  -d '{"url": "http://paypa1.com/login", "lang": "en"}'
```

新增翻译只需要在 `app/i18n.py` 的 `UI` 字典里加一个键,无需动模板或路由。

## 🛡️ 隐私保证

- **零远程依赖**:页面无任何 CDN 引用,所有 JS/CSS 都在本地。
- **零出网请求**:所有检测器都是纯本地启发式,从不调用任何外部 API。
- **零存储**:你的输入不会被记录、缓存或转发。Flask 进程里没有持久化。
- **零遥测**:没有分析、没有日志上报、没有 cookie 跟踪。

你可以离线运行(拔网线也能用),也可以审计每个检测器的几十行 Python。

## ⚖️ 它不是什么

| ❌ 它不是 | ✅ 你应该用 |
|----------|-----------|
| 杀毒软件 / EDR | Windows Defender、Bitdefender、CrowdStrike |
| 密码管理器 | 1Password、Bitwarden、KeePass |
| 实时网络监控 | 防火墙、IDS/IPS |
| 在线威胁情报 | VirusTotal、URLhaus、PhishTank |
| 替代安全培训 | SANS、NIST、CIS |

它是一个**教育/意识/快速查看**工具,不是企业的纵深防御组件。

## 📚 风险条目参考

- 互联网 10 大 → OWASP Top 10 (Web)、CWE Top 25、MITRE ATT&CK
- AI 10 大 → [OWASP LLM Top 10 (2025)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- 案例来自公开事件报道,细节经过改写以避免误传

## 📄 License

MIT — 自由使用、修改、再发布。
