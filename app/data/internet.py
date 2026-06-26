"""10 internet-side risks (consolidated from OWASP / CWE / MITRE ATT&CK)."""
from __future__ import annotations

from . import Risk


RISKS = [
    Risk(
        id="phishing",
        category="internet",
        severity="high",
        title_zh="钓鱼邮件与短信",
        title_en="Phishing emails & smishing (SMS phishing)",
        summary_zh=(
            "攻击者伪装成银行、快递、HR 或同事,诱导你点击恶意链接、"
            "输入凭据或下载附件,是目前最常见的初始入侵手段。"
        ),
        summary_en=(
            "Attackers impersonate banks, couriers, HR, or colleagues to lure"
            " victims into clicking malicious links, surrendering credentials,"
            " or opening weaponised attachments. The most common initial-access"
            " vector in 2024-2026 incident reports."
        ),
        details_zh=[
            "常见手法:伪造发件人(display name 与真实地址不一致)、紧迫感话术、",
            "短链 + 重定向、HTML 邮件藏图片式追踪像素。",
            "典型话术:'您的账户将在 24 小时内冻结'、'点击验证身份'。",
            "短信钓鱼(smishing)常伪装成快递取件费、ETC 认证、税务通知。",
        ],
        details_en=[
            "Common patterns: display-name spoofing, urgency cues, link shorteners"
            " chained with redirectors, HTML mail with hidden tracking pixels.",
            "Typical lures: 'Your account will be frozen in 24 hours',"
            " 'Click to verify your identity'.",
            "Smishing (SMS phishing) often pretends to be delivery fees, ETC"
            " tolls, or tax-refund notices.",
        ],
        mitre="MITRE ATT&CK T1566; CWE-451",
        example_zh=(
            "发件人显示 'PayPal 安全中心 <service@paypa1.com>' (用数字 1 替 a),"
            "正文催促你 24 小时内点击链接验证。"
        ),
        example_en=(
            "From: 'PayPal Security <service@paypa1.com>' (digit 1 in place of 'a')."
            " Body urges you to 'verify within 24 hours' via a shortened link."
        ),
    ),
    Risk(
        id="weak-passwords",
        category="internet",
        severity="high",
        title_zh="弱口令与密码复用",
        title_en="Weak & reused passwords",
        summary_zh=(
            "短密码、常见词、键盘序列、个人信息生日等是撞库攻击的活靶子。"
            "在多个网站用同一密码更是一处泄露全盘皆崩。"
        ),
        summary_en=(
            "Short passwords, dictionary words, keyboard walks, and personal"
            " dates are easy prey for credential-stuffing. Reusing the same"
            " password across sites means one breach compromises everything."
        ),
        details_zh=[
            "2024 年 RockYou2024 集合泄露约 100 亿条明文凭据。",
            "常见弱口令 Top 20: 123456, qwerty, password, admin, 111111...",
            "正确做法:每个站点 14+ 字符随机密码,使用密码管理器,关键账户开 2FA。",
        ],
        details_en=[
            "The 2024 RockYou2024 compilation leaked ~10 billion plaintext"
            " credentials.",
            "Top-20 common passwords: 123456, qwerty, password, admin, 111111...",
            "Best practice: a unique 14+ character random password per site,"
            " a password manager, and 2FA on every important account.",
        ],
        mitre="CWE-521; CWE-262; ATT&CK T1110",
        example_zh="用户名 alice@example.com 配 123456,撞库 0.3 秒就被命中。",
        example_en=(
            "User 'alice@example.com' with password '123456' is cracked in ~0.3s"
            " against the RockYou2024 wordlist."
        ),
    ),
    Risk(
        id="public-wifi",
        category="internet",
        severity="medium",
        title_zh="公共 WiFi 与中间人攻击",
        title_en="Public WiFi & man-in-the-middle (MITM)",
        summary_zh=(
            "咖啡店、酒店、机场的开放 WiFi 容易被架设同名热点或 ARP 欺骗,"
            "未加密的 HTTP 流量会被完整窥探。"
        ),
        summary_en=(
            "Open WiFi at cafes, hotels, and airports is easy to spoof or"
            " ARP-poison. Unencrypted HTTP traffic is fully visible to anyone"
            " on the same segment."
        ),
        details_zh=[
            "恶意热点常叫 'Starbucks_Free'、'Airport_Wifi' 这类熟名字。",
            "HTTPS 仍可被 SSL stripping(强制降级到 HTTP)或伪造证书。",
            "对策:出门用手机 4G/5G 热点,或自建 WireGuard 隧道,关闭自动连接。",
        ],
        details_en=[
            "Rogue APs often use familiar SSIDs: 'Starbucks_Free',"
            " 'Airport_Wifi', etc.",
            "HTTPS is not bulletproof: SSL stripping downgrades you to HTTP,"
            " and bogus CAs still pass naive validation.",
            "Mitigations: phone hotspot or your own WireGuard tunnel;"
            " disable auto-connect on saved networks.",
        ],
        mitre="ATT&CK T1557; CWE-319",
        example_zh=(
            "在机场连上 'Free_Airport_WiFi' 后,登录页跳到 HTTP,攻击者截获"
            "你的 session cookie 直接登录。"
        ),
        example_en=(
            "On airport 'Free_Airport_WiFi' the login page silently drops to"
            " HTTP, the attacker harvests your session cookie, and replays it"
            " to log in as you."
        ),
    ),
    Risk(
        id="unpatched",
        category="internet",
        severity="high",
        title_zh="不及时打补丁 / 零日漏洞",
        title_en="Unpatched software & zero-day exploits",
        summary_zh=(
            "操作系统、浏览器、办公软件、IoT 固件只要有一项长期不更新,"
            "就会被已知漏洞武器化甚至零日直接打穿。"
        ),
        summary_en=(
            "Any single outdated OS, browser, office suite, or IoT firmware"
            " is weaponisable against you — known CVE, and even zero-days,"
            " hit the lowest-hanging fruit first."
        ),
        details_zh=[
            "Log4Shell (CVE-2021-44228) 在披露一年后仍有大量未修复实例。",
            "常见薄弱点:Java 运行时、Confluence、WordPress 插件、家用路由器。",
            "对策:开启系统自动更新,IT 资产清单 + 漏洞扫描(SCA/SAST),路由器只装厂商最新固件。",
        ],
        details_en=[
            "Log4Shell (CVE-2021-44228) had widespread unpatched instances"
            " over a year after disclosure.",
            "Common weak points: Java runtimes, Confluence, WordPress plugins,"
            " home routers.",
            "Mitigations: enable OS auto-update; keep an asset inventory plus"
            " SCA/SAST scans; keep router firmware up to date.",
        ],
        mitre="CWE-1104; CWE-937",
        example_zh=(
            "一台 2019 年的 Confluence 服务器 2025 年还在用,被勒索软件"
            "通过 CVE-2022-26134 一次性拿下整个域。"
        ),
        example_en=(
            "A 2019-vintage Confluence server, still unpatched in 2025, gets"
            " ransomwared via CVE-2022-26134 — entire AD domain goes with it."
        ),
    ),
    Risk(
        id="data-breach",
        category="internet",
        severity="high",
        title_zh="数据泄露与凭据公开",
        title_en="Data breaches & credential exposure",
        summary_zh=(
            "你的邮箱、密码、手机号、身份证号可能在某个你用过但忘了的网站泄露过,"
            "并已经被挂在暗网论坛反复交易。"
        ),
        summary_en=(
            "Your email, password, phone, or national ID may have leaked from"
            " a forgotten service you once used, and is now being resold on"
            " dark-web forums."
        ),
        details_zh=[
            "用 haveibeenpwned 这类服务自检(他们只返回哈希,不存明文)。",
            "泄露的常见组合:邮箱+明文密码、姓名+手机+身份证、家庭住址。",
            "对策:对所有重要账户启用 2FA,密码管理器生成独立密码,设置泄露告警。",
        ],
        details_en=[
            "Self-check with haveibeenpwned-style services (they return"
            " hashes only — they do not store plaintext).",
            "Common breach payloads: email + plaintext password, name +"
            " phone + national ID, full home address.",
            "Mitigations: 2FA on every important account, manager-generated"
            " unique passwords, breach-alert monitoring.",
        ],
        mitre="CWE-200; ATT&CK T1078",
        example_zh=(
            "邮箱 alice@home.com 在 5 个不同数据泄露中出现,虽然她在所有"
            "重要站点都换了密码,但有一个旧论坛还在用原始密码。"
        ),
        example_en=(
            "alice@home.com appears in 5 different breaches. She has rotated"
            " her password on the important services, but a forgotten forum"
            " still uses the original password."
        ),
    ),
    Risk(
        id="social-engineering",
        category="internet",
        severity="high",
        title_zh="社会工程学",
        title_en="Social engineering",
        summary_zh=(
            "攻击者通过研究你的公开信息(领英、朋友圈、企业黄页)伪造身份,"
            "打电话或在线聊天骗你授权转账、改收款账户、给 VPN 凭据。"
        ),
        summary_en=(
            "Attackers mine your public footprint (LinkedIn, WeChat moments,"
            " corporate directory) to impersonate someone you trust and call"
            " or chat you into authorising a wire transfer, swapping a bank"
            " account, or handing over VPN credentials."
        ),
        details_zh=[
            "典型剧本:假冒 CEO 邮件要求财务紧急付款(BEC, 商业邮件入侵)。",
            "深度伪造语音 (deepfake voice) 已被用于冒充高管,成功率惊人。",
            "对策:大额转账必须二次面对面或电话回拨(用已知号码,不是来电号码)确认。",
        ],
        details_en=[
            "Classic play: CEO-fraud email pushing urgent wire transfer"
            " (Business Email Compromise, BEC).",
            "Deepfake voice has already been used to impersonate executives"
            " with alarming success.",
            "Mitigations: any large transfer requires a second-channel"
            " verification (in-person or a call back to a number you already"
            " have, not the caller ID shown).",
        ],
        mitre="ATT&CK T1656; CWE-1295",
        example_zh=(
            "财务小王收到 'CEO 微信' 要求紧急向某供应商付款 80 万,"
            "语音听起来 99% 像 CEO,只差一个 '回拨座机' 的动作就 80 万没了。"
        ),
        example_en=(
            "CFO 'Wei' gets a WeChat from 'the CEO' asking for an urgent 800k"
            " payment. The voice is 99% right. One missed callback = 800k gone."
        ),
    ),
    Risk(
        id="malicious-urls",
        category="internet",
        severity="high",
        title_zh="恶意 URL / 仿冒域名 / 短链",
        title_en="Malicious URLs / typosquatting / shorteners",
        summary_zh=(
            "g00gle.com、paypa1.com、microsft-login.com 这类高仿域名,加上"
            "短链(bit.ly、t.cn)和 IDN 同形异义字符,普通用户难以分辨。"
        ),
        summary_en=(
            "High-fidelity doppelgangers (g00gle.com, paypa1.com,"
            " microsft-login.com), URL shorteners, and IDN homoglyphs make"
            " it almost impossible for a casual user to tell real from fake."
        ),
        details_zh=[
            "IDN 同形异义:西里尔字母 а 跟拉丁字母 a 视觉上几乎一致。",
            "短链隐藏真实目的站:bit.ly/abcX12 跳转到钓鱼页。",
            "对策:鼠标悬停看真实链接、关键操作手敲域名、使用浏览器安全扩展。",
        ],
        details_en=[
            "IDN homoglyphs: Cyrillic 'а' is visually identical to Latin 'a'.",
            "Shorteners hide the real destination: bit.ly/abcX12 → phish page.",
            "Mitigations: hover to inspect the real link, type the domain"
            " manually for sensitive actions, use a vetted browser safety"
            " extension.",
        ],
        mitre="CWE-1007; CWE-290",
        example_zh="https://www.раypal.com/login  (第二个 'a' 是西里尔字母)",
        example_en=(
            "https://www.\u0440aypal.com/login (the second 'a' is a Cyrillic"
            " character — visually identical to 'p-a-y-p-a-l')."
        ),
    ),
    Risk(
        id="tracking-fingerprint",
        category="internet",
        severity="medium",
        title_zh="浏览器指纹与跨站追踪",
        title_en="Browser fingerprinting & cross-site tracking",
        summary_zh=(
            "广告联盟和数据分析商通过画布指纹、字体指纹、WebGL、UA 等"
            "几十个维度组合,在你不登录的情况下也能唯一标识你。"
        ),
        summary_en=(
            "Ad networks and analytics vendors combine canvas/font/WebGL/UA"
            " signals into a stable fingerprint that uniquely identifies you"
            " — even without logging in."
        ),
        details_zh=[
            "即使你开无痕模式、关 cookie,指纹仍能把多次访问关联起来。",
            "常见追踪者:Google、Meta、ByteDance、广告 DSP、第三方分析。",
            "对策:Firefox 严格保护 / Brave 指纹随机化 / 容器多账号 / uBlock Origin。",
        ],
        details_en=[
            "Even in private mode with cookies off, a fingerprint can link"
            " repeat visits into one profile.",
            "Common trackers: Google, Meta, ByteDance, ad DSPs, third-party"
            " analytics.",
            "Mitigations: Firefox strict protections, Brave fingerprint"
            " randomisation, multi-account containers, uBlock Origin.",
        ],
        mitre="CWE-359; CWE-1281",
        example_zh=(
            "你在一台新电脑访问一个不熟悉的电商,5 分钟后它弹出 '你之前看过的"
            "商品' — 这就是指纹 + 第三方 cookie 同步做到的。"
        ),
        example_en=(
            "You visit a brand-new shop on a brand-new laptop. Five minutes"
            " later it pops 'items you viewed before' — fingerprint plus"
            " third-party cookie sync did that."
        ),
    ),
    Risk(
        id="ransomware",
        category="internet",
        severity="critical",
        title_zh="勒索软件",
        title_en="Ransomware",
        summary_zh=(
            "加密你的全部文件要求比特币/门罗币赎金;近年新增 'double extortion'"
            "(先窃取再加密)和 'RaaS'(勒索软件即服务)模式,门槛极低。"
        ),
        summary_en=(
            "Encrypts your files and demands BTC/XMR. Modern variants add"
            " 'double extortion' (steal then encrypt) and 'RaaS' (ransomware"
            " as a service), making it trivial for low-skill attackers."
        ),
        details_zh=[
            "常见入口:钓鱼邮件附件、暴露的 RDP、未打补丁的 VPN 设备。",
            "LockBit、BlackCat (ALPHV)、Cl0p 是 2024-2025 主流家族。",
            "对策:3-2-1 备份(3 份、2 种介质、1 份离线)、离线快照、最小权限、EDR。",
        ],
        details_en=[
            "Common entry points: phishing attachments, exposed RDP,"
            " unpatched VPN appliances.",
            "LockBit, BlackCat (ALPHV), Cl0p are the dominant 2024-2025"
            " families.",
            "Mitigations: 3-2-1 backups (3 copies, 2 media, 1 offline),"
            " offline snapshots, least-privilege, EDR.",
        ],
        mitre="ATT&CK T1486; CWE-22",
        example_zh=(
            "医院一台暴露在公网的旧版 Confluence 被 LockBit 打穿,4 小时内"
            "全院电子病历被加密,手术排期停摆 3 天。"
        ),
        example_en=(
            "A hospital's internet-exposed, unpatched Confluence gets hit by"
            " LockBit. Within 4 hours every EMR is encrypted; surgery"
            " scheduling is down for 3 days."
        ),
    ),
    Risk(
        id="supply-chain",
        category="internet",
        severity="high",
        title_zh="供应链 / 第三方依赖污染",
        title_en="Supply chain & 3rd-party dependency compromise",
        summary_zh=(
            "SolarWinds、Log4Shell、xz-utils、Polyfill 投毒事件证明:你写得"
            "再安全,一个上游依赖的恶意更新就能直接进入生产。"
        ),
        summary_en=(
            "SolarWinds, Log4Shell, xz-utils backdoor, Polyfill supply-chain"
            " attack: you can write perfect code and a poisoned upstream"
            " update still reaches production."
        ),
        details_zh=[
            "npm、PyPI、RubyGems 上每年都出现 typosquatting 和恶意包。",
            "前端:第三方脚本(广告、分析)被投毒,可读取 cookie、表单数据。",
            "对策:依赖锁文件 + 完整性校验(SBOM、Sigstore)、私有镜像、最小依赖。",
        ],
        details_en=[
            "Every year, npm/PyPI/RubyGems see typosquatting and malicious"
            " package uploads.",
            "Frontend: a poisoned third-party script (ads, analytics) can"
            " exfiltrate cookies and form data.",
            "Mitigations: lockfiles + integrity verification (SBOM, Sigstore),"
            " private mirrors, minimal dependency surface.",
        ],
        mitre="CWE-1357; ATT&CK T1195",
        example_zh=(
            "2024 年 Polyfill.io CDN 被中国公司收购后,域名解析到投毒的"
            "JS,任何引用该 CDN 的网站都在向攻击者发送用户数据。"
        ),
        example_en=(
            "After Polyfill.io's CDN was acquired in 2024 the domain started"
            " serving a poisoned JS bundle — every site that imported it"
            " began exfiltrating user data to the attacker."
        ),
    ),
]
