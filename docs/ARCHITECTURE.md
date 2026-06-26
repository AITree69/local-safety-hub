# Architecture

## Goals

1. **Local-first** — never make outbound network requests. The user is
   often pasting *the very thing they don't trust* into the tool; sending
   that anywhere is the wrong default.
2. **Auditable** — every checker is a single Python file with no
   external dependencies. A reader can confirm "this is all it does" in
   200 lines.
3. **Educational** — risks come with real-world examples and references
   to authoritative catalogues (OWASP, CWE, MITRE ATT&CK).
4. **Bilingual** — primary content in Chinese, English mirror. Most
   security tooling ignores zh-CN speakers; this is a small fix.
5. **Zero CDN** — no jQuery, no Bootstrap, no Tailwind. Single CSS file,
   vanilla JS. The app must run on a corporate network with the egress
   firewall on.

## Non-goals

- Not a password manager. Not a vulnerability scanner. Not a SIEM.
- Not a replacement for human security review.
- Not a model. The checkers are 200 lines of regex / heuristics each.
- Not "smart" — false positives are accepted in exchange for being
  explainable. Every finding has a `code` and a `message`.

## Module boundaries

```
┌────────────────────────────────────────────────────────────┐
│                       Browser (UI)                          │
│  vanilla JS  ──  fetch()  ──>  /api/check/...               │
└────────────┬───────────────────────────────────────────────┘
             │
             ▼
┌────────────────────────────────────────────────────────────┐
│                       Flask app                             │
│   routes.py        ── pure HTTP plumbing, no logic          │
│   data/            ── risk catalogues (10 + 10, immutable)  │
│   checkers/        ── one module per surface                │
│      url.py        ── URL safety                            │
│      password.py   ── password strength                     │
│      prompt_*.py   ── prompt-injection detection            │
│      email_*.py    ── email-header analysis                 │
└────────────────────────────────────────────────────────────┘
```

The checkers know nothing about Flask, JSON, or HTTP. They take a
string and return a dict. The route layer is the only thing that
talks to the outside world.

## Checker design

Each checker follows the same pattern:

```python
def analyze(input: str, ctx: dict | None = None) -> dict:
    """Return: {score, verdict, findings:[{severity, code, message}], ...}"""
```

- **`score`** — 0..100, higher = safer.
- **`verdict`** — `safe` / `suspicious` / `risky` / `dangerous`.
  Thresholds are set per-checker; the cutoffs are intentionally coarse
  so users don't over-trust the score.
- **`findings`** — list of `{severity, code, message}`. The UI shows
  these in a left-bordered list. `code` is a stable slug the user can
  look up; `message` is human-readable Chinese.
- **No side effects** — pure function, deterministic, no I/O.

### Why heuristic, not ML?

A model-based detector is the obvious upgrade, but it has three
problems for this use case:

1. **Privacy** — by definition, a model is on someone else's computer.
2. **Auditability** — a regex pattern you can grep is auditable; a
   7B-parameter model is not.
3. **Reproducibility** — the same input must give the same output
   forever, so users can build intuition. Model-based detectors
   drift.

The path forward is a **third option**: keep the heuristic engine as
the source of truth, and add an *optional* LLM "second opinion"
behind a clear UI switch — never the primary signal.

## Frontend

- **No build step** — HTML + CSS + JS, edited in place, served by
  Flask's static handler.
- **Dark mode by default**, with a `prefers-color-scheme: light`
  override. Most developer / security tooling lives in dark.
- **Per-checker JS file** — `app.js` has shared helpers (chips,
  escape, JSON fetch). Each checker page has its own 30-line glue.
- **No client-side routing** — every "page" is a full server render.
  This is intentional; we want URLs to be cacheable, shareable, and
  to work without JS.

## Data layer

Risks are dataclasses, not JSON. The dataclass has
`to_dict()` so the JSON API can serialise them with one line. Each
risk has Chinese and English versions of every string — we do not
auto-translate, because mistranslating "DAN jailbreak" or
"pass-the-hash" is worse than missing it in one language.

## Testing

71 tests across:

- **`test_app.py`** (13) — Flask integration: page renders, JSON API
  endpoints, error cases.
- **`test_data.py`** (8) — risk catalogue integrity: count, unique IDs,
  bilingual coverage, OWASP LLM Top 10 presence.
- **`test_url.py`** (14) — URL checker: HTTPS, IDN, typosquat,
  shortener, TLD, userinfo, etc.
- **`test_password.py`** (13) — password checker: weak list, entropy,
  keyboard walk, user-input, etc.
- **`test_prompt_injection.py`** (13) — injection detector: direct,
  indirect, role, jailbreak, Chinese variants.
- **`test_email_header.py`** (9) — email-header analyser: SPF/DKIM,
  display-spoof, replyto mismatch, long chains.

Tests are deterministic, offline, and < 1 second. The longest module
runs in 30ms.

## Extending

To add a new risk:

1. Open `app/data/internet.py` or `app/data/ai.py`.
2. Append a `Risk(...)` entry to `RISKS`.
3. (Tests) Update `test_data.py` if you change the count.

To add a new checker:

1. Create `app/checkers/<name>.py` with an `analyze(input, ctx=None)`
   function.
2. Add a route in `app/routes.py`.
3. Add a template under `app/templates/`.
4. Add a `static/js/checker_<name>.js` glue.
5. Add tests under `tests/test_<name>.py`.

To deploy:

- `gunicorn -w 2 -b 127.0.0.1:5000 "app:create_app()"` for
  production. (Don't expose publicly without rate-limiting and a
  reverse proxy.)
- For "ship as a single binary" use PyInstaller + the static folder.
  Not done in this version; the assumption is `python run.py` on
  the user's own machine.
