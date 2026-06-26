"""Flask routes for the Safety Hub.

Pages (server-rendered, all honour the active language):
    /                       - landing dashboard
    /internet               - 10 internet risks
    /ai                     - 10 AI risks
    /check/url              - URL safety checker
    /check/password         - password strength analyser
    /check/prompt           - prompt-injection detector
    /check/email            - email header (SPF/DKIM/DMARC) syntax check
    /about                  - about page
    /set_lang/<lang>        - set the lang cookie and redirect back

JSON API (each accepts `?lang=zh|en` and returns translated findings):
    POST /api/check/url
    POST /api/check/password
    POST /api/check/prompt
    POST /api/check/email
    GET  /api/risks/<category>     category in {internet, ai}
"""
from __future__ import annotations

from flask import Flask, g, jsonify, redirect, render_template, request, url_for

from . import i18n
from .checkers import email_header, password, prompt_injection, url
from .data import ai as ai_data
from .data import internet as internet_data


LANG_COOKIE_NAME = "lang"
LANG_COOKIE_MAX_AGE = 60 * 60 * 24 * 365  # 1 year


def _lang_for_request() -> str:
    """Resolve the active language for the current request, with explicit
    override via ?lang=xx taking priority over the cookie."""
    explicit = request.args.get("lang") or (request.get_json(silent=True) or {}).get("lang")
    return i18n.pick_lang(
        query_lang=explicit,
        cookie_lang=request.cookies.get(LANG_COOKIE_NAME),
        accept_language=request.headers.get("Accept-Language"),
    )


def _set_lang_cookie(response):
    """Set the lang cookie on any response if the request had ?lang=xx."""
    explicit = request.args.get("lang")
    if explicit and i18n.normalize(explicit) in i18n.SUPPORTED:
        response.set_cookie(
            LANG_COOKIE_NAME,
            i18n.normalize(explicit),
            max_age=LANG_COOKIE_MAX_AGE,
            samesite="Lax",
        )
    return response


def register_routes(app: Flask) -> None:
    @app.after_request
    def _attach_lang_cookie(response):
        return _set_lang_cookie(response)

    # ------------------------------------------------------------ pages --

    @app.get("/")
    def index():
        return render_template(
            "index.html",
            internet_count=len(internet_data.RISKS),
            ai_count=len(ai_data.RISKS),
            lang=_lang_for_request(),
        )

    @app.get("/internet")
    def internet_page():
        return render_template(
            "internet.html",
            risks=internet_data.RISKS,
            lang=_lang_for_request(),
        )

    @app.get("/ai")
    def ai_page():
        return render_template(
            "ai.html",
            risks=ai_data.RISKS,
            lang=_lang_for_request(),
        )

    @app.get("/check/url")
    def check_url_page():
        return render_template("checker_url.html", lang=_lang_for_request())

    @app.get("/check/password")
    def check_password_page():
        return render_template("checker_password.html", lang=_lang_for_request())

    @app.get("/check/prompt")
    def check_prompt_page():
        return render_template("checker_prompt.html", lang=_lang_for_request())

    @app.get("/check/email")
    def check_email_page():
        return render_template("checker_email.html", lang=_lang_for_request())

    @app.get("/about")
    def about_page():
        return render_template("about.html", lang=_lang_for_request())

    # ------------------------------------------------------ lang switcher

    @app.get("/set_lang/<lang>")
    def set_lang(lang: str):
        target = i18n.normalize(lang)
        # Redirect back to the referer if same-origin, else home.
        referer = request.headers.get("Referer", "")
        if referer:
            # Strip any existing ?lang= from the referer
            from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
            parts = urlsplit(referer)
            q = [(k, v) for (k, v) in parse_qsl(parts.query) if k != "lang"]
            # If the referer is a path on our own host, use it. Otherwise
            # fall back to the home page.
            if not parts.netloc or parts.netloc == request.host:
                qs = urlencode(q)
                target_url = urlunsplit((parts.scheme, parts.netloc, parts.path, qs, ""))
            else:
                target_url = url_for("index", _external=False)
        else:
            target_url = url_for("index", _external=False)

        resp = redirect(target_url)
        resp.set_cookie(
            LANG_COOKIE_NAME,
            target,
            max_age=LANG_COOKIE_MAX_AGE,
            samesite="Lax",
        )
        return resp

    # ------------------------------------------------------------- JSON API

    @app.post("/api/check/url")
    def api_check_url():
        body = request.get_json(silent=True) or {}
        target_url = (body.get("url") or "").strip()
        if not target_url:
            return jsonify({"error": "url is required"}), 400
        result = url.analyze(target_url)
        lang = _lang_for_request()
        i18n.translate_findings(result.get("findings", []), lang)
        result["lang"] = lang
        return jsonify(result)

    @app.post("/api/check/password")
    def api_check_password():
        body = request.get_json(silent=True) or {}
        pw = body.get("password") or ""
        if not pw:
            return jsonify({"error": "password is required"}), 400
        ctx = {
            "min_length": int(body.get("min_length") or 12),
            "user_inputs": body.get("user_inputs") or [],
        }
        result = password.analyze(pw, ctx)
        lang = _lang_for_request()
        i18n.translate_findings(result.get("findings", []), lang)
        # Translate the password level label
        if "level" in result:
            result["level"] = i18n.password_level_label(result["level"], lang)
        # Translate the suggestions via the structured codes the checker
        # would have wanted to emit. We re-issue them using the codes
        # present in the findings.
        result["suggestions"] = _translate_pw_suggestions(
            result.get("suggestions", []),
            result.get("findings", []),
            lang,
            ctx["min_length"],
        )
        result["lang"] = lang
        return jsonify(result)

    @app.post("/api/check/prompt")
    def api_check_prompt():
        body = request.get_json(silent=True) or {}
        prompt = (body.get("prompt") or "").strip()
        if not prompt:
            return jsonify({"error": "prompt is required"}), 400
        result = prompt_injection.analyze(prompt)
        lang = _lang_for_request()
        i18n.translate_findings(result.get("findings", []), lang)
        result["lang"] = lang
        return jsonify(result)

    @app.post("/api/check/email")
    def api_check_email():
        body = request.get_json(silent=True) or {}
        raw = (body.get("raw") or "").strip()
        if not raw:
            return jsonify({"error": "raw email header is required"}), 400
        result = email_header.analyze(raw)
        lang = _lang_for_request()
        i18n.translate_findings(result.get("findings", []), lang)
        result["lang"] = lang
        return jsonify(result)

    @app.get("/api/risks/<category>")
    def api_risks(category: str):
        if category == "internet":
            return jsonify([r.to_dict() for r in internet_data.RISKS])
        if category == "ai":
            return jsonify([r.to_dict() for r in ai_data.RISKS])
        return jsonify({"error": "unknown category"}), 404


# ---------------------------------------------------------------------------

def _translate_pw_suggestions(
    original: list[str], findings: list[dict], lang: str, min_length: int
) -> list[str]:
    """Map a list of password suggestions into the target language.

    We use the codes on the findings to decide which suggestions apply,
    then re-issue them in the active language from i18n.PASSWORD_SUGGESTIONS.
    """
    codes = {f.get("code") for f in findings}
    table = i18n.PASSWORD_SUGGESTIONS.get(lang, i18n.PASSWORD_SUGGESTIONS[i18n.DEFAULT])
    out: list[str] = []
    if "short" in codes:
        out.append(table["length"].format(n=min_length))
    if "low-diversity" in codes:
        out.append(table["diversity"])
    if "keyboard-walk" in codes or "sequential" in codes:
        out.append(table["patterns"])
    if "repeat" in codes:
        out.append(table["repeats"])
    if "weak-list" in codes:
        out.append(table["weak"])
    if "user-input" in codes:
        out.append(table["personal"])
    if not out:
        out.append(table["ok"])
    return out


# A module-level app is also created on import (mirrors the original
# behaviour) so scripts that do `python -m app.routes` still get a
# working app object.
_default_app = Flask("app", static_folder="static", template_folder="templates")
_default_app.config["JSON_AS_ASCII"] = False
register_routes(_default_app)
