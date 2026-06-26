"""Safety Hub — a bilingual (zh/en) awareness dashboard for internet & AI risks.

Public surface:
    create_app()        - Flask factory
    INTERNET_RISKS      - 10 internet risk entries
    AI_RISKS            - 10 AI risk entries (mirrors OWASP LLM Top 10)
    checkers            - url, password, prompt, email_header modules
    i18n                - translation helpers
"""
from __future__ import annotations

from flask import Flask, g, request

from . import i18n
from .data import internet as internet_data
from .data import ai as ai_data


__all__ = ["create_app", "INTERNET_RISKS", "AI_RISKS", "i18n"]


# Re-export at package level so tests / scripts can import a single namespace.
INTERNET_RISKS = internet_data.RISKS
AI_RISKS = ai_data.RISKS


def create_app() -> Flask:
    """Flask app factory. Keeps the module side-effect free for tests."""
    app = Flask(
        __name__,
        static_folder="static",
        template_folder="templates",
    )
    app.config["JSON_AS_ASCII"] = False  # keep Chinese readable in JSON responses
    app.config["LANGUAGES"] = i18n.SUPPORTED
    app.config["DEFAULT_LANG"] = i18n.DEFAULT

    # Register routes on the new app instance.
    from .routes import register_routes
    register_routes(app)

    # Inject the active language + translation helper into every template.
    @app.before_request
    def _resolve_lang() -> None:
        g.lang = i18n.pick_lang(
            query_lang=request.args.get("lang"),
            cookie_lang=request.cookies.get("lang"),
            accept_language=request.headers.get("Accept-Language"),
        )

    @app.context_processor
    def _inject_i18n() -> dict:
        return {
            "lang": getattr(g, "lang", i18n.DEFAULT),
            "i18n": i18n,  # expose the full module so templates can pull VERDICTS / SEVERITIES / etc.
            "t": i18n.t,
            "verdict_label": i18n.verdict_label,
            "severity_label": i18n.severity_label,
            "password_level_label": i18n.password_level_label,
            "supported_langs": i18n.SUPPORTED,
        }

    return app
