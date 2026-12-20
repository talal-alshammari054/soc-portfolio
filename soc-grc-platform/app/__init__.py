"""SOC-GRC platform: Flask application factory."""
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, session, url_for

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app(test_config=None):
    load_dotenv(PROJECT_ROOT / ".env")

    app = Flask(
        __name__,
        template_folder=str(PROJECT_ROOT / "templates"),
        static_folder=str(PROJECT_ROOT / "static"),
    )

    app_env = os.environ.get("APP_ENV", "production").strip().lower()
    secret_key = os.environ.get("SECRET_KEY")
    app.config.from_mapping(
        APP_ENV=app_env,
        SECRET_KEY=secret_key,
        DATABASE=str(PROJECT_ROOT / "instance" / "platform.db"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    )
    test_config = test_config or {}
    app.config.update(test_config)
    if "SESSION_COOKIE_SECURE" not in test_config:
        app.config["SESSION_COOKIE_SECURE"] = app.config["APP_ENV"] == "production"

    if not app.config["SECRET_KEY"]:
        if app.config["APP_ENV"] == "production":
            raise RuntimeError("SECRET_KEY must be set in production.")
        # Development only: a random key per run (sessions reset on restart).
        app.config["SECRET_KEY"] = secrets.token_hex(32)

    from . import auth, csrf, db, grc, i18n, soc

    db.init_app(app)
    csrf.init_app(app)
    i18n.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(soc.bp)
    app.register_blueprint(grc.bp)

    @app.route("/")
    def index():
        role = session.get("role")
        if role == "soc":
            return redirect(url_for("soc.dashboard"))
        if role == "grc":
            return redirect(url_for("grc.dashboard"))
        return redirect(url_for("auth.login"))

    @app.errorhandler(413)
    def too_large(_error):
        flash(i18n.translate("err_too_large"), "error")
        return redirect(url_for("index"))

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("403.html"), 403

    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        return response

    return app
