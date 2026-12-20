"""Minimal CSRF protection: one token per session, checked on every unsafe request."""
import hmac
import secrets

from flask import abort, request, session

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def get_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def init_app(app):
    @app.before_request
    def check_csrf():
        if request.method in SAFE_METHODS:
            return
        expected = session.get("_csrf_token")
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not expected or not sent or not hmac.compare_digest(expected, sent):
            abort(400, description="CSRF token missing or invalid.")

    app.jinja_env.globals["csrf_token"] = get_token
