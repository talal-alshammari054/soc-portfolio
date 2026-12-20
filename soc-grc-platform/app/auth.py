"""Login / logout, password hashing and the role decorator."""
import functools

from flask import (
    Blueprint, abort, current_app, flash, g, redirect, render_template,
    request, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db
from .i18n import safe_next, translate

bp = Blueprint("auth", __name__)

ROLES = ("soc", "grc")
ROLE_HOME = {"soc": "soc.dashboard", "grc": "grc.dashboard"}

# Used when the username does not exist, so both paths take similar time.
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def hash_password(password):
    return generate_password_hash(password)


def create_user(conn, username, password, role, is_demo=False):
    if role not in ROLES:
        raise ValueError(f"Unknown role: {role}")
    conn.execute(
        "INSERT INTO users (username, password_hash, role, is_demo) VALUES (?, ?, ?, ?)",
        (username, hash_password(password), role, 1 if is_demo else 0),
    )
    conn.commit()


def authenticate(username, password):
    """Return the user row, or None. Demo users work in development only."""
    row = get_db().execute(
        "SELECT id, username, password_hash, role, is_demo FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    if row is None:
        check_password_hash(_DUMMY_HASH, password)
        return None
    if not check_password_hash(row["password_hash"], password):
        return None
    if row["is_demo"] and current_app.config["APP_ENV"] != "development":
        return None
    return row


@bp.before_app_request
def load_logged_in_user():
    user_id = session.get("user_id")
    g.user = None
    if user_id is None:
        return
    row = get_db().execute(
        "SELECT id, username, role, is_demo FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    if row is None or (row["is_demo"] and current_app.config["APP_ENV"] != "development"):
        session.clear()
        return
    g.user = row


def login_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            flash(translate("login_required"))
            return redirect(url_for("auth.login", next=request.path))
        return view(**kwargs)
    return wrapped


def role_required(role):
    """Allow only users with this role; any other logged-in role gets 403."""
    def decorator(view):
        @functools.wraps(view)
        @login_required
        def wrapped(**kwargs):
            if g.user["role"] != role:
                abort(403)
            return view(**kwargs)
        return wrapped
    return decorator


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for(ROLE_HOME[g.user["role"]]))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = authenticate(username, password) if username and password else None
        if user is None:
            flash(translate("invalid_login"))
            return render_template("login.html"), 401
        lang = session.get("lang")
        session.clear()  # new session on login (prevents session fixation)
        if lang:
            session["lang"] = lang
        session["user_id"] = user["id"]
        session["role"] = user["role"]
        target = safe_next(request.args.get("next"))
        return redirect(target or url_for(ROLE_HOME[user["role"]]))
    return render_template("login.html")


@bp.route("/logout", methods=["POST"])
def logout():
    lang = session.get("lang")
    session.clear()
    if lang:
        session["lang"] = lang
    flash(translate("logged_out"))
    return redirect(url_for("auth.login"))
