"""GRC interface (placeholder until Phase 3)."""
from flask import Blueprint, render_template

from .auth import role_required

bp = Blueprint("grc", __name__, url_prefix="/grc")


@bp.route("/")
@role_required("grc")
def dashboard():
    return render_template("grc/dashboard.html")
