"""SOC interface (placeholder until Phase 2)."""
from flask import Blueprint, render_template

from .auth import role_required

bp = Blueprint("soc", __name__, url_prefix="/soc")


@bp.route("/")
@role_required("soc")
def dashboard():
    return render_template("soc/dashboard.html")
