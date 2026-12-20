"""SOC interface: upload logs, review prioritised incidents and timelines, work on tasks."""
from pathlib import Path

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from . import incidents as store
from .auth import role_required
from .db import get_db
from .detection import analyze
from .i18n import current_lang, translate
from .log_parsers import ALLOWED_EXTENSIONS, LogParseError, parse_upload

bp = Blueprint("soc", __name__, url_prefix="/soc")

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"
SAMPLE_FILES = ("auth_sample.csv", "auth_sample.json", "auth_sample.txt")


def _run_analysis(filename, data):
    try:
        parsed = parse_upload(filename, data)
    except LogParseError as exc:
        flash(translate("err_" + str(exc)), "error")
        return redirect(url_for("soc.dashboard"))
    analysis = analyze(parsed.events)
    safe_name = (secure_filename(filename) or "upload")[:120]
    _upload_id, incident_ids = store.save_analysis(
        get_db(), g.user["id"], safe_name, parsed.fmt, parsed.skipped, analysis)
    flash(translate("analysis_done", events=analysis["events"], alerts=analysis["alerts"],
                    incidents=len(incident_ids), skipped=parsed.skipped))
    return redirect(url_for("soc.dashboard"))


@bp.route("/")
@role_required("soc")
def dashboard():
    conn = get_db()
    return render_template(
        "soc/dashboard.html",
        incidents=store.list_incidents(conn),
        summary=store.summary(conn),
        samples=SAMPLE_FILES,
        extensions=sorted(ALLOWED_EXTENSIONS),
    )


@bp.route("/upload", methods=["POST"])
@role_required("soc")
def upload():
    file = request.files.get("logfile")
    if file is None or not file.filename:
        flash(translate("err_no_file"), "error")
        return redirect(url_for("soc.dashboard"))
    return _run_analysis(file.filename, file.read())


@bp.route("/sample", methods=["POST"])
@role_required("soc")
def sample():
    name = request.form.get("sample", "")
    if name not in SAMPLE_FILES:
        abort(400)
    return _run_analysis(name, (SAMPLE_DIR / name).read_bytes())


@bp.route("/incidents/<int:incident_id>")
@role_required("soc")
def incident(incident_id):
    data = store.get_incident(get_db(), incident_id)
    if data is None:
        abort(404)
    business = store.business_views(get_db(), [incident_id], current_lang()).get(incident_id)
    return render_template("soc/incident.html", incident=data, business=business,
                           task_statuses=store.TASK_STATUSES)


@bp.route("/tasks")
@role_required("soc")
def tasks():
    return render_template("soc/tasks.html", tasks=store.list_tasks(get_db()),
                           task_statuses=store.TASK_STATUSES)


@bp.route("/tasks/<int:task_id>/status", methods=["POST"])
@role_required("soc")
def task_status(task_id):
    status = request.form.get("status", "")
    if status not in store.TASK_STATUSES:
        abort(400)
    if not store.update_task_status(get_db(), task_id, status, g.user["id"]):
        abort(404)
    flash(translate("task_updated", id=task_id))
    back = request.form.get("back")
    if back and back.isdigit():
        return redirect(url_for("soc.incident", incident_id=int(back)))
    return redirect(url_for("soc.tasks"))
