"""GRC interface: plain-language incidents, controls, requests, notes and the risk register."""
import logging

from flask import (
    Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for,
)

from . import grc_store
from . import incidents as store
from . import report as report_mod
from .auth import role_required
from .db import get_db
from .i18n import current_lang, translate
from .translation import (
    REQUEST_TYPES, all_controls, control_name, request_label, request_to_technical,
)

bp = Blueprint("grc", __name__, url_prefix="/grc")
log = logging.getLogger(__name__)

TITLE_LIMIT = 200


def _incident_or_404(incident_id):
    incident = store.get_incident(get_db(), incident_id)
    if incident is None:
        abort(404)
    return incident


@bp.app_context_processor
def grc_helpers():
    return {"control_name": lambda cid: control_name(cid, current_lang())}


@bp.route("/")
@role_required("grc")
def dashboard():
    conn = get_db()
    lang = current_lang()
    incidents = store.list_incidents(conn)
    views = store.business_views(conn, [inc["id"] for inc in incidents], lang)
    cards = [{"incident": inc, "business": views.get(inc["id"])} for inc in incidents]
    return render_template(
        "grc/dashboard.html",
        cards=cards,
        summary=store.summary(conn),
        risk_summary=grc_store.risk_summary(conn),
    )


@bp.route("/incidents/<int:incident_id>")
@role_required("grc")
def incident(incident_id):
    inc = _incident_or_404(incident_id)
    lang = current_lang()
    business = store.business_views(get_db(), [incident_id], lang).get(incident_id)
    return render_template(
        "grc/incident.html",
        incident=inc,
        business=business,
        risks=grc_store.risks_for_incident(get_db(), incident_id),
        request_types=[(key, request_label(key, lang)) for key in REQUEST_TYPES],
        controls=all_controls(),
        severities=grc_store.RISK_SEVERITIES,
    )


@bp.route("/incidents/<int:incident_id>/requests", methods=["POST"])
@role_required("grc")
def create_request(incident_id):
    inc = _incident_or_404(incident_id)
    request_type = request.form.get("request_type", "")
    if request_type not in REQUEST_TYPES:
        abort(400)
    note = grc_store.clean_text(request.form.get("note"))
    if request_type == "other" and not note:
        flash(translate("err_request_note"), "error")
        return redirect(url_for("grc.incident", incident_id=incident_id))
    label = request_label(request_type, current_lang())
    request_text = f"{label}\n{note}" if note else label
    technical = request_to_technical(request_type, inc, note)
    task_id = store.create_task(get_db(), request_text, technical, incident_id=incident_id,
                                created_by=g.user["id"], request_type=request_type)
    flash(translate("request_sent", id=task_id))
    return redirect(url_for("grc.incident", incident_id=incident_id))


@bp.route("/incidents/<int:incident_id>/notes", methods=["POST"])
@role_required("grc")
def add_note(incident_id):
    _incident_or_404(incident_id)
    body = grc_store.clean_text(request.form.get("body"))
    if not body:
        flash(translate("err_empty_note"), "error")
    else:
        grc_store.add_note(get_db(), incident_id, g.user["id"], body)
        flash(translate("note_added"))
    return redirect(url_for("grc.incident", incident_id=incident_id))


def _risk_from_form(incident_id=None):
    title = grc_store.clean_text(request.form.get("title"), TITLE_LIMIT, single_line=True)
    control_id = request.form.get("control_id", "")
    severity = request.form.get("severity", "")
    recommendation = grc_store.clean_text(request.form.get("recommendation"))
    valid_controls = {c["id"] for c in all_controls()}
    if control_id not in valid_controls or severity not in grc_store.RISK_SEVERITIES:
        abort(400)
    if not title or not recommendation:
        flash(translate("err_risk_fields"), "error")
        return None
    return grc_store.create_risk(get_db(), title, control_id, severity, recommendation,
                                 g.user["id"], incident_id=incident_id)


@bp.route("/incidents/<int:incident_id>/risks", methods=["POST"])
@role_required("grc")
def add_incident_risk(incident_id):
    _incident_or_404(incident_id)
    risk_id = _risk_from_form(incident_id)
    if risk_id:
        flash(translate("risk_added", id=risk_id))
    return redirect(url_for("grc.incident", incident_id=incident_id))


@bp.route("/risks")
@role_required("grc")
def risks():
    return render_template(
        "grc/risks.html",
        risks=grc_store.list_risks(get_db()),
        controls=all_controls(),
        severities=grc_store.RISK_SEVERITIES,
        statuses=grc_store.RISK_STATUSES,
    )


@bp.route("/risks", methods=["POST"])
@role_required("grc")
def add_risk():
    risk_id = _risk_from_form()
    if risk_id:
        flash(translate("risk_added", id=risk_id))
    return redirect(url_for("grc.risks"))


@bp.route("/risks/<int:risk_id>", methods=["POST"])
@role_required("grc")
def update_risk(risk_id):
    status = request.form.get("status", "")
    if status not in grc_store.RISK_STATUSES:
        abort(400)
    recommendation = grc_store.clean_text(request.form.get("recommendation"))
    if not recommendation:
        flash(translate("err_risk_fields"), "error")
        return redirect(url_for("grc.risks"))
    if not grc_store.update_risk(get_db(), risk_id, status, recommendation, g.user["id"]):
        abort(404)
    flash(translate("risk_updated", id=risk_id))
    return redirect(url_for("grc.risks"))


@bp.route("/requests")
@role_required("grc")
def requests_list():
    return render_template("grc/requests.html", tasks=store.list_tasks(get_db()))


@bp.route("/report")
@role_required("grc")
def report():
    """Printable HTML report: always available, and the fallback when PDF fails."""
    lang = current_lang()
    return render_template("grc/report.html", report=report_mod.build_report(get_db(), lang),
                           pdf_available=report_mod.pdf_available())


@bp.route("/report.pdf")
@role_required("grc")
def report_pdf():
    lang = current_lang()
    if not report_mod.pdf_available():
        flash(translate("report_pdf_unavailable"), "error")
        return redirect(url_for("grc.report"))
    data = report_mod.build_report(get_db(), lang)
    try:
        pdf = report_mod.render_pdf(data)
    except Exception:  # any PDF failure falls back to the printable HTML report
        log.exception("PDF report failed; falling back to HTML")
        flash(translate("report_pdf_unavailable"), "error")
        return redirect(url_for("grc.report"))
    filename = f"grc-report-{data['lang']}.pdf"
    return Response(pdf, mimetype="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
    })
