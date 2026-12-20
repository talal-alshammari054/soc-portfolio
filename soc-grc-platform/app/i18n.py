"""Arabic / English toggle. Arabic (RTL) is the default."""
from urllib.parse import urlparse

from flask import Blueprint, redirect, request, session, url_for

LANGUAGES = ("ar", "en")
DEFAULT_LANG = "ar"

TEXTS = {
    "app_name": {"ar": "منصة SOC و GRC", "en": "SOC-GRC Platform"},
    "login": {"ar": "تسجيل الدخول", "en": "Log in"},
    "logout": {"ar": "تسجيل الخروج", "en": "Log out"},
    "username": {"ar": "اسم المستخدم", "en": "Username"},
    "password": {"ar": "كلمة المرور", "en": "Password"},
    "switch_lang": {"ar": "English", "en": "العربية"},
    "invalid_login": {
        "ar": "اسم المستخدم أو كلمة المرور غير صحيحة.",
        "en": "Invalid username or password.",
    },
    "logged_out": {"ar": "تم تسجيل الخروج.", "en": "You have been logged out."},
    "login_required": {"ar": "سجّل الدخول أولاً.", "en": "Please log in first."},
    "forbidden_title": {"ar": "غير مسموح (403)", "en": "Forbidden (403)"},
    "forbidden_body": {
        "ar": "هذه الصفحة ليست ضمن صلاحيات دورك.",
        "en": "This page is not part of your role.",
    },
    "back_home": {"ar": "العودة إلى صفحتي", "en": "Back to my page"},
    "role_soc": {"ar": "محلل SOC", "en": "SOC analyst"},
    "role_grc": {"ar": "مسؤول GRC", "en": "GRC officer"},
    "soc_title": {"ar": "واجهة مركز العمليات الأمنية (SOC)", "en": "SOC interface"},
    "soc_placeholder": {
        "ar": "ارفع سجلات الدخول، وراجع الحوادث مرتبة حسب الأولوية، ونفّذ المهام القادمة من فريق GRC.",
        "en": "Upload logon logs, review incidents by priority and work on tasks from the GRC team.",
    },
    "grc_title": {"ar": "واجهة الحوكمة والمخاطر والالتزام (GRC)", "en": "GRC interface"},
    "grc_placeholder": {
        "ar": "الحوادث الأمنية بلغة واضحة: ماذا حدث، ولماذا يهم، وما المطلوب، مع الضابط المرتبط بكل حادثة.",
        "en": "Security incidents in plain language: what happened, why it matters and what to do, with the related control.",
    },
    "demo_note": {
        "ar": "بيئة تجريبية ببيانات وهمية فقط.",
        "en": "Demo environment with fictional data only.",
    },
}

TEXTS.update({
    # navigation and common
    "nav_incidents": {"ar": "الحوادث", "en": "Incidents"},
    "nav_tasks": {"ar": "المهام التقنية", "en": "Technical tasks"},
    "not_found": {"ar": "غير موجود", "en": "Not found"},
    "none": {"ar": "لا يوجد", "en": "None"},
    "back": {"ar": "رجوع", "en": "Back"},
    # upload
    "upload_title": {"ar": "رفع سجل وتحليله", "en": "Upload and analyse a log"},
    "upload_help": {
        "ar": "الصيغ المقبولة: {exts}. الحد الأقصى 5 ميجابايت. الملف يُحلَّل في الذاكرة ولا يُحفظ؛ تُحفظ النتائج فقط.",
        "en": "Accepted formats: {exts}. Max 5 MB. The file is analysed in memory and not stored; only the results are saved.",
    },
    "upload_btn": {"ar": "حلّل الملف", "en": "Analyse file"},
    "sample_title": {"ar": "أو جرّب بيانات تجريبية", "en": "Or try demo data"},
    "analysis_done": {
        "ar": "تم التحليل: {events} حدث، {alerts} تنبيه، {incidents} حادثة جديدة (أسطر متجاهلة: {skipped}).",
        "en": "Analysis done: {events} events, {alerts} alerts, {incidents} new incidents (lines skipped: {skipped}).",
    },
    "err_no_file": {"ar": "اختر ملفاً أولاً.", "en": "Choose a file first."},
    "err_bad_extension": {"ar": "صيغة الملف غير مدعومة.", "en": "This file type is not supported."},
    "err_not_utf8": {"ar": "الملف ليس نصاً بترميز UTF-8.", "en": "The file is not UTF-8 text."},
    "err_empty_file": {"ar": "الملف فارغ.", "en": "The file is empty."},
    "err_empty_csv": {"ar": "ملف CSV بدون عناوين أعمدة.", "en": "The CSV file has no header row."},
    "err_bad_json": {"ar": "ملف JSON غير صالح أو بصيغة غير متوقعة.", "en": "Invalid or unexpected JSON."},
    "err_bad_xml": {"ar": "ملف XML غير صالح.", "en": "Invalid XML."},
    "err_xml_dtd": {"ar": "ملفات XML التي تحتوي DTD غير مسموحة.", "en": "XML files with a DTD are not allowed."},
    "err_no_events": {"ar": "لم يُعثر على أحداث دخول قابلة للقراءة.", "en": "No readable logon events were found."},
    "err_too_many_events": {"ar": "عدد الأحداث كبير جداً (الحد 50,000).", "en": "Too many events (limit 50,000)."},
    "err_too_large": {"ar": "الملف أكبر من 5 ميجابايت.", "en": "The file is larger than 5 MB."},
    # summary
    "stat_incidents": {"ar": "الحوادث", "en": "Incidents"},
    "stat_critical": {"ar": "حرجة", "en": "Critical"},
    "stat_high": {"ar": "عالية", "en": "High"},
    "stat_medium": {"ar": "متوسطة", "en": "Medium"},
    "stat_open_tasks": {"ar": "مهام مفتوحة", "en": "Open tasks"},
    "no_incidents": {"ar": "لا توجد حوادث بعد. ارفع سجلاً أو جرّب البيانات التجريبية.", "en": "No incidents yet. Upload a log or try the demo data."},
    # incident fields
    "incident": {"ar": "الحادثة", "en": "Incident"},
    "priority": {"ar": "الأولوية", "en": "Priority"},
    "severity": {"ar": "الخطورة", "en": "Severity"},
    "source_ip": {"ar": "عنوان المصدر", "en": "Source IP"},
    "location": {"ar": "الموقع", "en": "Location"},
    "users": {"ar": "الحسابات", "en": "Accounts"},
    "hosts": {"ar": "الأجهزة", "en": "Hosts"},
    "ips": {"ar": "العناوين", "en": "IPs"},
    "first_seen": {"ar": "البداية", "en": "First seen"},
    "last_seen": {"ar": "النهاية", "en": "Last seen"},
    "alerts": {"ar": "التنبيهات", "en": "Alerts"},
    "events": {"ar": "الأحداث", "en": "Events"},
    "count": {"ar": "العدد", "en": "Count"},
    "details": {"ar": "تفاصيل تقنية", "en": "Technical details"},
    "timeline": {"ar": "الخط الزمني التقني", "en": "Technical timeline"},
    "time": {"ar": "الوقت", "en": "Time"},
    "event": {"ar": "الحدث", "en": "Event"},
    "user": {"ar": "الحساب", "en": "Account"},
    "host": {"ar": "الجهاز", "en": "Host"},
    "logon_type": {"ar": "نوع الدخول", "en": "Logon type"},
    "reason": {"ar": "السبب", "en": "Reason"},
    "tags": {"ar": "التنبيهات المرتبطة", "en": "Linked alerts"},
    "priority_why": {"ar": "سبب الأولوية", "en": "Why this priority"},
    "factor_type": {"ar": "نوع التنبيه", "en": "Alert type"},
    "factor_frequency": {"ar": "التكرار (عدد الأحداث)", "en": "Frequency (events)"},
    "factor_time": {"ar": "التوقيت", "en": "Time of day"},
    "band_off_hours": {"ar": "خارج الدوام (00:00-04:59)", "en": "Off-hours (00:00-04:59)"},
    "band_after_hours": {"ar": "بعد ساعات العمل", "en": "After business hours"},
    "band_business_hours": {"ar": "ضمن ساعات العمل", "en": "Business hours"},
    "points": {"ar": "نقاط", "en": "points"},
    "level_critical": {"ar": "حرجة", "en": "Critical"},
    "level_high": {"ar": "عالية", "en": "High"},
    "level_medium": {"ar": "متوسطة", "en": "Medium"},
    # alert kinds
    "kind_brute_force": {"ar": "تخمين كلمة المرور (Brute force)", "en": "Brute force"},
    "kind_success_after_failures": {"ar": "دخول ناجح بعد محاولات فاشلة", "en": "Successful logon after failures"},
    "kind_password_spraying": {"ar": "رش كلمات المرور (Password spraying)", "en": "Password spraying"},
    "kind_off_hours_logon": {"ar": "دخول في وقت غير معتاد", "en": "Off-hours logon"},
    "kind_unusual_location": {"ar": "دخول من موقع غير معتاد", "en": "Logon from unusual location"},
    "kind_admin_group_add": {"ar": "إضافة حساب لمجموعة المدراء", "en": "Account added to administrators"},
    "kind_new_admin_account": {"ar": "حساب جديد أصبح مديراً", "en": "New account made administrator"},
    "kind_log_cleared": {"ar": "مسح سجل الأمان", "en": "Security log cleared"},
    # tasks
    "tasks_title": {"ar": "طلبات GRC كمهام تقنية", "en": "GRC requests as technical tasks"},
    "tasks_empty": {
        "ar": "لا توجد مهام بعد. ستظهر هنا طلبات فريق GRC بعد تحويلها إلى خطوات تقنية.",
        "en": "No tasks yet. GRC requests will appear here as technical steps.",
    },
    "task_request": {"ar": "طلب GRC الأصلي", "en": "Original GRC request"},
    "task_technical": {"ar": "المهمة التقنية", "en": "Technical task"},
    "task_status": {"ar": "الحالة", "en": "Status"},
    "task_update": {"ar": "تحديث الحالة", "en": "Update status"},
    "task_updated": {"ar": "تم تحديث حالة المهمة #{id}.", "en": "Task #{id} updated."},
    "task_last_update": {"ar": "آخر تحديث", "en": "Last update"},
    "status_open": {"ar": "مفتوحة", "en": "Open"},
    "status_in_progress": {"ar": "قيد التنفيذ", "en": "In progress"},
    "status_done": {"ar": "منجزة", "en": "Done"},
    "related_incident": {"ar": "الحادثة المرتبطة", "en": "Related incident"},
})

TEXTS.update({
    # GRC navigation and dashboard
    "nav_grc_incidents": {"ar": "الحوادث", "en": "Incidents"},
    "nav_risks": {"ar": "سجل المخاطر", "en": "Risk register"},
    "nav_requests": {"ar": "طلباتي لفريق SOC", "en": "My requests to SOC"},
    "grc_intro": {
        "ar": "الحوادث الأمنية بلغة واضحة: ماذا حدث، ولماذا يهم، وما المطلوب، مع الضابط المرتبط بكل حادثة.",
        "en": "Security incidents in plain language: what happened, why it matters and what to do, with the related control.",
    },
    "stat_open_risks": {"ar": "مخاطر مفتوحة", "en": "Open risks"},
    "what_happened": {"ar": "ماذا حدث؟", "en": "What happened?"},
    "why_matters": {"ar": "هل هو خطير؟ ولماذا؟", "en": "Is it dangerous, and why?"},
    "what_to_do": {"ar": "ما المطلوب؟", "en": "What should we do?"},
    "related_findings": {"ar": "ملاحظات مرتبطة", "en": "Related findings"},
    "tech_details": {"ar": "التفاصيل التقنية (لفريق SOC)", "en": "Technical details (for the SOC team)"},
    "open_incident": {"ar": "فتح الحادثة", "en": "Open incident"},
    "controls_title": {"ar": "الضوابط المرتبطة", "en": "Related controls"},
    "controls_note": {
        "ar": "الربط مستوحى من مجالات الضوابط الأساسية للأمن السيبراني (ECC) ويحتاج مراجعة مقابل الوثيقة الرسمية.",
        "en": "Mapping inspired by NCA ECC domains; it must be reviewed against the official document.",
    },
    "primary_control": {"ar": "الضابط الرئيسي", "en": "Primary control"},
    # requests
    "requests_title": {"ar": "طلب إجراء من فريق SOC", "en": "Ask the SOC team to act"},
    "request_type": {"ar": "نوع الطلب", "en": "Request type"},
    "request_note": {"ar": "ملاحظة (اختيارية، وإلزامية للطلب الآخر)", "en": "Note (optional; required for 'Other')"},
    "request_send": {"ar": "إرسال الطلب", "en": "Send request"},
    "request_sent": {"ar": "تم إرسال الطلب #{id} إلى فريق SOC كمهمة تقنية.", "en": "Request #{id} sent to the SOC team as a technical task."},
    "requests_list": {"ar": "الطلبات وحالتها", "en": "Requests and their status"},
    "requests_empty": {"ar": "لا توجد طلبات بعد.", "en": "No requests yet."},
    "request_your_text": {"ar": "طلبك", "en": "Your request"},
    "request_tech_text": {"ar": "كما وصل لفريق SOC", "en": "As the SOC team received it"},
    "err_request_note": {"ar": "اكتب وصف الطلب عند اختيار «طلب آخر».", "en": "Describe the request when choosing 'Other'."},
    # notes
    "notes_title": {"ar": "الملاحظات", "en": "Notes"},
    "notes_empty": {"ar": "لا توجد ملاحظات.", "en": "No notes."},
    "note_body": {"ar": "أضف ملاحظة بلغة واضحة", "en": "Add a plain-language note"},
    "note_add": {"ar": "إضافة الملاحظة", "en": "Add note"},
    "note_added": {"ar": "تمت إضافة الملاحظة.", "en": "Note added."},
    "err_empty_note": {"ar": "الملاحظة فارغة.", "en": "The note is empty."},
    "grc_notes_for_soc": {"ar": "ملاحظات فريق GRC", "en": "Notes from the GRC team"},
    # risks
    "risk_register": {"ar": "سجل المخاطر", "en": "Risk register"},
    "risk": {"ar": "الخطر", "en": "Risk"},
    "control": {"ar": "الضابط", "en": "Control"},
    "recommendation": {"ar": "التوصية", "en": "Recommendation"},
    "risk_status": {"ar": "الحالة", "en": "Status"},
    "risk_add_title": {"ar": "إضافة خطر إلى السجل", "en": "Add a risk to the register"},
    "risk_from_incident": {"ar": "إضافة هذه الحادثة إلى سجل المخاطر", "en": "Add this incident to the risk register"},
    "risk_add": {"ar": "إضافة إلى السجل", "en": "Add to register"},
    "risk_save": {"ar": "حفظ", "en": "Save"},
    "risk_added": {"ar": "تمت إضافة الخطر #{id} إلى السجل.", "en": "Risk #{id} added to the register."},
    "risk_updated": {"ar": "تم تحديث الخطر #{id}.", "en": "Risk #{id} updated."},
    "risks_empty": {"ar": "السجل فارغ. أضف خطراً من صفحة حادثة أو من النموذج أدناه.", "en": "The register is empty. Add a risk from an incident page or with the form below."},
    "risks_for_incident": {"ar": "مخاطر مسجلة لهذه الحادثة", "en": "Risks recorded for this incident"},
    "err_risk_fields": {"ar": "العنوان والتوصية مطلوبان.", "en": "Title and recommendation are required."},
    "source_incident": {"ar": "من الحادثة", "en": "From incident"},
    "risk_status_open": {"ar": "مفتوح", "en": "Open"},
    "risk_status_in_treatment": {"ar": "قيد المعالجة", "en": "In treatment"},
    "risk_status_accepted": {"ar": "مقبول", "en": "Accepted"},
    "risk_status_closed": {"ar": "مغلق", "en": "Closed"},
    "level_low": {"ar": "منخفضة", "en": "Low"},
    "manual": {"ar": "يدوي", "en": "Manual"},
})

TEXTS.update({
    # Phase 4: stored translations shown side by side
    "translation_title": {"ar": "الحادثة بلغتين (نفس رقم المرجع)", "en": "The incident in both languages (same reference ID)"},
    "tech_view": {"ar": "الوصف التقني (SOC)", "en": "Technical description (SOC)"},
    "business_view": {"ar": "الشرح بلغة واضحة (GRC)", "en": "Plain-language explanation (GRC)"},
    "soc_steps": {"ar": "الخطوات التقنية المقترحة", "en": "Suggested technical steps"},
    "translation_engine": {"ar": "أُنشئت بالقوالب الثابتة عند إنشاء الحادثة", "en": "Generated from fixed templates when the incident was created"},
    "translation_missing": {"ar": "لا توجد ترجمة محفوظة لهذه الحادثة.", "en": "No stored translation for this incident."},
    "reference_id": {"ar": "رقم المرجع", "en": "Reference ID"},
})

TEXTS.update({
    # Phase 5: report
    "nav_report": {"ar": "التقرير", "en": "Report"},
    "report_title": {"ar": "تقرير الحوادث والمخاطر", "en": "Incidents and Risk Report"},
    "report_generated": {"ar": "تاريخ الإنشاء: {when}", "en": "Generated: {when}"},
    "report_period": {"ar": "فترة السجلات المحللة: {start} إلى {end}", "en": "Log period analysed: {start} to {end}"},
    "report_no_period": {"ar": "لم تُحلَّل أي سجلات بعد.", "en": "No logs analysed yet."},
    "report_summary": {"ar": "الملخص", "en": "Summary"},
    "report_incidents": {"ar": "الحوادث بلغة واضحة", "en": "Incidents in plain language"},
    "report_no_incidents": {"ar": "لا توجد حوادث.", "en": "No incidents."},
    "report_requests": {"ar": "الطلبات لفريق SOC", "en": "Requests to the SOC team"},
    "report_controls": {"ar": "الضوابط المرتبطة", "en": "Related controls"},
    "report_risks": {"ar": "سجل المخاطر", "en": "Risk register"},
    "report_no_risks": {"ar": "سجل المخاطر فارغ.", "en": "The risk register is empty."},
    "report_notes_title": {"ar": "ملاحظات مهمة", "en": "Important notes"},
    "report_note_data": {
        "ar": "البيانات في هذا العرض التجريبي وهمية بالكامل.",
        "en": "All data in this demo is fictional.",
    },
    "report_note_rules": {
        "ar": "النصوص المبسطة أُنشئت بقوالب وقواعد ثابتة عند إنشاء كل حادثة، دون ذكاء اصطناعي.",
        "en": "Plain-language text was generated from fixed templates and rules when each incident was created, without AI.",
    },
    "report_page": {"ar": "صفحة {n}", "en": "Page {n}"},
    "report_print": {"ar": "طباعة / حفظ PDF من المتصفح", "en": "Print / save as PDF from the browser"},
    "report_download_pdf": {"ar": "تنزيل PDF", "en": "Download PDF"},
    "report_pdf_unavailable": {
        "ar": "تعذّر إنشاء ملف PDF، فهذه نسخة HTML قابلة للطباعة.",
        "en": "The PDF could not be created, so here is a printable HTML version.",
    },
    "stat_requests_open": {"ar": "طلبات مفتوحة", "en": "Open requests"},
    "stat_requests_progress": {"ar": "قيد التنفيذ", "en": "In progress"},
    "stat_requests_done": {"ar": "منجزة", "en": "Done"},
    "stat_risks_open": {"ar": "مخاطر مفتوحة", "en": "Open risks"},
    "stat_risks_treatment": {"ar": "قيد المعالجة", "en": "In treatment"},
    "stat_risks_closed": {"ar": "مغلقة أو مقبولة", "en": "Closed or accepted"},
})

bp = Blueprint("i18n", __name__)


def current_lang():
    lang = session.get("lang", DEFAULT_LANG)
    return lang if lang in LANGUAGES else DEFAULT_LANG


def text_for(key, lang, **params):
    """Text in a given language (used where there is no request, e.g. reports)."""
    entry = TEXTS.get(key)
    if entry is None:
        return key
    text = entry.get(lang if lang in LANGUAGES else DEFAULT_LANG, entry[DEFAULT_LANG])
    return text.format(**params) if params else text


def translate(key, **params):
    return text_for(key, current_lang(), **params)


def format_time(value):
    """ISO-8601 string -> 'YYYY-MM-DD HH:MM:SS' (the log's own local time)."""
    if not value:
        return ""
    text = str(value)
    return text[:19].replace("T", " ")


def safe_next(target):
    """Only allow redirects to a local path on this site."""
    if not target:
        return None
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/") or target.startswith("//"):
        return None
    if "\\" in target:
        return None
    return target


@bp.route("/lang/<code>", methods=["POST"])
def set_lang(code):
    if code in LANGUAGES:
        session["lang"] = code
    return redirect(safe_next(request.form.get("next")) or url_for("index"))


def init_app(app):
    app.register_blueprint(bp)
    app.jinja_env.filters["dt"] = format_time

    @app.context_processor
    def inject_i18n():
        lang = current_lang()
        return {
            "t": translate,
            "lang": lang,
            "other_lang": "en" if lang == "ar" else "ar",
            "dir": "rtl" if lang == "ar" else "ltr",
        }
