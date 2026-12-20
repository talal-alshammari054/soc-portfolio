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
        "ar": "هنا ستظهر الحوادث بلغة واضحة وسجل المخاطر والتقارير (المرحلة 3).",
        "en": "Plain-language incidents, the risk register and reports will appear here (Phase 3).",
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

bp = Blueprint("i18n", __name__)


def current_lang():
    lang = session.get("lang", DEFAULT_LANG)
    return lang if lang in LANGUAGES else DEFAULT_LANG


def translate(key, **params):
    entry = TEXTS.get(key)
    if entry is None:
        return key
    text = entry.get(current_lang(), entry[DEFAULT_LANG])
    return text.format(**params) if params else text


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
