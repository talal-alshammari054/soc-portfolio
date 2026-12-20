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
        "ar": "هنا ستظهر تحليلات السجلات والتنبيهات والمهام التقنية (المرحلة 2).",
        "en": "Log analysis, alerts and technical tasks will appear here (Phase 2).",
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

bp = Blueprint("i18n", __name__)


def current_lang():
    lang = session.get("lang", DEFAULT_LANG)
    return lang if lang in LANGUAGES else DEFAULT_LANG


def translate(key):
    entry = TEXTS.get(key)
    if entry is None:
        return key
    return entry.get(current_lang(), entry[DEFAULT_LANG])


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

    @app.context_processor
    def inject_i18n():
        lang = current_lang()
        return {
            "t": translate,
            "lang": lang,
            "other_lang": "en" if lang == "ar" else "ar",
            "dir": "rtl" if lang == "ar" else "ltr",
        }
