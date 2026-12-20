"""Rule-based translation between SOC (technical) and GRC (business) language.

SOC -> GRC: an incident becomes plain text (what happened, why it matters,
            what to do), mapped to a control, with a business severity and the
            same incident ID.
GRC -> SOC: a plain-language request becomes concrete technical steps.

These fixed templates always work. Phase 4 adds an optional AI layer on top
and falls back to these templates when there is no API key or on any error.
"""
import json
from functools import lru_cache
from pathlib import Path

CONTROLS_PATH = Path(__file__).resolve().parent.parent / "data" / "controls.json"
LANGS = ("ar", "en")

SEVERITY_LABELS = {
    "critical": {"ar": "حرجة", "en": "Critical"},
    "high": {"ar": "عالية", "en": "High"},
    "medium": {"ar": "متوسطة", "en": "Medium"},
    "low": {"ar": "منخفضة", "en": "Low"},
}

# What happened / why it matters / what to do, per alert kind.
INCIDENT_TEMPLATES = {
    "brute_force": {
        "what": {"ar": "محاولات دخول غير مصرح بها متكررة على {accounts}",
                 "en": "repeated unauthorised logon attempts on {accounts}"},
        "why": {"ar": "قد يعني أن شخصاً يحاول تخمين كلمة المرور للوصول إلى أنظمة الجهة.",
                "en": "Someone may be trying to guess the password to get into our systems."},
        "action": {"ar": "تفعيل التحقق متعدد العوامل، وقفل الحساب بعد 5 محاولات فاشلة، وحظر المصدر.",
                   "en": "Turn on multi-factor authentication, lock accounts after 5 failed attempts and block the source."},
    },
    "success_after_failures": {
        "what": {"ar": "دخول ناجح إلى {accounts} بعد محاولات فاشلة متكررة",
                 "en": "a successful logon to {accounts} after repeated failed attempts"},
        "why": {"ar": "قد تكون كلمة المرور خُمّنت وأن شخصاً غير مصرح له دخل فعلاً.",
                "en": "The password may have been guessed and an unauthorised person may already be in."},
        "action": {"ar": "إيقاف الجلسة وتغيير كلمة المرور فوراً والتحقق من صاحب الحساب.",
                   "en": "End the session, reset the password now and confirm with the account owner."},
    },
    "password_spraying": {
        "what": {"ar": "محاولات دخول على {accounts} من مصدر واحد",
                 "en": "logon attempts on {accounts} from a single source"},
        "why": {"ar": "أسلوب لتجربة كلمات مرور شائعة على حسابات كثيرة دون أن تُقفل.",
                "en": "A way to try common passwords on many accounts without locking them."},
        "action": {"ar": "فرض كلمات مرور قوية والتحقق متعدد العوامل وحظر المصدر.",
                   "en": "Enforce strong passwords and multi-factor authentication, and block the source."},
    },
    "off_hours_logon": {
        "what": {"ar": "دخول إلى {accounts} في وقت غير معتاد (بين منتصف الليل والخامسة فجراً)",
                 "en": "a logon to {accounts} at an unusual time (between midnight and 5 a.m.)"},
        "why": {"ar": "قد يكون استخداماً غير مصرح به إذا لم يكن الموظف يعمل في هذا الوقت.",
                "en": "It may be unauthorised use if the employee was not working at that time."},
        "action": {"ar": "التحقق من الموظف، وتحديد أوقات الدخول المسموحة للحسابات الحساسة.",
                   "en": "Check with the employee and set allowed logon hours for sensitive accounts."},
    },
    "unusual_location": {
        "what": {"ar": "دخول ناجح إلى {accounts} من موقع غير معتاد ({location})",
                 "en": "a successful logon to {accounts} from an unusual location ({location})"},
        "why": {"ar": "الدخول من خارج الدولة قد يعني أن بيانات الدخول مسروقة.",
                "en": "A logon from outside the country may mean the credentials were stolen."},
        "action": {"ar": "التحقق من الموظف، وتقييد الدخول حسب الموقع، وتفعيل التحقق متعدد العوامل.",
                   "en": "Check with the employee, restrict access by location and turn on multi-factor authentication."},
    },
    "admin_group_add": {
        "what": {"ar": "منح صلاحيات مدير النظام إلى {accounts}",
                 "en": "administrator rights given to {accounts}"},
        "why": {"ar": "صلاحيات المدير تسمح بالتحكم الكامل في الأجهزة والبيانات.",
                "en": "Administrator rights give full control over devices and data."},
        "action": {"ar": "مراجعة سبب منح الصلاحية، واعتمادها رسمياً أو سحبها.",
                   "en": "Review why the rights were given, then approve them formally or remove them."},
    },
    "new_admin_account": {
        "what": {"ar": "إنشاء حساب جديد ومنحه صلاحيات مدير النظام بسرعة ({accounts})",
                 "en": "a new account created and quickly made administrator ({accounts})"},
        "why": {"ar": "أسلوب معروف يستخدمه المهاجمون للبقاء داخل الشبكة.",
                "en": "A known way for attackers to keep access to the network."},
        "action": {"ar": "تعطيل الحساب فوراً حتى يثبت أنه مصرح به.",
                   "en": "Disable the account now until it is proven to be authorised."},
    },
    "log_cleared": {
        "what": {"ar": "مسح سجل الأمان",
                 "en": "the security log was cleared"},
        "why": {"ar": "قد يكون محاولة لإخفاء آثار نشاط غير مصرح به.",
                "en": "It may be an attempt to hide unauthorised activity."},
        "action": {"ar": "التحقيق فوراً، وحماية السجلات بإرسالها إلى نظام مركزي.",
                   "en": "Investigate now and protect logs by sending them to a central system."},
    },
}

GENERIC_TEMPLATE = {
    "what": {"ar": "نشاط أمني مشبوه على {accounts}", "en": "suspicious security activity on {accounts}"},
    "why": {"ar": "يحتاج إلى مراجعة من فريق الأمن.", "en": "It needs a review by the security team."},
    "action": {"ar": "مراجعة النشاط مع فريق SOC.", "en": "Review the activity with the SOC team."},
}

SENTENCE = {
    "ar": "الحادثة رقم #{id}: {what}، وتخالف ضابط {control}. الخطورة: {severity}.",
    "en": "Incident #{id}: {what}, which breaks the {control} control. Severity: {severity}.",
}

KIND_NAMES = {
    "brute_force": {"ar": "محاولات تخمين كلمة المرور", "en": "password guessing"},
    "success_after_failures": {"ar": "دخول ناجح بعد محاولات فاشلة", "en": "successful logon after failures"},
    "password_spraying": {"ar": "تجربة كلمات مرور على حسابات كثيرة", "en": "password spraying"},
    "off_hours_logon": {"ar": "دخول في وقت غير معتاد", "en": "off-hours logon"},
    "unusual_location": {"ar": "دخول من موقع غير معتاد", "en": "logon from an unusual location"},
    "admin_group_add": {"ar": "منح صلاحيات مدير", "en": "administrator rights granted"},
    "new_admin_account": {"ar": "حساب جديد بصلاحيات مدير", "en": "new administrator account"},
    "log_cleared": {"ar": "مسح سجل الأمان", "en": "security log cleared"},
}

# GRC -> SOC: plain-language request types and their technical steps.
REQUEST_TYPES = {
    "enable_mfa": {
        "label": {"ar": "تفعيل التحقق متعدد العوامل للحسابات المتأثرة",
                  "en": "Turn on multi-factor authentication for the affected accounts"},
        "technical": [
            "Enforce MFA for accounts: {users}.",
            "Prioritise remote access paths (VPN, RDP, webmail) used from: {ips}.",
            "Confirm enrolment and report any account that cannot be enrolled.",
        ],
    },
    "lockout_policy": {
        "label": {"ar": "قفل الحساب بعد 5 محاولات دخول فاشلة",
                  "en": "Lock accounts after 5 failed logon attempts"},
        "technical": [
            "Set the account lockout policy: threshold = 5 invalid attempts, "
            "reset counter after 10 minutes, lockout duration >= 15 minutes.",
            "Apply it to the hosts in scope: {hosts}.",
            "Verify with a test account and confirm Event ID 4740 is logged.",
        ],
    },
    "review_logs": {
        "label": {"ar": "مراجعة السجلات الخاصة بهذه الحادثة",
                  "en": "Review the logs related to this incident"},
        "technical": [
            "Review authentication logs (Event IDs 4624, 4625, 4648) for accounts {users} "
            "and source IPs {ips} between {start} and {end}.",
            "List every successful logon and the actions taken in those sessions.",
            "Attach findings to incident #{id}.",
        ],
    },
    "block_source": {
        "label": {"ar": "حظر مصدر الهجوم", "en": "Block the source of the attack"},
        "technical": [
            "Block source IP(s) {ips} on the perimeter firewall and VPN gateway.",
            "Watch for further attempts from the same range for 7 days.",
        ],
    },
    "reset_password": {
        "label": {"ar": "تغيير كلمات المرور وإيقاف الجلسات", "en": "Reset passwords and end sessions"},
        "technical": [
            "Force a password reset for {users} and revoke active sessions and tokens.",
            "Confirm with the account owners out of band before re-enabling access.",
        ],
    },
    "other": {
        "label": {"ar": "طلب آخر", "en": "Other request"},
        "technical": [
            "GRC request (free text, needs analyst review): \"{note}\".",
            "Scope from incident #{id}: accounts {users}; IPs {ips}; hosts {hosts}.",
        ],
    },
}


def _lang(lang):
    return lang if lang in LANGS else "ar"


@lru_cache(maxsize=1)
def load_controls(path=CONTROLS_PATH):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    by_id = {c["id"]: c for c in data["controls"]}
    return data, by_id


def controls_for(kind):
    data, by_id = load_controls()
    return [by_id[cid] for cid in data["mapping"].get(kind, ["incident"]) if cid in by_id]


def all_controls():
    return load_controls()[0]["controls"]


def control_name(control_id, lang):
    control = load_controls()[1].get(control_id)
    return control["name"][_lang(lang)] if control else control_id


def severity_label(level, lang):
    return SEVERITY_LABELS.get(level, SEVERITY_LABELS["medium"])[_lang(lang)]


def describe_accounts(users, lang):
    users = [u for u in users if u]
    if lang == "en":
        if not users:
            return "an account"
        return f"one account ({users[0]})" if len(users) == 1 else f"{len(users)} accounts"
    if not users:
        return "حساب"
    return f"حساب ({users[0]})" if len(users) == 1 else f"{len(users)} حسابات"


def incident_to_business(incident, lang="ar"):
    """SOC -> GRC with fixed templates. `incident` needs id, kind, priority_level, users,
    location and (optionally) alert_kinds."""
    lang = _lang(lang)
    template = INCIDENT_TEMPLATES.get(incident["kind"], GENERIC_TEMPLATE)
    controls = controls_for(incident["kind"])
    primary = controls[0]["name"][lang] if controls else ""
    what = template["what"][lang].format(
        accounts=describe_accounts(incident.get("users", []), lang),
        location=incident.get("location") or ("?" if lang == "en" else "غير معروف"),
    )
    severity = severity_label(incident["priority_level"], lang)
    related = [KIND_NAMES[k][lang] for k in incident.get("alert_kinds", [])
               if k != incident["kind"] and k in KIND_NAMES]
    return {
        "incident_id": incident["id"],
        "summary": SENTENCE[lang].format(id=incident["id"], what=what, control=primary,
                                         severity=severity),
        "why": template["why"][lang],
        "action": template["action"][lang],
        "control_ids": [c["id"] for c in controls],
        "controls": [{"id": c["id"], "name": c["name"][lang],
                      "description": c["description"][lang]} for c in controls],
        "severity": incident["priority_level"],
        "severity_label": severity,
        "related": related,
        "source": "rules",
    }


def request_label(request_type, lang="ar"):
    entry = REQUEST_TYPES.get(request_type)
    return entry["label"][_lang(lang)] if entry else request_type


def request_to_technical(request_type, incident=None, note=""):
    """GRC -> SOC with fixed templates. Returns technical steps as one text block."""
    entry = REQUEST_TYPES.get(request_type)
    if entry is None:
        raise ValueError(f"Unknown request type: {request_type}")
    incident = incident or {}

    def joined(values):
        values = [v for v in values or [] if v]
        return ", ".join(values) if values else "(not specified)"

    values = {
        "id": incident.get("id", "-"),
        "users": joined(incident.get("users")),
        "ips": joined(incident.get("ips")),
        "hosts": joined(incident.get("hosts")),
        "start": (incident.get("first_seen") or "?")[:19].replace("T", " "),
        "end": (incident.get("last_seen") or "?")[:19].replace("T", " "),
        "note": " ".join(note.split())[:500],
    }
    steps = [step.format(**values) for step in entry["technical"]]
    if note and request_type != "other":
        steps.append(f"GRC note: \"{values['note']}\".")
    return "\n".join(f"{n}. {s}" for n, s in enumerate(steps, start=1))
