"""Build the static GitHub Pages demo of the platform into demo/.

    python build_demo.py

How it works:
- For each language, the real app runs in memory on a TEMPORARY database
  (never instance/platform.db) with the fictional demo accounts.
- The bundled fictional sample logs are analysed, and fictional GRC requests,
  notes and risks are created through the real routes.
- The real pages (rendered from the existing templates) are saved as static
  HTML: internal links become relative file links, every form is disabled,
  CSRF tokens and session details are removed, and a "Demo with fictional
  data" banner is added. The PDF report is saved next to the pages.

The output has no server, no login, no scripts from other sites and no
external calls. Re-running the script replaces the demo/ folder.
"""
import html
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app  # noqa: E402
from seed import seed  # noqa: E402

DEFAULT_OUT = PROJECT_ROOT / "demo"
MARKER = ".demo-build"
LANGS = ("ar", "en")
SAMPLES = ("auth_sample.csv", "auth_sample.json", "auth_sample.txt")
DEMO_PASSWORDS = {"soc_analyst": "soc-demo-only", "grc_officer": "grc-demo-only"}
TOKEN_RE = re.compile(r'name="csrf_token" value="([^"]+)"')

# Fictional GRC activity, written in the language of each demo.
DEMO_TEXT = {
    "ar": {
        "note_top": "الحساب sara يخص الإدارة المالية. يرجى إبلاغ مديرها قبل أي إجراء.",
        "req_lockout_note": "خلال هذا الأسبوع إن أمكن.",
        "req_review_note": "هل كان khalid في مهمة عمل ليلية؟",
        "risks": [
            ("top", "سرقة بيانات دخول حساب من خارج المملكة", "iam", "critical",
             "تفعيل التحقق متعدد العوامل لكل حسابات الوصول عن بعد خلال أسبوع.", "in_treatment"),
            ("spray", "تجربة كلمات مرور شائعة على حسابات البريد", "iam", "high",
             "فرض سياسة كلمات مرور قوية وحظر المصادر المشبوهة.", "open"),
            ("unusual", "دخول من خارج الدولة بدون تحقق إضافي", "iam", "high",
             "تقييد الدخول حسب الموقع، مع استثناءات معتمدة للسفر.", "accepted"),
            (None, "عدم وجود نظام مركزي لحفظ السجلات", "logging", "medium",
             "إرسال سجلات الخوادم إلى نظام مركزي ومراقبتها يومياً.", "open"),
        ],
    },
    "en": {
        "note_top": "The account sara belongs to the Finance department. Please inform their manager first.",
        "req_lockout_note": "This week if possible.",
        "req_review_note": "Was khalid on a night shift?",
        "risks": [
            ("top", "Account credentials stolen and used from abroad", "iam", "critical",
             "Turn on multi-factor authentication for all remote-access accounts within a week.",
             "in_treatment"),
            ("spray", "Common passwords tried on mail accounts", "iam", "high",
             "Enforce a strong password policy and block suspicious sources.", "open"),
            ("unusual", "Logons from abroad without extra verification", "iam", "high",
             "Restrict access by location, with approved exceptions for travel.", "accepted"),
            (None, "No central log storage", "logging", "medium",
             "Send server logs to a central system and review them daily.", "open"),
        ],
    },
}

BANNER = {
    "ar": {
        "title": "عرض تجريبي ببيانات وهمية",
        "sub": "صفحات ثابتة بدون خادم وبدون تسجيل دخول حقيقي. النماذج معطّلة.",
        "home": "صفحة العرض", "other": "English",
        "disabled": "معطّل في العرض الثابت",
    },
    "en": {
        "title": "Demo with fictional data",
        "sub": "Static pages: no server and no real login. Forms are disabled.",
        "home": "Demo home", "other": "العربية",
        "disabled": "Disabled in the static demo",
    },
}


# ---------------------------------------------------------------------------
# 1. Run the real app on a temporary database with fictional data
# ---------------------------------------------------------------------------
class DemoClient:
    def __init__(self, app, username, lang):
        self.client = app.test_client()
        self.post("/login", username=username, password=DEMO_PASSWORDS[username])
        self.post(f"/lang/{lang}", next="/")

    def get(self, path, expect=(200, 403)):
        resp = self.client.get(path, follow_redirects=True)
        if resp.status_code not in expect:
            raise RuntimeError(f"GET {path} -> {resp.status_code}")
        return resp.get_data(as_text=True)

    def get_bytes(self, path):
        resp = self.client.get(path)
        if resp.status_code != 200:
            raise RuntimeError(f"GET {path} -> {resp.status_code}")
        return resp.data

    def post(self, path, **data):
        page = self.client.get("/login").get_data(as_text=True)
        match = TOKEN_RE.search(page)
        if match is None:  # already logged in: /login redirects, take a token from any page
            page = self.client.get("/", follow_redirects=True).get_data(as_text=True)
            match = TOKEN_RE.search(page)
        data["csrf_token"] = match.group(1)
        resp = self.client.post(path, data=data)
        if resp.status_code not in (200, 302):
            raise RuntimeError(f"POST {path} -> {resp.status_code}")
        return resp


def build_data(lang, db_path):
    """Create the fictional demo state for one language. Returns (app, soc, grc, ids)."""
    seed(db_path, {"APP_ENV": "development"})
    app = create_app({"TESTING": True, "APP_ENV": "development", "SECRET_KEY": secrets.token_hex(16),
                      "DATABASE": str(db_path), "SESSION_COOKIE_SECURE": False})
    soc = DemoClient(app, "soc_analyst", lang)
    grc = DemoClient(app, "grc_officer", lang)

    for name in SAMPLES:
        soc.post("/soc/sample", sample=name)

    conn = sqlite3.connect(db_path)
    by_kind = {kind: incident_id for incident_id, kind in conn.execute(
        "SELECT id, kind FROM incidents ORDER BY priority DESC, id DESC")}
    conn.close()
    ids = {
        "top": by_kind["success_after_failures"],
        "spray": by_kind["password_spraying"],
        "offhours": by_kind["off_hours_logon"],
        "unusual": by_kind["unusual_location"],
    }
    text = DEMO_TEXT[lang]

    grc.post(f"/grc/incidents/{ids['top']}/requests", request_type="lockout_policy",
             note=text["req_lockout_note"])
    grc.post(f"/grc/incidents/{ids['top']}/requests", request_type="reset_password", note="")
    grc.post(f"/grc/incidents/{ids['spray']}/requests", request_type="block_source", note="")
    grc.post(f"/grc/incidents/{ids['offhours']}/requests", request_type="review_logs",
             note=text["req_review_note"])
    grc.post(f"/grc/incidents/{ids['top']}/notes", body=text["note_top"])

    for key, title, control, severity, recommendation, status in text["risks"]:
        path = f"/grc/incidents/{ids[key]}/risks" if key else "/grc/risks"
        grc.post(path, title=title, control_id=control, severity=severity,
                 recommendation=recommendation)
    conn = sqlite3.connect(db_path)
    risk_ids = [row[0] for row in conn.execute("SELECT id FROM risks ORDER BY id")]
    task_ids = [row[0] for row in conn.execute("SELECT id FROM tasks ORDER BY id")]
    conn.close()
    for risk_id, (_k, _t, _c, _s, recommendation, status) in zip(risk_ids, text["risks"]):
        if status != "open":
            grc.post(f"/grc/risks/{risk_id}", status=status, recommendation=recommendation)

    # SOC works on the tasks: first in progress, second done.
    soc.post(f"/soc/tasks/{task_ids[0]}/status", status="in_progress")
    soc.post(f"/soc/tasks/{task_ids[1]}/status", status="done")

    # Read once to consume any flash messages before capturing pages.
    soc.get("/soc/")
    grc.get("/grc/")
    conn = sqlite3.connect(db_path)
    ids["all"] = [row[0] for row in conn.execute("SELECT id FROM incidents ORDER BY id")]
    conn.close()
    return app, soc, grc, ids


# ---------------------------------------------------------------------------
# 2. Turn live pages into static pages
# ---------------------------------------------------------------------------
STATIC_ROUTES = [
    (re.compile(r"^/soc/$"), "soc.html"),
    (re.compile(r"^/soc/tasks$"), "soc-tasks.html"),
    (re.compile(r"^/soc/incidents/(\d+)$"), "soc-incident-{0}.html"),
    (re.compile(r"^/grc/$"), "grc.html"),
    (re.compile(r"^/grc/incidents/(\d+)$"), "grc-incident-{0}.html"),
    (re.compile(r"^/grc/risks$"), "grc-risks.html"),
    (re.compile(r"^/grc/requests$"), "grc-requests.html"),
    (re.compile(r"^/grc/report$"), "grc-report.html"),
    (re.compile(r"^/grc/report\.pdf$"), "report.pdf"),
    (re.compile(r"^/static/style\.css$"), "../assets/style.css"),
    (re.compile(r"^/$"), "../index.html"),
]


def static_target(path):
    for pattern, target in STATIC_ROUTES:
        match = pattern.match(path)
        if match:
            return target.format(*match.groups())
    raise ValueError(f"No static page for link {path!r}")


def rewrite_links(page):
    def repl(match):
        attr, url = match.group(1), html.unescape(match.group(2))
        if url.startswith(("http://", "https://")):
            if attr != "href":
                raise ValueError(f"External resource in {attr}: {url}")
            return match.group(0)  # plain link the visitor may click (e.g. MITRE ATT&CK)
        if url.startswith("#") or not url.startswith("/"):
            return match.group(0)
        return f'{attr}="{static_target(url)}"'
    return re.sub(r'\b(href|src)="([^"]*)"', repl, page)


def to_static(page, lang, filename):
    other = "en" if lang == "ar" else "ar"
    text = BANNER[lang]

    # Language toggle form -> link to the same page in the other language.
    page = re.sub(
        r'<form method="post" action="/lang/(ar|en)">.*?</form>',
        lambda m: f'<a class="link-btn" href="../{other}/{filename}" lang="{other}">'
                  f'{html.escape(BANNER[lang]["other"])}</a>',
        page, flags=re.S)
    # Logout form -> back to the demo home page.
    page = re.sub(r'<form method="post" action="/logout">.*?</form>',
                  f'<a class="btn-secondary" href="../index.html">{html.escape(text["home"])}</a>',
                  page, flags=re.S)
    # No tokens or flash messages in static pages.
    page = re.sub(r'\s*<input type="hidden" name="csrf_token" value="[^"]*">', "", page)
    page = re.sub(r'<div class="flash[^"]*" role="status">.*?</div>', "", page, flags=re.S)
    # Every other form is shown but disabled.
    page = re.sub(r"<form\b[^>]*>",
                  f'<form class="demo-disabled" data-note="{html.escape(text["disabled"])}" '
                  f'onsubmit="return false"><fieldset disabled>', page)
    page = page.replace("</form>", "</fieldset></form>")

    page = rewrite_links(page)

    page = page.replace(
        '<link rel="stylesheet" href="../assets/style.css">',
        '<link rel="stylesheet" href="../assets/style.css">\n'
        '  <link rel="stylesheet" href="../assets/demo.css">')
    page = re.sub(r"<title>(.*?)</title>",
                  lambda m: f"<title>{m.group(1)} · {html.escape(text['title'])}</title>", page)
    page = page.replace("<body>", "<body>\n" + banner_html(lang, filename), 1)
    return page


def banner_html(lang, filename):
    text, other = BANNER[lang], ("en" if lang == "ar" else "ar")
    second = BANNER[other]["title"]
    return (
        '<div class="demo-banner" role="note">\n'
        f'  <strong>⚠ {html.escape(text["title"])}</strong>'
        f' <span lang="{other}">· {html.escape(second)}</span>\n'
        f'  <span class="demo-sub">{html.escape(text["sub"])}</span>\n'
        '  <span class="demo-links">'
        f'<a href="../index.html">{html.escape(text["home"])}</a> · '
        '<a href="soc.html">SOC</a> · <a href="grc.html">GRC</a> · '
        f'<a href="../{other}/{filename}" lang="{other}">{html.escape(text["other"])}</a>'
        '</span>\n</div>\n')


# ---------------------------------------------------------------------------
# 3. Landing page and assets
# ---------------------------------------------------------------------------
DEMO_CSS = """/* Static demo only */
.demo-banner {
  background: #fef3c7; color: #78350f; border-bottom: 2px solid #f59e0b;
  padding: .55rem 1.25rem; display: flex; flex-wrap: wrap; gap: .3rem 1rem; align-items: center;
}
.demo-banner .demo-sub { font-size: .9rem; }
.demo-banner .demo-links { margin-inline-start: auto; font-size: .9rem; }
.demo-banner a { color: #78350f; font-weight: 600; }
.demo-disabled { position: relative; }
.demo-disabled fieldset { border: 0; padding: 0; margin: 0; min-width: 0; opacity: .6; }
.demo-disabled::before {
  content: attr(data-note); display: inline-block; font-size: .78rem; color: #78350f;
  background: #fef3c7; border-radius: 4px; padding: 0 .4rem; margin-bottom: .25rem;
}
.topbar .demo-disabled::before { display: none; }
.demo-home { max-width: 860px; margin: 1.5rem auto; padding: 0 1rem; }
.demo-home .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 1rem; }
.demo-home .card a.btn-primary { margin-top: .5rem; text-decoration: none; }
@media print { .demo-banner { display: none; } }
"""

INDEX_HTML = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>منصة SOC و GRC · عرض تجريبي · SOC-GRC Platform demo</title>
  <link rel="stylesheet" href="assets/style.css">
  <link rel="stylesheet" href="assets/demo.css">
</head>
<body>
<div class="demo-banner" role="note">
  <strong>⚠ عرض تجريبي ببيانات وهمية</strong> <span lang="en">· Demo with fictional data</span>
  <span class="demo-sub">صفحات ثابتة بدون خادم وبدون تسجيل دخول حقيقي · Static pages: no server, no real login</span>
</div>
<main class="demo-home">
  <section class="card">
    <h1>منصة SOC و GRC</h1>
    <p>ترجمة الحوادث الأمنية بين فريق مركز العمليات الأمنية (SOC) وفريق الحوكمة والمخاطر والالتزام (GRC) في الاتجاهين،
       برقم مرجعي واحد لكل حادثة، وبقوالب ثابتة دون ذكاء اصطناعي.</p>
    <p class="muted small">كل البيانات وهمية: أسماء مختلقة وعناوين IP من نطاقات التوثيق (RFC 5737). النماذج في هذا العرض معطّلة.</p>
  </section>
  <div class="grid">
    <section class="card">
      <h2>واجهة SOC</h2>
      <p class="muted">الحوادث مرتبة بالأولوية، الخط الزمني التقني، والمهام القادمة من GRC.</p>
      <a class="btn-primary" href="ar/soc.html">افتح واجهة SOC</a>
    </section>
    <section class="card">
      <h2>واجهة GRC</h2>
      <p class="muted">الحوادث بلغة واضحة، الضوابط، سجل المخاطر، والتقرير.</p>
      <a class="btn-primary" href="ar/grc.html">افتح واجهة GRC</a>
    </section>
  </div>

  <section class="card" lang="en" dir="ltr">
    <h1>SOC-GRC Platform</h1>
    <p>Translates security incidents between a SOC team and a GRC team in both directions, with one shared
       reference ID per incident, using fixed templates (no AI).</p>
    <p class="muted small">All data is fictional: made-up names and IPs from the RFC 5737 documentation ranges. Forms are disabled in this demo.</p>
    <div class="grid">
      <div><h2>SOC interface</h2><p class="muted">Incidents ranked by priority, technical timeline, tasks from GRC.</p>
        <a class="btn-primary" href="en/soc.html">Open the SOC interface</a></div>
      <div><h2>GRC interface</h2><p class="muted">Plain-language incidents, controls, risk register and report.</p>
        <a class="btn-primary" href="en/grc.html">Open the GRC interface</a></div>
    </div>
  </section>
</main>
<footer class="footer">بيئة تجريبية ببيانات وهمية فقط · Demo environment with fictional data only</footer>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# 4. Build
# ---------------------------------------------------------------------------
def prepare_out_dir(out_dir):
    """Replace the output folder, but only if it is empty or an earlier demo build."""
    out_dir = Path(out_dir)
    if out_dir.exists():
        if any(out_dir.iterdir()) and not (out_dir / MARKER).is_file():
            raise RuntimeError(f"{out_dir} is not an earlier demo build; refusing to delete it.")
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    (out_dir / MARKER).write_text("Generated by build_demo.py. Safe to delete.\n", encoding="utf-8")
    return out_dir


def build(out_dir=DEFAULT_OUT):
    out_dir = prepare_out_dir(out_dir)
    assets = out_dir / "assets"
    assets.mkdir()
    shutil.copyfile(PROJECT_ROOT / "static" / "style.css", assets / "style.css")
    (assets / "demo.css").write_text(DEMO_CSS, encoding="utf-8")
    (out_dir / "index.html").write_text(INDEX_HTML, encoding="utf-8")

    written = []
    with tempfile.TemporaryDirectory() as tmp:
        for lang in LANGS:
            _app, soc, grc, ids = build_data(lang, Path(tmp) / f"demo-{lang}.db")
            lang_dir = out_dir / lang
            lang_dir.mkdir()
            pages = [(soc, "/soc/"), (soc, "/soc/tasks"), (grc, "/grc/"), (grc, "/grc/risks"),
                     (grc, "/grc/requests"), (grc, "/grc/report")]
            pages += [(soc, f"/soc/incidents/{i}") for i in ids["all"]]
            pages += [(grc, f"/grc/incidents/{i}") for i in ids["all"]]
            for client, path in pages:
                filename = static_target(path)
                page = to_static(client.get(path, expect=(200,)), lang, filename)
                (lang_dir / filename).write_text(page, encoding="utf-8")
                written.append(f"{lang}/{filename}")
            (lang_dir / "report.pdf").write_bytes(grc.get_bytes("/grc/report.pdf"))
            written.append(f"{lang}/report.pdf")
    return written


def main():
    written = build()
    print(f"Static demo written to {DEFAULT_OUT.name}/ ({len(written)} files + index and assets).")
    print("Open demo/index.html in a browser. All data is fictional.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
