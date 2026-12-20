"""GRC report: one data builder, two outputs.

- render_pdf(): PDF with fpdf2 + uharfbuzz (Arabic shaping, right-to-left) and
  the bundled Noto fonts (static/fonts, SIL Open Font License).
- The printable HTML report (templates/grc/report.html) uses the same data and
  is the fallback when the PDF libraries or fonts are not available.

Only stored, plain-language data is used: no raw log lines, no technical detail.
"""
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from . import grc_store
from . import incidents as store
from .i18n import text_for
from .translation import control_name, severity_label

FONT_DIR = Path(__file__).resolve().parent.parent / "static" / "fonts"
FONT_FILES = {
    ("naskh", ""): "NotoNaskhArabic-Regular.ttf",
    ("naskh", "B"): "NotoNaskhArabic-Bold.ttf",
    ("sans", ""): "NotoSans-Regular.ttf",
    ("sans", "B"): "NotoSans-Bold.ttf",
}
MAX_INCIDENTS = 200

# Severity colours (RGB), as on the dashboards: red = critical/high, amber = medium.
SEVERITY_RGB = {"critical": (185, 28, 28), "high": (185, 28, 28), "medium": (180, 83, 9),
                "low": (21, 128, 61)}
GREY = (97, 110, 124)
BLACK = (31, 41, 51)
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
ARABIC_LETTER = re.compile(r"[\u0600-\u06ff\u0750-\u077f\ufb50-\ufdff\ufe70-\ufeff]")
LATIN_LETTER = re.compile(r"[A-Za-z]")

MONTHS = {
    "ar": ["يناير", "فبراير", "مارس", "أبريل", "مايو", "يونيو", "يوليو", "أغسطس", "سبتمبر",
           "أكتوبر", "نوفمبر", "ديسمبر"],
    "en": ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
}


def format_date(value, lang):
    """'2026-12-18...' or a datetime -> '18 ديسمبر 2026' / '18 Dec 2026'.
    Month names avoid hyphens, which do not lay out well inside right-to-left text."""
    if isinstance(value, str):
        value = datetime.fromisoformat(value[:10])
    return f"{value.day} {MONTHS['ar' if lang == 'ar' else 'en'][value.month - 1]} {value.year}"


def text_direction(text):
    """'rtl' if the first strong letter is Arabic, else 'ltr'."""
    for ch in str(text):
        if ARABIC_LETTER.match(ch):
            return "rtl"
        if LATIN_LETTER.match(ch):
            return "ltr"
    return None


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------
def build_report(conn, lang, now=None):
    now = now or datetime.now(timezone.utc)
    incidents = store.list_incidents(conn, limit=MAX_INCIDENTS)
    views = store.business_views(conn, [i["id"] for i in incidents], lang)

    tasks = store.list_tasks(conn)
    tasks_by_incident = {}
    task_counts = {status: 0 for status in store.TASK_STATUSES}
    for task in tasks:
        task_counts[task["status"]] += 1
        if task["incident_id"]:
            tasks_by_incident.setdefault(task["incident_id"], []).append({
                "id": task["id"],
                "label": task["request_text"].split("\n", 1)[0],
                "status": task["status"],
                "status_label": text_for("status_" + task["status"], lang),
            })

    items = []
    for inc in incidents:
        view = views.get(inc["id"])
        if view is None:  # not translated yet; never recompute here
            continue
        items.append({
            "id": inc["id"],
            "severity": inc["priority_level"],
            "severity_label": view["severity_label"],
            "summary": view["summary"],
            "why": view["why"],
            "action": view["action"],
            "related": view["related"],
            "controls": [c["name"] for c in view["controls"]],
            "requests": sorted(tasks_by_incident.get(inc["id"], []), key=lambda t: t["id"]),
        })

    risks = [{
        "id": r["id"],
        "title": r["title"],
        "control": control_name(r["control_id"], lang),
        "severity": r["severity"],
        "severity_label": severity_label(r["severity"], lang),
        "status_label": text_for("risk_status_" + r["status"], lang),
        "recommendation": r["recommendation"],
        "incident_id": r["incident_id"],
    } for r in grc_store.list_risks(conn)]

    period = conn.execute("SELECT MIN(period_start), MAX(period_end) FROM uploads").fetchone()
    counts = store.summary(conn)["by_level"]
    risk_counts = grc_store.risk_summary(conn)
    generated = format_date(now, lang)
    if lang != "ar":  # a clock time inside Arabic text is reordered by the layout engine
        generated += now.strftime(" %H:%M UTC")
    return {
        "lang": lang,
        "dir": "rtl" if lang == "ar" else "ltr",
        "generated": generated,
        "period": ((format_date(period[0], lang), format_date(period[1], lang))
                   if period and period[0] else None),
        "stats": [
            (text_for("stat_critical", lang), counts["critical"], "critical"),
            (text_for("stat_high", lang), counts["high"], "high"),
            (text_for("stat_medium", lang), counts["medium"], "medium"),
            (text_for("stat_risks_open", lang), risk_counts["open"], None),
            (text_for("stat_risks_treatment", lang), risk_counts["in_treatment"], None),
            (text_for("stat_risks_closed", lang),
             risk_counts["closed"] + risk_counts["accepted"], None),
            (text_for("stat_requests_open", lang), task_counts["open"], None),
            (text_for("stat_requests_progress", lang), task_counts["in_progress"], None),
            (text_for("stat_requests_done", lang), task_counts["done"], None),
        ],
        "incidents": items,
        "risks": risks,
        "notes": [text_for("report_note_data", lang), text_for("controls_note", lang),
                  text_for("report_note_rules", lang)],
    }


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------
@lru_cache(maxsize=1)
def pdf_available():
    """True when fpdf2, uharfbuzz and every bundled font are present."""
    try:
        import fpdf  # noqa: F401
        import uharfbuzz  # noqa: F401
    except ImportError:
        return False
    return all((FONT_DIR / name).is_file() for name in FONT_FILES.values())


def clean(text):
    return CONTROL_CHARS.sub("", str(text or ""))


def render_pdf(data):
    """Return the report as PDF bytes. Raises on any failure (caller falls back to HTML)."""
    from fpdf import FPDF

    lang = data["lang"]
    rtl = lang == "ar"
    align = "R" if rtl else "L"
    main, fallback = ("naskh", "sans") if rtl else ("sans", "naskh")

    class ReportPDF(FPDF):
        def footer(self):
            saved_shaping = dict(self.text_shaping) if self.text_shaping else None
            saved_font = (self.font_family, self.font_style, self.font_size_pt)
            saved_color = self.text_color
            if rtl:
                self.set_text_shaping(use_shaping_engine=True, direction="rtl", script="arab",
                                      language="ara")
            else:
                self.set_text_shaping(use_shaping_engine=True, direction="ltr")
            self.set_y(-12)
            self.set_font(main, "", 8)
            self.set_text_color(*GREY)
            self.cell(0, 6, clean(text_for("report_page", lang, n=self.page_no())), align="C")
            self.text_shaping = saved_shaping
            self.set_font(*saved_font)
            self.text_color = saved_color

    pdf = ReportPDF(format="A4")
    pdf.set_title(text_for("report_title", lang))
    pdf.set_creator("soc-grc-platform")
    pdf.set_author("")  # no personal metadata
    pdf.set_lang(lang)
    for (family, style), name in FONT_FILES.items():
        pdf.add_font(family, style, str(FONT_DIR / name))
    pdf.set_fallback_fonts([fallback])
    pdf.set_auto_page_break(True, margin=16)
    pdf.set_margins(15, 15, 15)
    pdf.add_page()

    def shape(direction):
        if direction == "rtl":
            pdf.set_text_shaping(use_shaping_engine=True, direction="rtl", script="arab",
                                 language="ara")
        else:
            pdf.set_text_shaping(use_shaping_engine=True, direction="ltr")

    base_dir = "rtl" if rtl else "ltr"
    shape(base_dir)

    def para(text, size=10, style="", color=BLACK, height=6, gap=1, auto=False):
        """auto=True: user text, laid out in its own direction (Arabic or Latin)."""
        direction = (text_direction(text) or base_dir) if auto else base_dir
        shape(direction)
        pdf.set_font(main, style, size)
        pdf.set_text_color(*color)
        pdf.multi_cell(0, height, clean(text), align="R" if direction == "rtl" else "L",
                       new_x="LMARGIN", new_y="NEXT")
        shape(base_dir)
        if gap:
            pdf.ln(gap)

    def heading(text):
        pdf.ln(3)
        para(text, size=14, style="B", height=8, gap=0)
        y = pdf.get_y()
        pdf.set_draw_color(217, 226, 236)
        pdf.line(pdf.l_margin, y, pdf.w - pdf.r_margin, y)
        pdf.ln(3)

    def table(headers, rows, widths, size=9, line_h=5, pad=1.5):
        """Bordered table drawn cell by cell, so every cell gets its own text direction.
        `widths` are relative; the first column is on the right in Arabic."""
        total = pdf.w - pdf.l_margin - pdf.r_margin
        widths = [total * w / sum(widths) for w in widths]
        if rtl:
            headers, widths = headers[::-1], widths[::-1]
            rows = [row[::-1] for row in rows]
        pdf.set_draw_color(203, 213, 225)
        pdf.set_text_color(*BLACK)

        def layout(values, style):
            pdf.set_font(main, style, size)
            cells = []
            for value, width in zip(values, widths):
                text = clean(value)
                direction = text_direction(text) or base_dir
                shape(direction)
                lines = pdf.multi_cell(width - 2 * pad, line_h, text, dry_run=True, output="LINES")
                cells.append((text, direction, max(1, len(lines))))
            shape(base_dir)
            return cells, max(c[2] for c in cells) * line_h + 2 * pad

        def draw(cells, height, style, fill):
            pdf.set_font(main, style, size)
            x, y = pdf.l_margin, pdf.get_y()
            for (text, direction, _), width in zip(cells, widths):
                pdf.set_fill_color(241, 245, 249)
                pdf.rect(x, y, width, height, style="DF" if fill else "D")
                pdf.set_xy(x + pad, y + pad)
                shape(direction)
                pdf.multi_cell(width - 2 * pad, line_h, text,
                               align="R" if direction == "rtl" else "L")
                x += width
            shape(base_dir)
            pdf.set_xy(pdf.l_margin, y + height)

        head_cells, head_h = layout(headers, "B")
        if pdf.will_page_break(head_h + 3 * line_h):
            pdf.add_page()
        draw(head_cells, head_h, "B", True)
        for row in rows:
            cells, height = layout(row, "")
            if pdf.will_page_break(height):
                pdf.add_page()
                draw(head_cells, head_h, "B", True)  # repeat the heading row
            draw(cells, height, "", False)
        pdf.ln(3)

    # Title
    para(text_for("report_title", lang), size=18, style="B", height=10, gap=0)
    para(text_for("report_generated", lang, when=data["generated"]), size=9, color=GREY, gap=0)
    if data["period"]:
        para(text_for("report_period", lang, start=data["period"][0], end=data["period"][1]),
             size=9, color=GREY)
    else:
        para(text_for("report_no_period", lang), size=9, color=GREY)

    # Summary
    heading(text_for("report_summary", lang))
    stats = data["stats"]
    table([s[0] for s in stats[:3]] + [s[0] for s in stats[3:6]],
          [[str(s[1]) for s in stats[:6]]], [1] * 6)
    table([s[0] for s in stats[6:]], [[str(s[1]) for s in stats[6:]]], [1] * 3)

    # Incidents
    heading(text_for("report_incidents", lang))
    if not data["incidents"]:
        para(text_for("report_no_incidents", lang), color=GREY)
    for item in data["incidents"]:
        if pdf.will_page_break(30):
            pdf.add_page()
        para(item["summary"], size=11, style="B", color=SEVERITY_RGB.get(item["severity"], BLACK),
             gap=0)
        para(f"{text_for('why_matters', lang)} {item['why']}", gap=0)
        para(f"{text_for('what_to_do', lang)} {item['action']}", gap=0)
        sep = "، " if rtl else ", "
        para(f"{text_for('report_controls', lang)}: {sep.join(item['controls'])}", size=9,
             color=GREY, gap=0)
        if item["related"]:
            para(f"{text_for('related_findings', lang)}: {sep.join(item['related'])}", size=9,
                 color=GREY, gap=0)
        if item["requests"]:
            para(text_for("report_requests", lang) + ":", size=9, color=GREY, gap=0)
            for r in item["requests"]:
                para(f"#{r['id']} · {r['label']} · {r['status_label']}", size=9, color=GREY,
                     gap=0, auto=True)
        pdf.ln(4)

    # Risk register
    heading(text_for("report_risks", lang))
    if not data["risks"]:
        para(text_for("report_no_risks", lang), color=GREY)
    else:
        table(["#", text_for("risk", lang), text_for("control", lang), text_for("severity", lang),
               text_for("risk_status", lang), text_for("recommendation", lang)],
              [[str(r["id"]), r["title"], r["control"], r["severity_label"], r["status_label"],
                r["recommendation"]] for r in data["risks"]],
              [8, 36, 29, 20, 15, 62])

    # Notes
    heading(text_for("report_notes_title", lang))
    for note in data["notes"]:
        para(f"• {note}", size=9, color=GREY, gap=0)

    return bytes(pdf.output())
