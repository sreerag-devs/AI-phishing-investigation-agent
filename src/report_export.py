"""
Report export helpers: score breakdown rows and downloadable reports.

Pure Python (no extra packages). The HTML report can be saved as PDF
from the browser (Print -> Save as PDF).
"""
import re
from html import escape

# Same weights as src/risk_engine.py
COMPONENTS = [
    ("email_content", "Email content", 0.40),
    ("urls", "Links", 0.35),
    ("sender", "Sender", 0.25),
]


def component_rows(report):
    """Return one row per scoring component: label, score, weight, points, note."""
    scores = report.details.get("component_scores", {}) or {}
    rows = []
    for key, label, weight in COMPONENTS:
        score = float(scores.get(key, 0.0))
        note = ""
        if key == "urls" and report.details.get("url_count", 0) == 0:
            note = "no links found"
        if key == "sender" and not report.details.get("has_sender"):
            note = "no sender provided"
        rows.append({
            "key": key,
            "label": label,
            "score": score,
            "weight": weight,
            "points": score * weight,
            "note": note,
        })
    return rows


def _evidence_list(report, indicator):
    ev = report.evidence.get(indicator)
    if ev is None:
        return []
    return [str(x) for x in ev] if isinstance(ev, list) else [str(ev)]


def build_text_report(report, timestamp, sender="", subject="", email_text=None):
    lines = [
        "AI PHISHING INVESTIGATION REPORT",
        "=" * 34,
        f"Date: {timestamp}",
        f"Sender: {sender or 'not provided'}",
        f"Subject: {subject or 'not provided'}",
        "",
        f"RISK LEVEL: {report.risk_level}",
        f"RISK SCORE: {report.risk_score:.1f} / 100",
        f"CONFIDENCE: {report.confidence:.0%}",
        "",
        "SUMMARY",
        report.summary,
        "",
        "SCORE BREAKDOWN (points add up to the risk score)",
    ]
    for r in component_rows(report):
        note = f" ({r['note']})" if r["note"] else ""
        lines.append(f"- {r['label']}: score {r['score']:.1f} x weight {r['weight']:.0%} = {r['points']:.1f} points{note}")
    lines += ["", "WARNING SIGNS"]
    if report.indicators:
        for ind in report.indicators:
            lines.append(f"- {ind}")
            for ev in _evidence_list(report, ind)[:3]:
                lines.append(f"    evidence: {ev}")
    else:
        lines.append("- No significant warning signs detected")
    lines += ["", "RECOMMENDATIONS"] + [f"- {x}" for x in report.recommendations]
    if report.limitations:
        lines += ["", "LIMITATIONS"] + [f"- {x}" for x in report.limitations]
    lines += ["", "INVESTIGATION TRACE"]
    for s in report.investigation_trace:
        lines.append(f"{s['step_number']}. {s['step']}: {s['description']}")
    if email_text:
        lines += ["", "EMAIL TEXT", "-" * 10, email_text]
    lines += ["", "Educational tool. This report is a second opinion based on text patterns only;",
              "it cannot verify the real sender or use live threat intelligence."]
    return "\n".join(lines)


def build_html_report(report, timestamp, sender="", subject="", email_text=None):
    e = escape
    colors = {"HIGH": "#c0392b", "MEDIUM": "#d98a00", "LOW": "#2e8b57"}
    color = colors.get(report.risk_level, "#444")

    rows_html = ""
    for r in component_rows(report):
        note = f" <em>({e(r['note'])})</em>" if r["note"] else ""
        width = max(0.0, min(100.0, r["points"]))
        rows_html += (
            f"<tr><td>{e(r['label'])}{note}</td><td>{r['score']:.1f}</td>"
            f"<td>{r['weight']:.0%}</td><td><strong>{r['points']:.1f}</strong>"
            f"<div class='bar'><div style='width:{width:.1f}%'></div></div></td></tr>"
        )

    if report.indicators:
        ind_html = ""
        for ind in report.indicators:
            ev = "".join(f"<li class='ev'>Evidence: {e(x)}</li>" for x in _evidence_list(report, ind)[:3])
            ind_html += f"<li><strong>{e(ind)}</strong><ul>{ev}</ul></li>"
    else:
        ind_html = "<li>No significant warning signs detected</li>"

    rec_html = "".join(f"<li>{e(x)}</li>" for x in report.recommendations)
    lim_html = "".join(f"<li>{e(x)}</li>" for x in report.limitations)
    trace_html = "".join(
        f"<li>{e(str(s['step']))}: {e(str(s['description']))}</li>" for s in report.investigation_trace
    )
    email_html = (
        f"<h2>Email text</h2><pre>{e(email_text)}</pre>" if email_text else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Phishing Investigation Report</title>
<style>
body{{font-family:Arial,Helvetica,sans-serif;max-width:820px;margin:30px auto;padding:0 20px;color:#14213d;line-height:1.45}}
h1{{margin-bottom:4px}} h2{{border-bottom:2px solid #d5dce8;padding-bottom:4px;margin-top:28px}}
.badge{{display:inline-block;background:{color};color:#fff;font-weight:bold;padding:10px 18px;border-radius:8px;font-size:20px}}
table{{border-collapse:collapse;width:100%}} th,td{{border:1px solid #d5dce8;padding:8px 10px;text-align:left}} th{{background:#14213d;color:#fff}}
.bar{{background:#eef1f6;height:8px;border-radius:4px;margin-top:4px}} .bar div{{background:{color};height:8px;border-radius:4px}}
.ev{{color:#555;font-size:14px}} pre{{background:#f4f7fb;padding:12px;white-space:pre-wrap;border-radius:6px}}
.meta{{color:#555}} .note{{color:#555;font-size:13px;margin-top:30px}}
@media print{{body{{margin:0}}}}
</style></head><body>
<h1>AI Phishing Investigation Report</h1>
<div class="meta">Date: {e(str(timestamp))}<br>Sender: {e(sender or 'not provided')}<br>Subject: {e(subject or 'not provided')}</div>
<h2>Result</h2>
<p><span class="badge">{e(report.risk_level)} RISK &middot; {report.risk_score:.1f} / 100</span></p>
<p>Confidence: {report.confidence:.0%}</p>
<p>{e(report.summary)}</p>
<h2>Score breakdown</h2>
<p>The points below add up to the overall risk score.</p>
<table><tr><th>Component</th><th>Score (0-100)</th><th>Weight</th><th>Points added</th></tr>{rows_html}</table>
<h2>Warning signs</h2><ul>{ind_html}</ul>
<h2>Recommendations</h2><ul>{rec_html}</ul>
<h2>Limitations</h2><ul>{lim_html}</ul>
<h2>Investigation trace</h2><ol>{trace_html}</ol>
{email_html}
<p class="note">Educational tool. This report is a second opinion based on text patterns only;
it cannot verify the real sender or use live threat intelligence.</p>
</body></html>"""


def _pdf_text(value):
    """Make text safe for the built-in PDF fonts (Latin-1) and wrap very long words."""
    s = str(value)
    for old, new in {"\u2013": "-", "\u2014": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"',
                     "\u201d": '"', "\u2022": "-", "\u2192": "->", "\u2026": "..."}.items():
        s = s.replace(old, new)
    s = s.encode("latin-1", "replace").decode("latin-1")
    return re.sub(r"(\S{60})(?=\S)", r"\1 ", s)


def build_pdf_report(report, timestamp, sender="", subject="", email_text=None):
    """Build the investigation report as PDF bytes (needs the fpdf2 package)."""
    from fpdf import FPDF

    navy = (20, 33, 61)
    level_colors = {"HIGH": (192, 57, 43), "MEDIUM": (217, 138, 0), "LOW": (46, 139, 87)}
    color = level_colors.get(report.risk_level, (68, 68, 68))

    pdf = FPDF(format="A4")
    pdf.set_margins(15, 15, 15)
    pdf.set_auto_page_break(True, 15)
    pdf.add_page()

    def heading(text):
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 13)
        pdf.set_text_color(*navy)
        pdf.cell(0, 8, _pdf_text(text), new_x="LMARGIN", new_y="NEXT")
        pdf.set_draw_color(213, 220, 232)
        pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
        pdf.ln(2)

    def paragraph(text, size=10, indent=0, style="", gray=False):
        pdf.set_font("Helvetica", style, size)
        pdf.set_text_color(90, 101, 119) if gray else pdf.set_text_color(30, 30, 30)
        pdf.set_x(pdf.l_margin + indent)
        pdf.multi_cell(0, 5.5, _pdf_text(text), new_x="LMARGIN", new_y="NEXT")

    # Title and meta
    pdf.set_font("Helvetica", "B", 20)
    pdf.set_text_color(*navy)
    pdf.cell(0, 10, "AI Phishing Investigation Report", new_x="LMARGIN", new_y="NEXT")
    paragraph(f"Date: {timestamp}", gray=True)
    paragraph(f"Sender: {sender or 'not provided'}", gray=True)
    paragraph(f"Subject: {subject or 'not provided'}", gray=True)

    # Result badge
    heading("Result")
    pdf.set_fill_color(*color)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(95, 11, _pdf_text(f"{report.risk_level} RISK - {report.risk_score:.1f} / 100"),
             fill=True, align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    paragraph(f"Confidence: {report.confidence:.0%}")
    paragraph(report.summary)

    # Score breakdown
    heading("Score breakdown")
    paragraph("The points below add up to the overall risk score.", gray=True)
    pdf.ln(1)
    widths = [62, 32, 24, 62]
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_fill_color(*navy)
    pdf.set_text_color(255, 255, 255)
    for w, t in zip(widths, ["Component", "Score (0-100)", "Weight", "Points added"]):
        pdf.cell(w, 8, t, border=1, fill=True)
    pdf.ln(8)
    pdf.set_text_color(30, 30, 30)
    for r in component_rows(report):
        label = r["label"] + (f" ({r['note']})" if r["note"] else "")
        pdf.set_font("Helvetica", "", 10)
        y0 = pdf.get_y()
        pdf.cell(widths[0], 9, _pdf_text(label), border=1)
        pdf.cell(widths[1], 9, f"{r['score']:.1f}", border=1)
        pdf.cell(widths[2], 9, f"{r['weight']:.0%}", border=1)
        pdf.cell(widths[3], 9, f"{r['points']:.1f}", border=1)
        bar_x = pdf.l_margin + sum(widths[:3]) + 22
        bar_w = widths[3] - 26
        pdf.set_fill_color(238, 241, 246)
        pdf.rect(bar_x, y0 + 3.2, bar_w, 2.6, style="F")
        pdf.set_fill_color(*color)
        pdf.rect(bar_x, y0 + 3.2, bar_w * max(0.0, min(100.0, r["points"])) / 100.0, 2.6, style="F")
        pdf.ln(9)

    # Warning signs
    heading("Warning signs")
    if report.indicators:
        for ind in report.indicators:
            paragraph(f"- {ind}", style="B", indent=2)
            for ev in _evidence_list(report, ind)[:3]:
                paragraph(f"Evidence: {ev}", size=9, indent=8, gray=True)
    else:
        paragraph("No significant warning signs detected")

    heading("Recommendations")
    for x in report.recommendations:
        paragraph(f"- {x}", indent=2)

    if report.limitations:
        heading("Limitations")
        for x in report.limitations:
            paragraph(f"- {x}", indent=2)

    heading("Investigation trace")
    for s in report.investigation_trace:
        paragraph(f"{s['step_number']}. {s['step']}: {s['description']}", size=9, indent=2)

    if email_text:
        heading("Email text")
        paragraph(email_text, size=9)

    pdf.ln(4)
    paragraph("Educational tool. This report is a second opinion based on text patterns only; "
              "it cannot verify the real sender or use live threat intelligence.", size=8, gray=True)
    return bytes(pdf.output())
