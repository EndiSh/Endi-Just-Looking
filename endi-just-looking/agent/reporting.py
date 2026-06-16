import os
import re
import webbrowser
from pathlib import Path

import markdown2

from config import (
    AUTO_OPEN_REPORT,
    GENERATE_PDF_REPORT,
    REPORTS_DIR
)


class ReportWriter:
    def __init__(self, payload: dict):
        self.payload = payload

    def to_markdown(self, llm_summary: str | None = None) -> str:
        lines = [
            "# Local Security Assessment Report",
            "",
            f"Target: {self.payload.get('target', 'unknown')}",
            f"User prompt: {self.payload.get('user_prompt', '')}",
            "",
            "## Phases",
        ]
        lines.extend(
            [f"- {phase}" for phase in self.payload.get("phases", [])]
            or ["- Phases not recorded."]
        )
        lines.extend(["", "## Risk Summary"])
        lines.extend(
            [f"- {item}" for item in self.payload.get("risk_summary", [])]
            or ["- No major risk signals inferred yet."]
        )
        lines.extend(["", "## Possible Vulnerabilities"])
        lines.extend(
            [f"- {item}" for item in self.payload.get("possible_vulnerabilities", [])]
            or ["- No possible vulnerabilities inferred yet."]
        )
        lines.extend(["", "## Evidence"])
        evidence = self.payload.get("evidence", [])
        if evidence:
            for item in evidence:
                lines.append(
                    f"- [{item.get('category', 'unknown')}] {item.get('value', '')} "
                    f"(confidence {item.get('confidence', 0):.2f})"
                )
        else:
            lines.append("- No evidence extracted.")
        lines.extend(["", "## Online NVD Lookup"])
        keywords = self.payload.get("nvd_keywords", [])
        lines.append(f"- Keywords used: {', '.join(keywords) if keywords else 'none'}")
        if self.payload.get("nvd_error"):
            lines.append(f"- NVD lookup error: {self.payload['nvd_error']}")
        lines.extend(["", "## Candidate CVEs"])
        cves = self.payload.get("candidate_cves", [])
        if cves:
            for item in cves:
                score = item.get("score", "unknown")
                lines.append(
                    f"- {item.get('cve_id', 'unknown')} | "
                    f"severity={item.get('severity', 'UNKNOWN')} | score={score}"
                )
                lines.append(f"  description: {item.get('description', '')[:220]}")
        else:
            lines.append("- No CVE candidates were returned from the online NVD lookup.")
        lines.extend(["", "## Exploitation"])
        lines.extend(
            [f"- {item}" for item in self.payload.get("exploitation", {}).get("notes", [])]
            or ["- No exploitation notes available."]
        )
        lines.extend(["", "## Recommended Checks"])
        lines.extend(
            [f"- {item}" for item in self.payload.get("recommended_checks", [])]
            or ["- Collect more evidence before continuing."]
        )
        if llm_summary:
            lines.extend(["", "## LLM Summary", llm_summary])
        lines.extend(["", "## Raw Observations", "", "```text"])
        lines.extend(self.payload.get("raw_observations", []) or ["No observations captured."])
        lines.append("```")
        return "\n".join(lines)

    def _next_report_number(self) -> int:
        report_dir = Path(REPORTS_DIR)
        pattern = re.compile(r"^report_(\d{3})\.html$")
        numbers = []
        for path in report_dir.glob("report_*.html"):
            match = pattern.match(path.name)
            if match:
                numbers.append(int(match.group(1)))
        return (max(numbers) + 1) if numbers else 1

    def _severity_badge(self, severity: str) -> str:
        colors = {
            "CRITICAL": ("#ff2d2d", "#fff"),
            "HIGH":     ("#ff6b2b", "#fff"),
            "MEDIUM":   ("#f5a623", "#1a1a1a"),
            "LOW":      ("#2ecc71", "#1a1a1a"),
            "NONE":     ("#95a5a6", "#fff"),
            "UNKNOWN":  ("#7f8c8d", "#fff"),
        }
        bg, fg = colors.get(severity.upper(), ("#7f8c8d", "#fff"))
        return (
            "<span style='background:" + bg + ";color:" + fg + ";padding:2px 10px;"
            "border-radius:20px;font-size:.78rem;font-weight:700;"
            "letter-spacing:.06em;text-transform:uppercase;'>" + severity + "</span>"
        )

    def _build_html(self, markdown_report: str) -> str:
        payload   = self.payload
        target    = payload.get("target", "unknown")
        phases    = payload.get("phases", [])
        risks     = payload.get("risk_summary", [])
        vulns     = payload.get("possible_vulnerabilities", [])
        evidence  = payload.get("evidence", [])
        cves      = payload.get("candidate_cves", [])
        checks    = payload.get("recommended_checks", [])
        keywords  = payload.get("nvd_keywords", [])
        nvd_error = payload.get("nvd_error", "")
        exploit   = payload.get("exploitation", {})
        raw_obs   = payload.get("raw_observations", [])

        # overall severity
        max_score = 0.0
        for c in cves:
            try:
                s = float(c.get("score") or 0)
                if s > max_score:
                    max_score = s
            except (ValueError, TypeError):
                pass

        if max_score >= 9:
            overall_sev, overall_color = "CRITICAL", "#ff2d2d"
        elif max_score >= 7:
            overall_sev, overall_color = "HIGH", "#ff6b2b"
        elif max_score >= 4:
            overall_sev, overall_color = "MEDIUM", "#f5a623"
        elif max_score > 0:
            overall_sev, overall_color = "LOW", "#2ecc71"
        else:
            overall_sev, overall_color = "N/A", "#7f8c8d"

        max_score_display = str(max_score) if max_score else "N/A"

        # phase pills
        phase_pills = "".join(
            "<span class='pill'>" + p + "</span>" for p in phases
        )

        # risk cards
        if risks:
            risk_cards = "".join(
                "<div class='risk-card'>"
                "<span class='risk-icon'>&#9888;</span>"
                "<span>" + r + "</span>"
                "</div>"
                for r in risks
            )
        else:
            risk_cards = "<p class='muted'>No major risk signals inferred.</p>"

        # vuln items
        if vulns:
            vuln_items = "".join("<li>" + v + "</li>" for v in vulns)
        else:
            vuln_items = "<li class='muted'>No vulnerabilities inferred yet.</li>"

        # evidence rows
        if evidence:
            ev_rows = []
            for e in evidence:
                cat = e.get("category", "?")
                val = e.get("value", "")
                conf = e.get("confidence", 0)
                conf_pct = int(conf * 100)
                conf_label = str(conf_pct) + "%"
                ev_rows.append(
                    "<tr>"
                    "<td><span class='cat-badge'>" + cat + "</span></td>"
                    "<td>" + val + "</td>"
                    "<td><div class='conf-bar'><div class='conf-fill' style='width:" + str(conf_pct) + "%'></div></div>"
                    "<span class='conf-label'>" + conf_label + "</span></td>"
                    "</tr>"
                )
            evidence_rows = "".join(ev_rows)
        else:
            evidence_rows = "<tr><td colspan='3' class='muted'>No evidence extracted.</td></tr>"

        # CVE rows
        if cves:
            cve_row_list = []
            for c in cves:
                cve_id = c.get("cve_id", "?")
                sev    = c.get("severity", "UNKNOWN")
                score  = str(c.get("score", "?"))
                desc   = c.get("description", "")[:200] + "..."
                badge  = self._severity_badge(sev)
                cve_row_list.append(
                    "<tr>"
                    "<td><code class='cve-id'>" + cve_id + "</code></td>"
                    "<td>" + badge + "</td>"
                    "<td><strong>" + score + "</strong></td>"
                    "<td style='font-size:.85rem;color:#8b949e'>" + desc + "</td>"
                    "</tr>"
                )
            cve_rows = "".join(cve_row_list)
        else:
            cve_rows = "<tr><td colspan='4' class='muted'>No CVEs returned from NVD lookup.</td></tr>"

        # check items
        if checks:
            check_items = "".join(
                "<li><span class='check-num'>" + str(i + 1).zfill(2) + "</span>" + ch + "</li>"
                for i, ch in enumerate(checks)
            )
        else:
            check_items = "<li class='muted'>Collect more evidence before continuing.</li>"

        # exploit notes
        exploit_notes = exploit.get("notes", [])
        if exploit_notes:
            exploit_items = "".join("<li>" + n + "</li>" for n in exploit_notes)
        else:
            exploit_items = "<li class='muted'>No notes.</li>"

        # keywords display
        kw_display = ", ".join(keywords) if keywords else "none"
        nvd_err_html = ""
        if nvd_error:
            nvd_err_html = " &nbsp;&middot;&nbsp; <span style='color:#f78166'>NVD error: " + nvd_error + "</span>"

        # raw observations
        raw_text = "\n\n".join(raw_obs) if raw_obs else "No observations captured."

        css = """
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg:       #0d1117;
  --surface:  #161b22;
  --surface2: #1c2330;
  --border:   #30363d;
  --text:     #e6edf3;
  --muted:    #8b949e;
  --accent:   #f78166;
  --accent2:  #79c0ff;
  --green:    #3fb950;
  --mono:     'Share Tech Mono', monospace;
  --sans:     'DM Sans', sans-serif;
  --radius:   14px;
  --shadow:   0 8px 32px rgba(0,0,0,.45);
}
body { font-family: var(--sans); background: var(--bg); color: var(--text); line-height: 1.6; min-height: 100vh; }
.shell { max-width: 1100px; margin: 0 auto; padding: 32px 20px 64px; }
.hero {
  position: relative; overflow: hidden;
  background: linear-gradient(135deg, #0f1923 0%, #1a2d40 100%);
  border: 1px solid var(--border); border-radius: 20px;
  padding: 36px 36px 32px; margin-bottom: 28px; box-shadow: var(--shadow);
}
.hero::before {
  content: ''; position: absolute; top: -60px; right: -60px;
  width: 260px; height: 260px;
  background: radial-gradient(circle, rgba(247,129,102,.18) 0%, transparent 70%);
  pointer-events: none;
}
.hero-label { font-family: var(--mono); font-size: .75rem; color: var(--accent); letter-spacing: .14em; text-transform: uppercase; margin-bottom: 10px; }
.hero h1 { font-size: 2rem; font-weight: 700; color: #fff; margin-bottom: 8px; }
.hero-target { font-family: var(--mono); font-size: .9rem; color: var(--accent2); margin-bottom: 18px; }
.score-chip { display: inline-flex; align-items: center; gap: 8px; background: rgba(255,255,255,.06); border: 1px solid var(--border); border-radius: 40px; padding: 6px 16px; font-size: .85rem; font-weight: 600; }
.score-dot { width: 10px; height: 10px; border-radius: 50%; box-shadow: 0 0 8px """ + overall_color + """; background: """ + overall_color + """; }
.phases { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 28px; }
.pill { font-family: var(--mono); font-size: .78rem; background: var(--surface2); border: 1px solid var(--border); border-radius: 20px; padding: 4px 14px; color: var(--accent2); letter-spacing: .04em; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 24px; margin-bottom: 20px; box-shadow: var(--shadow); }
.card-title { font-family: var(--mono); font-size: .75rem; color: var(--accent); letter-spacing: .14em; text-transform: uppercase; margin-bottom: 16px; display: flex; align-items: center; gap: 8px; }
.card-title::after { content: ''; flex: 1; height: 1px; background: var(--border); }
.risk-card { display: flex; align-items: flex-start; gap: 10px; background: rgba(247,129,102,.07); border: 1px solid rgba(247,129,102,.2); border-radius: 10px; padding: 12px 14px; margin-bottom: 8px; font-size: .92rem; }
.risk-icon { color: var(--accent); font-size: 1rem; margin-top: 1px; }
.vuln-list { list-style: none; }
.vuln-list li { padding: 10px 0 10px 20px; border-bottom: 1px solid var(--border); font-size: .93rem; position: relative; }
.vuln-list li::before { content: '›'; position: absolute; left: 0; color: var(--accent2); font-weight: 700; }
table { width: 100%; border-collapse: collapse; font-size: .88rem; }
th { text-align: left; padding: 8px 12px; color: var(--muted); font-size: .78rem; letter-spacing: .06em; text-transform: uppercase; border-bottom: 1px solid var(--border); font-family: var(--mono); }
td { padding: 9px 12px; border-bottom: 1px solid rgba(48,54,61,.6); vertical-align: middle; }
tr:last-child td { border-bottom: none; }
.cat-badge { font-family: var(--mono); font-size: .74rem; background: var(--surface2); border: 1px solid var(--border); border-radius: 6px; padding: 2px 8px; color: var(--accent2); white-space: nowrap; }
.conf-bar { display: inline-block; width: 60px; height: 6px; background: var(--surface2); border-radius: 3px; overflow: hidden; vertical-align: middle; margin-right: 6px; }
.conf-fill { height: 100%; background: var(--green); border-radius: 3px; }
.conf-label { font-family: var(--mono); font-size: .78rem; color: var(--muted); }
.cve-id { font-family: var(--mono); font-size: .82rem; color: var(--accent2); background: rgba(121,192,255,.08); border: 1px solid rgba(121,192,255,.2); border-radius: 6px; padding: 2px 8px; }
.check-list { list-style: none; }
.check-list li { display: flex; gap: 12px; align-items: flex-start; padding: 11px 0; border-bottom: 1px solid var(--border); font-size: .92rem; }
.check-list li:last-child { border-bottom: none; }
.check-num { font-family: var(--mono); font-size: .78rem; color: var(--accent); background: rgba(247,129,102,.1); border: 1px solid rgba(247,129,102,.25); border-radius: 6px; padding: 1px 7px; white-space: nowrap; margin-top: 2px; }
.raw-pre { font-family: var(--mono); font-size: .78rem; background: #0a0e14; border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; overflow-x: auto; color: #8b949e; line-height: 1.7; max-height: 420px; overflow-y: auto; white-space: pre-wrap; word-break: break-word; }
.grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 20px; }
@media (max-width: 720px) { .grid2 { grid-template-columns: 1fr; } }
.footer { text-align: center; color: var(--muted); font-size: .82rem; font-family: var(--mono); margin-top: 12px; letter-spacing: .06em; }
.muted { color: var(--muted); font-size: .9rem; }
.pdf-bar { position: fixed; bottom: 28px; right: 28px; z-index: 999; }
.pdf-btn {
  display: inline-flex; align-items: center; gap: 10px;
  background: linear-gradient(135deg, #f78166 0%, #c94f2e 100%);
  color: #fff; font-family: var(--mono); font-size: .82rem;
  font-weight: 700; letter-spacing: .08em; text-transform: uppercase;
  border: none; border-radius: 40px; padding: 13px 24px;
  cursor: pointer; box-shadow: 0 4px 24px rgba(247,129,102,.45);
  transition: transform .15s, box-shadow .15s;
}
.pdf-btn:hover { transform: translateY(-2px); box-shadow: 0 8px 32px rgba(247,129,102,.6); }
.pdf-btn:active { transform: translateY(0); }
.pdf-btn svg { flex-shrink: 0; }
@media print {
  .pdf-bar { display: none; }
  body { background: #fff !important; color: #111 !important; }
  .hero { background: #13222f !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .card { box-shadow: none !important; border: 1px solid #ccc !important; }
  .raw-pre { max-height: none !important; overflow: visible !important; }
}
"""

        html = (
            "<!DOCTYPE html>\n"
            "<html lang='en'>\n"
            "<head>\n"
            "<meta charset='utf-8'>\n"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>\n"
            "<title>Endi Just Looking - Report</title>\n"
            "<link href='https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=DM+Sans:wght@400;500;700&display=swap' rel='stylesheet'>\n"
            "<style>" + css + "</style>\n"
            "</head>\n"
            "<body>\n"
            "<div class='shell'>\n"

            "  <div class='hero'>\n"
            "    <div class='hero-label'>// Endi Just Looking &mdash; Pentest Report</div>\n"
            "    <h1>Security Assessment Report</h1>\n"
            "    <div class='hero-target'>&#8982; " + target + "</div>\n"
            "    <div class='score-chip'>\n"
            "      <span class='score-dot'></span>\n"
            "      Overall Severity: <strong style='color:" + overall_color + "'>" + overall_sev + "</strong>\n"
            "      &nbsp;&middot;&nbsp; Max CVE Score: <strong>" + max_score_display + "</strong>\n"
            "    </div>\n"
            "  </div>\n"

            "  <div class='phases'>" + phase_pills + "</div>\n"

            "  <div class='grid2'>\n"
            "    <div class='card'>\n"
            "      <div class='card-title'>&#9889; Risk Summary</div>\n"
            + risk_cards +
            "    </div>\n"
            "    <div class='card'>\n"
            "      <div class='card-title'>&#128269; Possible Vulnerabilities</div>\n"
            "      <ul class='vuln-list'>" + vuln_items + "</ul>\n"
            "    </div>\n"
            "  </div>\n"

            "  <div class='card'>\n"
            "    <div class='card-title'>&#129514; Evidence</div>\n"
            "    <table>\n"
            "      <thead><tr><th>Category</th><th>Value</th><th>Confidence</th></tr></thead>\n"
            "      <tbody>" + evidence_rows + "</tbody>\n"
            "    </table>\n"
            "  </div>\n"

            "  <div class='card'>\n"
            "    <div class='card-title'>&#9760; Candidate CVEs"
            "      <span style='font-size:.75rem;color:var(--muted);text-transform:none;letter-spacing:0'>"
            "        keywords: " + kw_display + nvd_err_html +
            "      </span>"
            "    </div>\n"
            "    <table>\n"
            "      <thead><tr><th>CVE ID</th><th>Severity</th><th>Score</th><th>Description</th></tr></thead>\n"
            "      <tbody>" + cve_rows + "</tbody>\n"
            "    </table>\n"
            "  </div>\n"

            "  <div class='card'>\n"
            "    <div class='card-title'>&#10003; Recommended Checks</div>\n"
            "    <ul class='check-list'>" + check_items + "</ul>\n"
            "  </div>\n"

            "  <div class='card'>\n"
            "    <div class='card-title'>&#128274; Exploitation Mode</div>\n"
            "    <ul class='vuln-list'>" + exploit_items + "</ul>\n"
            "  </div>\n"

            "  <div class='card'>\n"
            "    <div class='card-title'>&#128203; Raw Observations</div>\n"
            "    <pre class='raw-pre'>" + raw_text + "</pre>\n"
            "  </div>\n"

            "  <div class='footer'>generated by Endi just looking</div>\n"
            "</div>\n"
            "<div class='pdf-bar'>\n"
            "  <button class='pdf-btn' onclick='window.print()'>\n"
            "    <svg width='16' height='16' viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'>"
            "<path d='M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4'/>"
            "<polyline points='7 10 12 15 17 10'/>"
            "<line x1='12' y1='15' x2='12' y2='3'/>"
            "</svg>\n"
            "    Download PDF\n"
            "  </button>\n"
            "</div>\n"
            "</body>\n"
            "</html>"
        )
        return html

    def _open_report(self, html_path: str) -> None:
        if not AUTO_OPEN_REPORT:
            return
        try:
            os.startfile(html_path)  # type: ignore[attr-defined]
        except Exception:
            try:
                webbrowser.open(Path(html_path).resolve().as_uri())
            except Exception:
                pass

    def write_all(self, llm_summary: str | None = None) -> list[str]:
        markdown_report = self.to_markdown(llm_summary=llm_summary)
        report_number = self._next_report_number()
        stem = f"report_{report_number:03d}"
        report_dir = Path(REPORTS_DIR)
        written = []

        numbered_html = report_dir / f"{stem}.html"
        html_document = self._build_html(markdown_report)
        numbered_html.write_text(html_document, encoding="utf-8")
        written.append(str(numbered_html))

        if GENERATE_PDF_REPORT:
            try:
                from weasyprint import HTML
                numbered_pdf = report_dir / f"{stem}.pdf"
                HTML(string=html_document).write_pdf(str(numbered_pdf))
                written.append(str(numbered_pdf))
            except Exception:
                pass

        self._open_report(str(numbered_html))
        return written
