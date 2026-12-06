#!/usr/bin/env python3
"""Render an engagement's Verified findings into a clean, standalone PDF (and DOCX).

    python engagement_report_pdf.py data.json --pdf out.pdf [--md report.md --docx out.docx]

data.json = {"engagement": {...}, "artifacts": [...], "verified": [...], "stats": {...},
             "active_commands": [...], "analyst": str|None, "title": str|None}

The PDF is a self-contained document (cover, plain-language summary, scope, method, findings
table, one card per finding, appendix). It uses the workbench colours but is laid out as a report,
not a print of the web page. Only analyst-Verified findings are expected in "verified".
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from collections import Counter
from datetime import date
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "docs" / "assets"
SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEV_COLOR = {"Critical": "#a3123a", "High": "#c2410c", "Medium": "#a16207", "Low": "#1d4ed8", "Info": "#475569"}
TRACK = {"nmap": "Network scan (Nmap)", "enum": "SMB / LDAP enumeration", "bloodhound": "Active Directory (BloodHound)",
         "mobile": "Android application", "http": "Web application (HTTP)", "subfinder": "Subdomain discovery",
         "httpx": "Web service discovery", "ffuf": "Web content discovery", "sqlmap": "SQL injection validation",
         "nuclei": "Template-based web scan", "dalfox": "XSS validation (Dalfox)", "katana": "Scoped web crawl",
         "arjun": "Parameter discovery", "gospider": "Web crawl", "nikto": "Web server review",
         "whatweb": "Technology fingerprint", "wafw00f": "WAF fingerprint", "enum4linux-ng": "SMB / LDAP enumeration",
         "smbmap": "SMB share review", "ldap": "Directory inventory (LDAP)", "certipy": "AD CS review (Certipy)",
         "dnsrecon": "DNS enumeration"}
TRACK_HOW = {
    "nmap": "Open ports, service versions and script results were read from the scan and checked against exposure rules.",
    "enum": "Password policy, users, groups and shares were read from the enumeration output.",
    "bloodhound": "The directory graph was searched for the shortest paths to Tier-0 (Domain Admins, the domain itself).",
    "mobile": "The manifest and the app's own code were reviewed; third-party libraries were skipped and secrets redacted.",
    "http": "Requests and responses were paired; reflections, errors, cookies, headers and tokens were checked.",
    "subfinder": "Discovered hosts were filtered by the explicit engagement scope before any follow-up request.",
    "httpx": "Only scoped URLs were requested; redirects were not followed and results are treated as surface evidence.",
    "ffuf": "A bounded content-discovery run used the scoped origin without recursion or redirect following.",
    "sqlmap": "Only explicit injection confirmations became findings; testing and heuristic lines were not findings.",
    "nuclei": "Template matches retain their source severity and JSON-line evidence; interactsh was disabled.",
    "dalfox": "Only explicit Dalfox XSS results became findings; informational output was not treated as exploitation.",
    "katana": "The crawler stayed on the target FQDN with redirects disabled and bounded depth, pages and rate.",
    "arjun": "Only validated non-credential parameter names were forwarded to injection tools.",
    "gospider": "The scoped spider used no third-party sources and did not follow redirects.",
    "nikto": "Nikto observations remain Low/Firm until the analyst confirms the affected configuration.",
    "whatweb": "Technology fingerprints are informational inventory.",
    "wafw00f": "WAF fingerprints are informational inventory, not a claim about exploitability.",
    "enum4linux-ng": "SMB, RPC and LDAP results were parsed from collector JSON with source citations.",
    "smbmap": "Shares were listed without write checks; writable shares and signing observations retain log evidence.",
    "ldap": "Directory account, SPN, pre-authentication and policy observations cite the original ldapdomaindump JSON.",
    "certipy": "Certipy was pinned to the domain controller with -dc-only; reported AD CS issues retain JSON evidence.",
    "dnsrecon": "Standard DNS records came from the scoped nameserver; no AXFR or brute force was used.",
}


def source_label(finding: dict) -> str:
    source = finding.get("source_type") or "Deterministic"
    return f"Active / {source}" if finding.get("collection_type") == "Active" else source

CSS = """
@page { size: A4; margin: 16mm 15mm 18mm 15mm; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", Arial, sans-serif; color: #172536; font-size: 10pt; line-height: 1.5; margin: 0; }
.navy { color: #0c1a2c; } .muted { color: #5b6779; }
.cover { height: 263mm; position: relative; page-break-after: always; }
.logos { display: flex; justify-content: space-between; align-items: center; padding-bottom: 6mm;
         border-bottom: 1.5pt solid #e2e8f0; }
.logos .depi { height: 22mm; } .logos .mcit { height: 19mm; } .logos .cyvex { height: 13mm; }
.cover-band { margin-top: 26mm; border-left: 5pt solid #0d9488; padding-left: 7mm; }
.eyebrow { font-size: 9pt; font-weight: 700; letter-spacing: 1.6pt; text-transform: uppercase; color: #0d9488; }
.cover h1 { font-size: 27pt; line-height: 1.15; color: #0c1a2c; margin: 3mm 0 3mm; }
.cover .sub { font-size: 12pt; color: #5b6779; }
.meta { margin-top: 14mm; width: 100%; border-collapse: collapse; font-size: 10pt; }
.meta td { padding: 2.6mm 0; border-bottom: 0.6pt solid #e2e8f0; }
.meta td.k { width: 45mm; color: #5b6779; font-weight: 600; }
.sevstrip { display: flex; gap: 3mm; margin-top: 12mm; }
.sevbox { flex: 1; border-radius: 3mm; padding: 3.5mm 4mm; color: #fff; }
.sevbox b { display: block; font-size: 20pt; line-height: 1.1; }
.sevbox span { font-size: 8.5pt; text-transform: uppercase; letter-spacing: .8pt; opacity: .95; }
.sevbox.zero { background: #f1f5f9 !important; color: #94a3b8; }
.cover-foot { position: absolute; bottom: 0; left: 0; right: 0; font-size: 8.5pt; color: #5b6779;
              border-top: 0.6pt solid #e2e8f0; padding-top: 3mm; display: flex; justify-content: space-between; }
h2 { font-size: 15pt; color: #0c1a2c; margin: 0 0 4mm; padding-bottom: 2mm; border-bottom: 2pt solid #0d9488;
     page-break-after: avoid; }
h2 .num { color: #0d9488; margin-right: 2mm; }
section { margin-bottom: 9mm; }
section.newpage { page-break-before: always; }
p { margin: 0 0 2.5mm; }
.callout { background: #e6f6f4; border-radius: 2.5mm; padding: 4mm 5mm; margin: 3mm 0; }
.callout b { color: #0c1a2c; }
ol.todo { margin: 2mm 0 0 0; padding-left: 5mm; } ol.todo li { margin: 1.5mm 0; }
table.t { width: 100%; border-collapse: collapse; font-size: 9pt; margin-top: 2mm; }
table.t th { background: #0c1a2c; color: #fff; text-align: left; padding: 2.2mm 2.5mm; font-weight: 600; }
table.t td { padding: 2.2mm 2.5mm; border-bottom: 0.6pt solid #e2e8f0; vertical-align: top; }
table.t tr:nth-child(even) td { background: #f8fafc; }
table.t tr { page-break-inside: avoid; }
table.t td:first-child { white-space: nowrap; }
.badge { display: inline-block; padding: .6mm 2.4mm; border-radius: 9pt; color: #fff; font-size: 8pt; font-weight: 700;
         white-space: nowrap; }
.steps { display: flex; gap: 3mm; margin: 3mm 0 4mm; }
.step { flex: 1; border: 0.8pt solid #cbd5e1; border-radius: 2.5mm; padding: 3mm 3.5mm; }
.step .n { font-size: 8pt; font-weight: 700; color: #0d9488; } .step b { display: block; color: #0c1a2c; margin: .5mm 0 1mm; }
.step span { font-size: 8.8pt; color: #475569; }
ul.how { margin: 2mm 0; padding-left: 5mm; } ul.how li { margin: 1mm 0; }
.card { border: 0.8pt solid #cbd5e1; border-left: 4pt solid #0d9488; border-radius: 2.5mm; padding: 4mm 5mm;
        margin: 0 0 6mm; page-break-inside: avoid; }
.card-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 4mm; }
.card h3 { font-size: 11.5pt; color: #0c1a2c; margin: 0 0 1mm; }
.card .id { font-size: 8.5pt; font-weight: 700; color: #5b6779; }
.facts { display: flex; flex-wrap: wrap; gap: 1.5mm 5mm; font-size: 8.6pt; color: #475569; margin: 2mm 0 3mm; }
.facts b { color: #0c1a2c; font-weight: 600; }
.label { font-size: 8.5pt; font-weight: 700; color: #0d9488; text-transform: uppercase; letter-spacing: .8pt; margin: 3mm 0 1mm; }
.ev { font-family: Consolas, "Courier New", monospace; font-size: 8.2pt; background: #f8fafc; border: 0.6pt solid #e2e8f0;
      border-radius: 1.5mm; padding: 2mm 3mm; margin: 1mm 0 2mm; white-space: pre-wrap; word-break: break-word; }
.ev .loc { display: block; color: #0d9488; font-weight: 700; margin-bottom: .8mm; }
"""


def esc(x) -> str:
    return html.escape(str(x if x is not None else ""), quote=True)


def badge(sev: str) -> str:
    return f'<span class="badge" style="background:{SEV_COLOR.get(sev, "#475569")}">{esc(sev)}</span>'


def render(data: dict) -> str:
    eng, arts, stats = data["engagement"], data["artifacts"], data.get("stats") or {}
    verified = sorted(data["verified"], key=lambda f: (SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 9,
                                                       -(f.get("cvss_score") or 0), f["id"]))
    analyst = data.get("analyst") or "—"
    title = data.get("title") or f"VAPT Assessment Report — {eng['name']}"
    today = date.today().isoformat()
    counts = Counter(f["severity"] for f in verified)
    by_art = {a["id"]: a for a in arts}
    tracks = sorted({a["artifact_type"] for a in arts})
    active_commands = list(data.get("active_commands") or [])
    has_active = bool(active_commands or any(f.get("collection_type") == "Active" for f in verified))
    assets = ASSETS.as_uri()

    sevstrip = "".join(
        f'<div class="sevbox{"" if counts.get(s) else " zero"}" style="background:{SEV_COLOR[s]}">'
        f'<b>{counts.get(s, 0)}</b><span>{s}</span></div>' for s in SEV_ORDER)
    cover = f"""
<div class="cover">
  <div class="logos"><img class="depi" src="{assets}/logo-depi.png" alt="DEPI">
    <img class="mcit" src="{assets}/logo-mcit-official.png" alt="Ministry of Communications and Information Technology">
    <img class="cyvex" src="{assets}/logo-cyvex.png" alt="CYVEX"></div>
  <div class="cover-band">
    <div class="eyebrow">Vulnerability assessment report</div>
    <h1>{esc(title)}</h1>
    <div class="sub">{len(verified)} verified finding(s) from {len(arts)} evidence file(s) — {'scope-guarded active + local analysis' if has_active else 'local evidence analysis'}</div>
  </div>
  <table class="meta">
    <tr><td class="k">Engagement</td><td>{esc(eng['name'])}</td></tr>
    <tr><td class="k">Client / lab</td><td>{esc(eng.get('client_or_lab') or 'Lab')}</td></tr>
    <tr><td class="k">Analyst</td><td>{esc(analyst)}</td></tr>
    <tr><td class="k">Report date</td><td>{today}</td></tr>
    <tr><td class="k">Tool</td><td>CYVEX workbench — local analysis, local AI (Ollama), no cloud services</td></tr>
  </table>
  <div class="sevstrip">{sevstrip}</div>
  <div class="cover-foot"><span>DEPI Graduation Program · Project 5 · AI-Assisted VAPT Automation &amp; Reporting Workflow</span>
    <span>Confidential — for the assessed organisation</span></div>
</div>"""

    worst = next((s for s in SEV_ORDER if counts.get(s)), None)
    sev_words = ", ".join(f"{counts[s]} {s}" for s in SEV_ORDER if counts.get(s)) or "none"
    top = verified[:3]
    def short(s: str, n: int = 150) -> str:
        s = " ".join(str(s or "See the finding for details.").split())
        return s if len(s) <= n else s[:n].rsplit(" ", 1)[0] + "…"
    todo = "".join(f"<li><b>{esc(f['title'])}</b><br><span class='muted'>{esc(short(f.get('remediation')))}</span></li>"
                   for f in top)
    summary = f"""
<section>
  <h2><span class="num">1</span>Summary</h2>
  <p>We reviewed <b>{len(arts)}</b> evidence file(s) ({esc(', '.join(TRACK.get(t, t) for t in tracks) or '—')}).
  An analyst confirmed <b>{len(verified)}</b> security issue(s): {esc(sev_words)}.
  {f'The most serious issues are rated <b>{worst}</b>.' if worst else ''}</p>
  <p>{'Active commands were limited to the recorded authorized scope, then their output was parsed locally.' if has_active else 'Only saved evidence files were analyzed; no active command audit is recorded.'}
  Every issue points to the exact file and line that supports it and was reviewed by an analyst.</p>
  <div class="callout"><b>Fix these first</b><ol class="todo">{todo}</ol></div>
</section>"""

    rows = "".join(
        f"<tr><td>{i}</td><td>{esc(a['filename'])}</td><td>{esc(TRACK.get(a['artifact_type'], a['artifact_type']))}</td>"
        f"<td>{(a.get('size_bytes') or 0):,} B</td><td>{sum(1 for f in verified if f['artifact_id'] == a['id'])}</td></tr>"
        for i, a in enumerate(arts, 1))
    if eng.get("scope_text"):
        roe_scope = (f"<p><b>Platform / lab:</b> {esc(eng.get('scope_platform') or '—')}<br>"
                     f"<b>Authorization confirmed:</b> {esc(eng.get('authorization_at') or '—')}</p>"
                     f"<div class='ev'><span class='loc'>Authorized scope</span>{esc(eng['scope_text'])}</div>")
    else:
        roe_scope = "<p>No active-scan scope or authorization was recorded for this engagement.</p>"
    command_rows = "".join(
        f"<tr><td>{esc(c.get('created_at') or '—')}</td><td>{esc(c.get('tool'))}</td><td>{esc(c.get('target'))}</td>"
        f"<td>{esc(c.get('status'))}</td><td>{esc(c.get('command_text'))}</td></tr>"
        for c in reversed(active_commands))
    command_table = ("<h3>Command and import audit</h3><table class='t'><tr><th>Started (UTC)</th><th>Tool</th>"
                     "<th>Target / file</th><th>Status</th><th>Command / provenance</th></tr>"
                     f"{command_rows}</table>") if active_commands else "<p>No active commands or Active/Hexstrike imports are recorded.</p>"
    roe = f"""
<section>
  <h2><span class="num">2</span>Rules of Engagement</h2>
  {roe_scope}{command_table}
</section>"""
    scope = f"""
<section>
  <h2><span class="num">3</span>Scope — what was reviewed</h2>
  <table class="t"><tr><th>#</th><th>Evidence file</th><th>Type</th><th>Size</th><th>Verified issues</th></tr>{rows}</table>
</section>"""

    how = "".join(f"<li><b>{esc(TRACK.get(t, t))}:</b> {esc(TRACK_HOW.get(t, ''))}</li>" for t in tracks)
    method = f"""
<section class="newpage">
  <h2><span class="num">4</span>How the review was done</h2>
  <div class="steps">
    <div class="step"><div class="n">STEP 1</div><b>Rules find the facts</b><span>Fixed rules read each file and record every issue with its file and line.</span></div>
    <div class="step"><div class="n">STEP 2</div><b>Local AI explains</b><span>A local model may improve the wording of impact and fix. Anything it says that is not in the evidence is rejected.</span></div>
    <div class="step"><div class="n">STEP 3</div><b>A person decides</b><span>An analyst marks each issue Verified, Needs Edit or Hallucination. Only Verified issues are in this report.</span></div>
  </div>
  <ul class="how">{how}</ul>
</section>"""

    trs = "".join(
        f"<tr><td>AEG-{n:03d}</td><td>{esc(f['title'])}</td><td>{badge(f['severity'])}</td>"
        f"<td>{f.get('cvss_score') if f.get('cvss_score') is not None else '—'}</td><td>{esc(f.get('asset') or '—')}</td></tr>"
        for n, f in enumerate(verified, 1))
    overview = f"""
<section>
  <h2><span class="num">5</span>Findings at a glance</h2>
  <table class="t"><tr><th>ID</th><th>Issue</th><th>Severity</th><th>CVSS</th><th>Affected asset</th></tr>{trs}</table>
</section>"""

    cards = []
    for n, f in enumerate(verified, 1):
        art = by_art.get(f["artifact_id"], {})
        evs = "".join(
            f'<div class="ev"><span class="loc">{esc(e.get("file"))}:{esc(e.get("line"))}'
            f'{("-" + esc(e["line_end"])) if e.get("line_end") and e.get("line_end") != e.get("line") else ""}</span>'
            f'{esc(e.get("snippet", ""))}</div>' for e in (f.get("evidence") or [])[:3])
        notes = (f'<div class="label">Analyst notes</div><p>{esc(f["analyst_notes"])}</p>'
                 if (f.get("analyst_notes") or "").strip() else "")
        cvss = f.get("cvss_score")
        cards.append(f"""
<div class="card" style="border-left-color:{SEV_COLOR.get(f['severity'], '#475569')}">
  <div class="card-head"><div><div class="id">AEG-{n:03d}</div><h3>{esc(f['title'])}</h3></div>{badge(f['severity'])}</div>
  <div class="facts"><span><b>Asset:</b> {esc(f.get('asset') or '—')}</span><span><b>File:</b> {esc(art.get('filename', '—'))}</span>
    <span><b>CVSS 3.1:</b> {cvss if cvss is not None else 'n/a'}</span><span><b>CWE / OWASP:</b> {esc(f.get('cwe_owasp') or '—')}</span>
    <span><b>Source:</b> {esc(source_label(f))}</span></div>
  <div class="label">Evidence</div>{evs or '<p class="muted">—</p>'}
  <div class="label">Why it matters</div><p>{esc(f.get('impact') or '—')}</p>
  <div class="label">How to fix</div><p>{esc(f.get('remediation') or '—')}</p>
  {notes}
  {f'<p class="muted" style="font-size:8pt;margin-top:2mm">CVSS vector: {esc(f["cvss_vector"])}</p>' if f.get('cvss_vector') else ''}
</div>""")
    details = f"""
<section>
  <h2><span class="num">6</span>Findings in detail</h2>{''.join(cards)}
</section>"""

    review = stats.get("by_review_status", {})
    src = stats.get("by_source_type", {})
    appendix = f"""
<section class="newpage">
  <h2><span class="num">A</span>Appendix — review statistics</h2>
  <table class="t"><tr><th>Item</th><th>Count</th></tr>
    <tr><td>Issues produced by the rules (all files)</td><td>{stats.get('findings', 0)}</td></tr>
    <tr><td>Verified by the analyst (in this report)</td><td>{review.get('Verified', 0)}</td></tr>
    <tr><td>Needs edit (excluded)</td><td>{review.get('Needs Edit', 0)}</td></tr>
    <tr><td>Rejected as AI hallucination (excluded)</td><td>{review.get('Hallucination', 0)}</td></tr>
    <tr><td>Not yet reviewed (excluded)</td><td>{review.get('Pending', 0)}</td></tr>
    <tr><td>Found by rules only</td><td>{src.get('Deterministic', 0)}</td></tr>
    <tr><td>Wording improved by local AI</td><td>{src.get('AI-Enriched', 0)}</td></tr>
    <tr><td>Collected by authorized active tools</td><td>{stats.get('by_collection_type', {}).get('Active', 0)}</td></tr>
  </table>
  <p class="muted" style="margin-top:4mm">Severity follows the CVSS 3.1 base score computed from each vector on the server.
  Evidence snippets are copied from the cited line; secrets are shown as [REDACTED].</p>
</section>"""

    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{esc(title)}</title>'
            f"<style>{CSS}</style></head><body>{cover}{summary}{roe}{scope}{method}{overview}{details}{appendix}</body></html>")


def build_pdf(data: dict, pdf_out: Path) -> None:
    html_doc = render(data)
    tmp = pdf_out.with_suffix(".html")
    tmp.write_text(html_doc, encoding="utf-8")
    footer_title = esc((data.get("title") or f"VAPT Assessment Report — {data['engagement']['name']}")[:90])
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page()
        page.goto(tmp.as_uri(), wait_until="networkidle")
        page.pdf(path=str(pdf_out), format="A4", print_background=True, display_header_footer=True,
                 header_template="<div></div>",
                 footer_template=('<div style="width:100%;font-size:7.5px;color:#5b6779;font-family:Segoe UI,Arial;'
                                  'padding:0 15mm;display:flex;justify-content:space-between;">'
                                  f'<span>{footer_title}</span><span>Page <span class="pageNumber"></span> of '
                                  '<span class="totalPages"></span></span></div>'),
                 margin={"top": "16mm", "bottom": "18mm", "left": "15mm", "right": "15mm"})
        b.close()
    tmp.unlink(missing_ok=True)
    print(f"OK PDF -> {pdf_out}")


def add_docx_logos(docx_path: Path) -> None:
    import docx
    from docx.shared import Mm
    doc = docx.Document(str(docx_path))
    first = doc.paragraphs[0] if doc.paragraphs else doc.add_paragraph()
    p = first.insert_paragraph_before()
    p.add_run().add_picture(str(ASSETS / "logo-depi.png"), height=Mm(18))
    p.add_run("      ")
    p.add_run().add_picture(str(ASSETS / "logo-mcit-official.png"), height=Mm(15))
    p.add_run("      ")
    p.add_run().add_picture(str(ASSETS / "logo-cyvex.png"), height=Mm(13))
    doc.save(str(docx_path))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("data_json")
    ap.add_argument("--pdf", required=True)
    ap.add_argument("--md")
    ap.add_argument("--docx")
    a = ap.parse_args()
    data = json.loads(Path(a.data_json).read_text(encoding="utf-8"))
    build_pdf(data, Path(a.pdf))
    if a.md and a.docx:
        sys.path.insert(0, str(Path(__file__).parent))
        from build_vapt_report import build_docx
        eng = data["engagement"]
        build_docx(Path(a.md), Path(a.docx), data.get("title") or f"VAPT Assessment Report - {eng['name']}",
                   f"{len(data['verified'])} analyst-verified finding(s)", analyst=data.get("analyst") or "—",
                   date=date.today().isoformat(), scope=eng.get("client_or_lab") or "Lab")
        add_docx_logos(Path(a.docx))
    return 0


if __name__ == "__main__":
    sys.exit(main())
