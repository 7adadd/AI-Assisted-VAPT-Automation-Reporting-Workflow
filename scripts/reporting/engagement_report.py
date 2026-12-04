#!/usr/bin/env python3
"""Render an engagement's analyst-Verified findings into report Markdown.

The output is fed to build_vapt_report.py (PDF via Playwright, DOCX via python-docx).
Only findings with review_status == "Verified" are reported; every finding keeps its
source citation (file:line) and is labelled Deterministic or AI-Enriched.
"""
from __future__ import annotations

from collections import Counter
from datetime import date

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
TRACK_LABEL = {"nmap": "Network scan (Nmap)", "enum": "SMB/LDAP enumeration", "bloodhound": "Active Directory (BloodHound)",
               "mobile": "Android application (source/manifest)", "http": "Web application (HTTP captures)"}
METHOD = {
    "nmap": "Nmap XML/normal output parsed per host and port; services, versions, CPEs and NSE script results "
            "evaluated against exposure-aware rules (loopback vs private vs public).",
    "enum": "enum4linux / SMB / LDAP output parsed per section (policy, users, groups, shares) with line citations.",
    "bloodhound": "BloodHound graph normalised (fixture and SharpHound schemas); breadth-first shortest paths to "
                  "Tier-0 objects with hop-by-hop justification; DCSync only when both replication rights are joined.",
    "mobile": "AndroidManifest parsed with DTDs/entities refused; first-party Java/Kotlin reviewed after filtering "
              "third-party libraries; secrets redacted.",
    "http": "Raw/Burp HTTP transactions paired; payload-to-response correlation for injection classes; cookies, "
            "headers, JWTs and reflections evaluated with exact request/response line citations.",
}


def _md(text) -> str:
    """Neutralise characters that would break Markdown tables / inject HTML."""
    return str(text if text is not None else "").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").strip()


def _fence(text: str) -> str:
    text = str(text or "").replace("```", "'''")
    return f"```text\n{text}\n```"


def build_markdown(engagement: dict, artifacts: list[dict], verified: list[dict], stats: dict,
                   analyst: str | None = None) -> str:
    verified = sorted(verified, key=lambda f: (SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 9,
                                               -(f.get("cvss_score") or 0), f["id"]))
    counts = Counter(f["severity"] for f in verified)
    by_id = {a["id"]: a for a in artifacts}
    tracks = sorted({a["artifact_type"] for a in artifacts})
    worst = next((s for s in SEV_ORDER if counts.get(s)), None)
    out: list[str] = []
    out += ["# Executive Summary", "",
            f"Engagement **{_md(engagement['name'])}** ({_md(engagement.get('client_or_lab') or 'lab')}) was assessed "
            f"through passive, offline analysis of {len(artifacts)} local artifact(s) covering "
            f"{', '.join(TRACK_LABEL.get(t, t) for t in tracks) or 'no tracks'}. "
            f"{len(verified)} finding(s) were verified by an analyst and are included in this report"
            + (f"; the highest severity is **{worst}**." if worst else "."), "",
            "| Severity | Verified findings |", "|---|---|"]
    out += [f"| {s} | {counts.get(s, 0)} |" for s in SEV_ORDER]
    out += ["", "No live scanning or exploitation was performed; every finding is tied to a cited line of a local "
            "artifact and was reviewed by a human before inclusion.", ""]
    if engagement.get("notes"):
        out += ["**Engagement notes:** " + _md(engagement["notes"]), ""]

    out += ["# Scope and Artifacts", "", "| # | Artifact | Type | SHA-256 | Size |", "|---|---|---|---|---|"]
    for i, a in enumerate(artifacts, 1):
        out.append(f"| {i} | {_md(a['filename'])} | {TRACK_LABEL.get(a['artifact_type'], a['artifact_type'])} | "
                   f"`{a['sha256'][:16]}…` | {a.get('size_bytes', 0):,} B |")
    out += ["", "# Methodology", "",
            "1. **Stage 1 - deterministic extraction** (offline, < 200 ms per artifact): rule engines emit findings "
            "with CVSS 3.1 vectors and exact source-line evidence; snippets must match the cited line or be redacted.",
            "2. **Stage 2 - local AI enrichment** (optional, Ollama on 127.0.0.1): the model may only rewrite impact, "
            "remediation and OWASP/MASVS mapping; a grounding guard rejects any host, port, account, file, line or "
            "CVE not observed in Stage 1, and any exploitation claim.",
            "3. **Analyst review**: each finding is marked Verified, Needs Edit or Hallucination; only Verified "
            "findings appear below.", ""]
    for t in tracks:
        out.append(f"- *{TRACK_LABEL.get(t, t)}*: {METHOD.get(t, '')}")
    out.append("")

    out += ["# Findings Overview", "", "| ID | Title | Severity | CVSS | Asset | Source |", "|---|---|---|---|---|---|"]
    for n, f in enumerate(verified, 1):
        out.append(f"| AEG-{n:03d} | {_md(f['title'])} | {f['severity']} | "
                   f"{f.get('cvss_score') if f.get('cvss_score') is not None else '-'} | {_md(f.get('asset') or '-')} | "
                   f"{f.get('source_type', 'Deterministic')} |")
    out.append("")

    out += ["# Detailed Findings", ""]
    for n, f in enumerate(verified, 1):
        art = by_id.get(f["artifact_id"], {})
        out += [f"## AEG-{n:03d} - {_md(f['title'])}", "",
                "| Field | Value |", "|---|---|",
                f"| Severity | **{f['severity']}** |",
                f"| CVSS 3.1 | {f.get('cvss_score') if f.get('cvss_score') is not None else 'n/a'} "
                f"{('`' + f['cvss_vector'] + '`') if f.get('cvss_vector') else ''} |",
                f"| CWE / OWASP | {_md(f.get('cwe_owasp') or 'Unmapped')} |",
                f"| Confidence | {_md(f.get('confidence') or 'Firm')} |",
                f"| Asset | {_md(f.get('asset') or '-')} |",
                f"| Artifact | {_md(art.get('filename', '-'))} |",
                f"| Source | {f.get('source_type', 'Deterministic')} (rule `{_md(f.get('rule_id') or '-')}`) |", "",
                "**Evidence**", ""]
        for e in (f.get("evidence") or [])[:4]:
            span = f"{e.get('line')}" + (f"-{e['line_end']}" if e.get("line_end") and e.get("line_end") != e.get("line") else "")
            out += [f"`{_md(e.get('file'))}:{span}`", "", _fence(e.get("snippet", "")), ""]
        out += ["**Impact**", "", _md(f.get("impact")), "", "**Remediation**", "", _md(f.get("remediation")), ""]
        if (f.get("analyst_notes") or "").strip():
            out += ["**Analyst notes**", "", _md(f["analyst_notes"]), ""]

    review = stats.get("by_review_status", {})
    total = stats.get("findings", 0)
    out += ["# Appendix A - Validation Statistics", "",
            "| Metric | Value |", "|---|---|",
            f"| Findings produced (all artifacts) | {total} |",
            f"| Verified (reported) | {review.get('Verified', 0)} |",
            f"| Needs Edit | {review.get('Needs Edit', 0)} |",
            f"| Rejected as hallucination | {review.get('Hallucination', 0)} |",
            f"| Pending review (excluded) | {review.get('Pending', 0)} |",
            f"| Deterministic findings | {stats.get('by_source_type', {}).get('Deterministic', 0)} |",
            f"| AI-enriched findings | {stats.get('by_source_type', {}).get('AI-Enriched', 0)} |",
            f"| Report generated | {date.today().isoformat()} |"]
    if analyst:
        out.append(f"| Analyst | {_md(analyst)} |")
    out.append("")
    return "\n".join(out)
