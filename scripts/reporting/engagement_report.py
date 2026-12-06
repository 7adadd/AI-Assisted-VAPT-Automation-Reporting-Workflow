#!/usr/bin/env python3
"""Render an engagement's analyst-Verified findings into report Markdown.

The output is fed to build_vapt_report.py (PDF via Playwright, DOCX via python-docx).
Only findings with review_status == "Verified" are reported; every finding keeps its
source citation (file:line), Active/Uploaded collection provenance and Deterministic/AI-Enriched label.
"""
from __future__ import annotations

from collections import Counter
from datetime import date

SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
TRACK_LABEL = {"nmap": "Network scan (Nmap)", "enum": "SMB/LDAP enumeration", "bloodhound": "Active Directory (BloodHound)",
               "mobile": "Android application (source/manifest)", "http": "Web application (HTTP captures)",
               "subfinder": "Subdomain discovery (subfinder)", "httpx": "Web service discovery (httpx)",
               "ffuf": "Web content discovery (ffuf)", "sqlmap": "SQL injection validation (sqlmap)",
               "nuclei": "Template-based web scan (nuclei)", "dalfox": "XSS validation (Dalfox)",
               "katana": "Scoped web crawl (Katana)", "arjun": "Parameter discovery (Arjun)",
               "gospider": "Web crawl (Gospider)", "nikto": "Web server review (Nikto)",
               "whatweb": "Technology fingerprint (WhatWeb)", "wafw00f": "WAF fingerprint (WAFW00F)",
               "enum4linux-ng": "SMB/LDAP enumeration (enum4linux-ng)", "smbmap": "SMB share review (SMBMap)",
               "ldap": "Directory inventory (ldapdomaindump)", "certipy": "AD CS review (Certipy)",
               "dnsrecon": "DNS enumeration (DNSRecon)"}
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
    "subfinder": "Discovered hostnames were filtered through the engagement Scope Guard before any follow-up probe.",
    "httpx": "Only explicitly scoped URLs were probed; redirects were not followed. Live HTTP metadata is retained as surface evidence.",
    "ffuf": "A bounded common.txt content-discovery run used the scoped origin without recursion or redirect following.",
    "sqlmap": "Only explicit sqlmap injection confirmations became findings; testing, heuristic and negative lines did not.",
    "nuclei": "Nuclei template matches were retained with their original severity and exact JSON-line citation; interactsh was disabled.",
    "dalfox": "Only explicit Dalfox reflection/DOM results became XSS findings; informational results were not vulnerabilities.",
    "katana": "The crawler was restricted to the target FQDN, with redirects, page count, depth and request rate bounded.",
    "arjun": "Validated parameter names were forwarded to injection tools; credential-like and malformed names were excluded.",
    "gospider": "The scoped spider ran without third-party sources or redirect following; URLs are inventory only.",
    "nikto": "Nikto observations remain Low/Firm pending analyst configuration review; no exploitability is inferred.",
    "whatweb": "Technology fingerprints were retained as informational attack-surface evidence.",
    "wafw00f": "WAF fingerprints were retained as informational evidence, not proof of protection or weakness.",
    "enum4linux-ng": "Bounded SMB/RPC/LDAP enumeration was parsed from JSON with exact configuration citations.",
    "smbmap": "Share listing used --no-write-check; writable shares and signing observations were cited from the log.",
    "ldap": "ldapdomaindump JSON files were analyzed with original file:line citations for account and policy observations.",
    "certipy": "Certipy ran -dc-only; only explicitly reported AD CS vulnerabilities became findings.",
    "dnsrecon": "Standard DNS/SRV enumeration used the scoped nameserver without AXFR or dictionary brute force.",
}


def _source_label(finding: dict) -> str:
    source = finding.get("source_type", "Deterministic")
    return f"Active / {source}" if finding.get("collection_type") == "Active" else source


def _md(text) -> str:
    """Neutralise characters that would break Markdown tables / inject HTML."""
    return str(text if text is not None else "").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;").strip()


def _fence(text: str) -> str:
    text = str(text or "").replace("```", "'''")
    return f"```text\n{text}\n```"


def build_markdown(engagement: dict, artifacts: list[dict], verified: list[dict], stats: dict,
                   analyst: str | None = None, active_commands: list[dict] | None = None) -> str:
    verified = sorted(verified, key=lambda f: (SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 9,
                                               -(f.get("cvss_score") or 0), f["id"]))
    counts = Counter(f["severity"] for f in verified)
    by_id = {a["id"]: a for a in artifacts}
    tracks = sorted({a["artifact_type"] for a in artifacts})
    worst = next((s for s in SEV_ORDER if counts.get(s)), None)
    active_commands = list(active_commands or [])
    has_active = bool(active_commands or any(f.get("collection_type") == "Active" for f in verified))
    collection = "scope-guarded active collection followed by local artifact analysis" if has_active else "local artifact analysis"
    out: list[str] = []
    out += ["# Executive Summary", "",
            f"Engagement **{_md(engagement['name'])}** ({_md(engagement.get('client_or_lab') or 'lab')}) was assessed "
            f"through {collection} of {len(artifacts)} artifact(s) covering "
            f"{', '.join(TRACK_LABEL.get(t, t) for t in tracks) or 'no tracks'}. "
            f"{len(verified)} finding(s) were verified by an analyst and are included in this report"
            + (f"; the highest severity is **{worst}**." if worst else "."), "",
            "| Severity | Verified findings |", "|---|---|"]
    out += [f"| {s} | {counts.get(s, 0)} |" for s in SEV_ORDER]
    evidence_note = ("Active commands were constrained by the recorded scope; their output was then parsed locally. "
                     if has_active else "Only saved artifacts were analyzed; no active command audit is recorded. ")
    out += ["", evidence_note + "Every reported finding is tied to a cited file:line and was reviewed by a human before inclusion.", ""]
    if engagement.get("notes"):
        out += ["**Engagement notes:** " + _md(engagement["notes"]), ""]

    out += ["# Rules of Engagement", ""]
    if engagement.get("scope_text"):
        out += [f"**Platform / lab:** {_md(engagement.get('scope_platform') or 'Not recorded')}  ",
                f"**Authorization confirmed:** {_md(engagement.get('authorization_at') or 'Not recorded')}", "",
                "**Authorized scope (exact hosts/CIDRs; `*.example.org` explicitly includes subdomains):**", "",
                _fence(engagement["scope_text"]), ""]
    else:
        out += ["No active-scan scope or authorization was recorded for this engagement.", ""]
    if active_commands:
        out += ["## Command and Import Audit", "", "| Started (UTC) | Tool | Target / file | Status | Command / provenance |",
                "|---|---|---|---|---|"]
        for command in reversed(active_commands):
            out.append(f"| {_md(command.get('created_at') or '-')} | {_md(command.get('tool'))} | "
                       f"{_md(command.get('target'))} | {_md(command.get('status'))} | `{_md(command.get('command_text'))}` |")
        out.append("")
    else:
        out += ["No active commands or Active/Hexstrike imports are recorded.", ""]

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
                   f"{_source_label(f)} |")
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
                f"| Source | {_source_label(f)} (rule `{_md(f.get('rule_id') or '-')}`) |", "",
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
            f"| Active-collection findings | {stats.get('by_collection_type', {}).get('Active', 0)} |",
            f"| Report generated | {date.today().isoformat()} |"]
    if analyst:
        out.append(f"| Analyst | {_md(analyst)} |")
    out.append("")
    return "\n".join(out)
