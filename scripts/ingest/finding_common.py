"""Shared, dependency-free finding model for the deterministic (Stage 1) engines.

Every engine emits findings through :func:`make_finding` so that the pipeline,
the SQLite engagement store and the report exporter all see one schema:

    rule_id, title, severity, cwe_or_owasp, confidence, cvss_vector,
    evidence=[{file, line, line_end, snippet}], impact, remediation, asset

Severity policy: when a rule supplies a CVSS 3.1 vector, the qualitative
severity is *derived from the computed base score* so the two can never
disagree. Rules without a vector (hygiene / informational items) declare an
explicit severity, which is capped at ``Low`` unless the rule says otherwise.
"""
from __future__ import annotations

import math
import re
from typing import Iterable

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
CONFIDENCE = ("Confirmed", "Firm", "Review Candidate")

# ---------------------------------------------------------------- CVSS 3.1
_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.5},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_VECTOR = re.compile(r"^CVSS:3\.[01]/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]$")


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss31(vector: str) -> tuple[float, str]:
    """Return (base_score, qualitative severity) for a CVSS 3.x base vector."""
    vector = (vector or "").strip()
    if not _VECTOR.match(vector):
        raise ValueError(f"Invalid CVSS 3.1 base vector: {vector!r}")
    m = dict(part.split(":", 1) for part in vector.split("/")[1:])
    changed = m["S"] == "C"
    iss = 1 - (1 - _W["CIA"][m["C"]]) * (1 - _W["CIA"][m["I"]]) * (1 - _W["CIA"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    pr = (_W["PR_C"] if changed else _W["PR_U"])[m["PR"]]
    exploitability = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
    if impact <= 0:
        return 0.0, "Info"
    base = _roundup(min((1.08 if changed else 1) * (impact + exploitability), 10))
    return base, rating(base)


def rating(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "Info"


def vector(av="N", ac="L", pr="N", ui="N", s="U", c="N", i="N", a="N") -> str:
    return f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}"


# ---------------------------------------------------------------- redaction
_SECRET_ASSIGN = re.compile(
    r"(?i)\b(pass(?:word|wd)?|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|private[_-]?key|session(?:id)?|token)(\s*[=:]\s*[\"']?)([^\s\"'&;,<>]{3,})")
_TOKENS = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[0-9A-Za-z]{36}|sk_(?:live|test)_[0-9A-Za-z]{16,}|"
    r"xox[abpr]-[0-9A-Za-z-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")


def redact(text: str, limit: int = 260) -> str:
    """Mask credential values while keeping the surrounding code readable."""
    text = _TOKENS.sub("[REDACTED]", str(text))
    text = _SECRET_ASSIGN.sub(lambda m: m.group(1) + m.group(2) + "[REDACTED]", text)
    return text.strip()[:limit]


# ---------------------------------------------------------------- builders
def evidence(file: str, lines: list[str], line: int | None, line_end: int | None = None,
             snippet: str | None = None, redacted: bool = True, marker: str | None = None) -> dict | None:
    """Evidence span bound to a real 1-based source line (never a guessed one).

    ``marker`` (regex) windows a long source line around the matching text so the
    quoted snippet is still an exact substring of the cited line.
    """
    if not isinstance(line, int) or not 1 <= line <= len(lines):
        return None
    end = line_end if isinstance(line_end, int) and line <= line_end <= len(lines) else line
    text = snippet if snippet is not None else lines[line - 1].strip()
    if snippet is None and marker and len(text) > 200:
        hit = re.search(marker, text, re.I)
        if hit:
            text = text[max(0, hit.start() - 60):hit.end() + 140].strip()
    if end > line and snippet is None:
        text = "\n".join(l.rstrip() for l in lines[line - 1:end])[:600]
    return {"file": file, "line": line, "line_end": end, "snippet": redact(text, 600) if redacted else text[:600]}


def make_finding(rule_id: str, title: str, cwe: str, ev: Iterable[dict | None], impact: str,
                 remediation: str, *, cvss: str | None = None, severity: str | None = None,
                 confidence: str = "Firm", asset: str | None = None, max_severity: str = "Low",
                 references: list[str] | None = None) -> dict:
    spans = [e for e in ev if e]
    if cvss:
        score, sev = cvss31(cvss)
    else:
        score = None
        sev = severity or "Info"
        # Without a CVSS justification a rule cannot exceed its declared ceiling.
        if SEVERITY_ORDER[sev] > SEVERITY_ORDER[max_severity]:
            sev = max_severity
    if confidence not in CONFIDENCE:
        raise ValueError(f"Unknown confidence {confidence}")
    return {
        "rule_id": rule_id, "title": title, "severity": sev, "cwe_or_owasp": cwe,
        "confidence": confidence, "cvss_vector": cvss, "cvss_score": score,
        "evidence": spans, "impact": impact, "remediation": remediation,
        "asset": asset, "references": references or [],
        "verification_status": "Deterministic", "source_type": "Deterministic",
    }


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0),
                                           -(f.get("cvss_score") or 0), f["title"]))
