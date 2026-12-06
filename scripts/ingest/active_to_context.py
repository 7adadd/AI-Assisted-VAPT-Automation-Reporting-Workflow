#!/usr/bin/env python3
"""Parse authorised Active Mode tool output into grounded, line-cited findings.

Supported artifacts (all offline, deterministic, bounded):

* nuclei JSON-lines (``-jsonl`` / ``-json``)
* sqlmap console log (text)
* httpx JSON-lines (ProjectDiscovery)
* ffuf ``-of json`` output
* subfinder JSON-lines or plain host lines

The public API mirrors the other Stage 1 ingesters used by
``scripts/analysis_pipeline.py``::

    detect_active_type(raw, filename="input.txt") -> str | None
    analyze_active(raw, filename, active_type="auto") -> {"facts", "warnings", "findings"}

Only explicit nuclei/sqlmap confirmations become ``Confirmed`` findings. httpx,
ffuf and subfinder output is reconnaissance surface: it yields bounded ``Info``
facts plus one aggregate ``Info`` finding, never a vulnerability per line.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Iterable

try:  # imported as a package (ingest.active_to_context)
    from .finding_common import evidence as _ev, make_finding, sort_findings, vector
except ImportError:  # imported as a top-level module
    from finding_common import evidence as _ev, make_finding, sort_findings, vector

try:
    from .active_web_to_context import WEB_ACTIVE_TYPES, analyze_web_active, detect_web_active
    from .active_ad_to_context import AD_ACTIVE_TYPES, analyze_ad_active, detect_ad_active
except ImportError:
    from active_web_to_context import WEB_ACTIVE_TYPES, analyze_web_active, detect_web_active
    from active_ad_to_context import AD_ACTIVE_TYPES, analyze_ad_active, detect_ad_active

ACTIVE_TYPES = ("nuclei", "sqlmap", "httpx", "ffuf", "subfinder") + WEB_ACTIVE_TYPES + AD_ACTIVE_TYPES

MAX_CHARS = 4_000_000      # hard cap on analyzed text (memory / runtime)
MAX_LINES = 50_000
MAX_FINDINGS = 100         # surface tools aggregate, but keep a hard ceiling
MAX_FACTS = 500            # entries retained per facts list
MAX_WARNINGS = 40
MAX_SNIPPET = 280

NUCLEI_SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium",
                   "low": "Low", "info": "Info", "informational": "Info", "unknown": "Info"}
SEVERITY_VALUES = {"Critical", "High", "Medium", "Low", "Info"}

SQLMAP_HEADING = re.compile(r"(?i)sqlmap identified the following injection point")
SQLMAP_PARAM = re.compile(r"^\s*Parameter:\s*(?P<name>[^\s(]+)\s*\((?P<place>[^)]+)\)\s*$")
SQLMAP_TYPE = re.compile(r"^\s*Type:\s*(?P<value>.+?)\s*$")
SQLMAP_TITLE = re.compile(r"^\s*Title:\s*(?P<value>.+?)\s*$")
SQLMAP_PAYLOAD = re.compile(r"^\s*Payload:\s*(?P<value>.+?)\s*$")
SQLMAP_TECHNIQUE = re.compile(
    r"(?i)boolean-based|time-based|union query|error-based|stacked queries|inline query|out-of-band")
SQLMAP_INJECTABLE = re.compile(
    r"(?i)\[(?:INFO|WARNING|CRITICAL)\]\s+(?P<place>[A-Za-z][\w -]*?)\s+parameter\s+"
    r"'(?P<name>[^']+)'\s+appears to be\s+(?P<detail>.+?)\s+injectable")
SQLMAP_NEGATIVE = re.compile(r"(?i)not\s+appear|does\s+not\s+appear|not\s+injectable|"
                             r"all tested parameters do not appear")
SQLMAP_DBMS = re.compile(r"(?i)back-end DBMS:\s*(?P<value>.+?)\s*$")
SQLMAP_URL = re.compile(r"https?://[^\s'\"<>]+")

HOSTNAME = re.compile(
    r"^(?:\*\.)?(?=.{1,253}\.?$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)+"
    r"[A-Za-z]{2,63}\.?$")
IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

NO_FINDING_SQLMAP_WARNING = (
    "sqlmap: no explicit injection confirmation was found. 'testing', 'heuristic' and "
    "'does not appear to be injectable' lines are not treated as findings.")


# --------------------------------------------------------------------- utils
def _add_warning(warnings: list[str], message: str) -> None:
    if message and message not in warnings and len(warnings) < MAX_WARNINGS:
        warnings.append(message)


def _bounded_text(raw: str, warnings: list[str]) -> tuple[str, list[str]]:
    text = raw if isinstance(raw, str) else ("" if raw is None else str(raw))
    text = text.lstrip("\ufeff")
    if len(text) > MAX_CHARS:
        cut = text.rfind("\n", 0, MAX_CHARS)
        text = text[:cut if cut > 0 else MAX_CHARS]
        _add_warning(warnings, f"Input truncated to the first {MAX_CHARS:,} characters.")
    lines = text.splitlines()
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES]
        text = "\n".join(lines)
        _add_warning(warnings, f"Input truncated to the first {MAX_LINES:,} lines.")
    return text, lines


def _malformed_warning(tool: str, numbers: list[int]) -> str:
    shown = ", ".join(str(n) for n in numbers[:5])
    more = f" (+{len(numbers) - 5} more)" if len(numbers) > 5 else ""
    return f"{tool}: {len(numbers)} malformed line(s) skipped (line {shown}{more})."


def _bounded(entries: list, label: str, warnings: list[str]) -> list:
    if len(entries) > MAX_FACTS:
        _add_warning(warnings, f"{label}: {len(entries) - MAX_FACTS} additional entry/entries "
                               f"beyond the first {MAX_FACTS} were not retained in facts.")
        return entries[:MAX_FACTS]
    return entries


def _snippet(lines: list[str], lineno: int, needle: str | None = None) -> str:
    """Exact substring of the cited line, windowed around ``needle`` when long."""
    text = lines[lineno - 1].strip()
    if len(text) <= MAX_SNIPPET:
        return text
    if needle:
        index = text.lower().find(needle.lower())
        if index >= 0:
            start = max(0, index - 60)
            return text[start:start + MAX_SNIPPET].strip()
    return text[:MAX_SNIPPET].strip()


def _span(filename: str, lines: list[str], lineno: int | None, needle: str | None = None) -> dict | None:
    if not isinstance(lineno, int) or not 1 <= lineno <= len(lines):
        return None
    return _ev(filename, lines, lineno, snippet=_snippet(lines, lineno, needle), redacted=False)


def _slug(value: str, limit: int = 60) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", str(value or "")).strip("-").upper()
    return slug[:limit] or "UNKNOWN"


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [part for part in re.split(r"[,;\s]+", value) if part]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if isinstance(item, (str, int, float))]
    return []


def _classify_ids(info: dict, template_id: str) -> tuple[list[str], list[str]]:
    """CWE / CVE identifiers that are literally present in the artifact."""
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    cwes: list[str] = []
    for item in _as_list(classification.get("cwe-id") or classification.get("cwe_id")):
        match = re.fullmatch(r"(?i)cwe[-_ ]?(\d{1,4})", item.strip())
        if match:
            cwe = "CWE-" + match.group(1)
            if cwe not in cwes:
                cwes.append(cwe)
    cves: list[str] = []
    raw_cves = list(_as_list(classification.get("cve-id") or classification.get("cve_id")))
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", template_id or "", re.I):
        raw_cves.append(template_id)
    for item in raw_cves:
        for match in re.findall(r"CVE-\d{4}-\d{4,7}", item, re.I):
            cve = match.upper()
            if cve not in cves:
                cves.append(cve)
    return cwes, cves


def _active_finding(rule: str, title: str, cwe: str, spans: Iterable[dict | None], impact: str,
                    remediation: str, *, severity: str, confidence: str, asset: str | None,
                    cvss: str | None = None, references: list[str] | None = None) -> dict:
    severity = severity if severity in SEVERITY_VALUES else "Info"
    kwargs = {"severity": severity, "max_severity": severity, "confidence": confidence,
              "asset": asset, "references": references or []}
    finding = None
    if cvss:
        try:
            finding = make_finding(rule, title, cwe, spans, impact, remediation, cvss=cvss, **kwargs)
        except ValueError:
            finding = None
    if finding is None:
        finding = make_finding(rule, title, cwe, spans, impact, remediation, **kwargs)
    finding["source_type"] = "Active"
    finding["verification_status"] = "Deterministic"
    return finding


# ----------------------------------------------------------------- detection
def _classify_object(obj) -> str | None:
    if not isinstance(obj, dict):
        return None
    info = obj.get("info")
    if "template-id" in obj or (isinstance(info, dict) and "severity" in info and
                                ("matched-at" in obj or "matched" in obj or "host" in obj)):
        return "nuclei"
    if isinstance(obj.get("results"), list) and ("config" in obj or "commandline" in obj):
        return "ffuf"
    if ("input" in obj and "url" in obj and "status" in obj
            and ("length" in obj or "words" in obj)):
        return "ffuf"
    if "url" in obj and "template-id" not in obj and any(
            key in obj for key in ("status_code", "content_length", "webserver", "tech",
                                   "scheme", "content_type", "final_url", "content-type")):
        return "httpx"
    if ("host" in obj and "url" not in obj and "status_code" not in obj
            and ("source" in obj or "input" in obj)):
        return "subfinder"
    return None


def _dominant(kinds: list[str]) -> str | None:
    if not kinds:
        return None
    order: list[str] = []
    counts: dict[str, int] = {}
    for kind in kinds:
        if kind not in order:
            order.append(kind)
        counts[kind] = counts.get(kind, 0) + 1
    return max(order, key=lambda kind: (counts[kind], -order.index(kind)))


def _detect_json_lines(text: str) -> str | None:
    kinds: list[str] = []
    checked = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped[0] not in "{[":
            continue
        checked += 1
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        kind = _classify_object(obj)
        if kind:
            kinds.append(kind)
        if checked >= 200:
            break
    return _dominant(kinds)


def _classify_document(doc) -> str | None:
    if not isinstance(doc, dict):
        return None
    results = doc.get("results")
    if isinstance(results, list):
        if any(isinstance(item, dict) and _classify_object(item) == "ffuf" for item in results):
            return "ffuf"
        commandline = json.dumps(doc.get("config") or {}, ensure_ascii=False).lower()
        if "config" in doc or "commandline" in doc or "ffuf" in commandline:
            return "ffuf"
    return _classify_object(doc)


def _looks_sqlmap(text: str) -> bool:
    lower = text.lower()
    markers = ("testing connection to the target url",
               "sqlmap identified the following injection point",
               "back-end dbms:",
               "all tested parameters do not appear to be injectable",
               "heuristic (basic) test shows that",
               "usage of sqlmap for attacking targets")
    hits = sum(1 for marker in markers if marker in lower)
    if "sqlmap" in lower and hits >= 1:
        return True
    if hits >= 2:
        return True
    if (re.search(r"(?m)^\s*Parameter:\s*\S+\s*\([^)]+\)", text)
            and re.search(r"(?m)^\s*Type:\s*\S", text)
            and ("injection point" in lower or "injectable" in lower)):
        return True
    return False


def _filename_hint(filename: str) -> str | None:
    name = Path(filename or "").name.lower()
    for kind in ACTIVE_TYPES:
        if kind in name:
            return kind
    if "subdomains" in name:
        return "subfinder"
    return None


def _plain_hosts(text: str, limit: int = 500) -> bool:
    seen = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not (HOSTNAME.match(stripped) or IPV4.match(stripped)):
            return False
        seen += 1
        if seen >= limit:
            break
    return seen > 0


def detect_active_type(raw: str, filename: str = "input.txt") -> str | None:
    """Detect one of the supported Active Mode artifacts, or ``None``."""
    if not isinstance(raw, str):
        raw = "" if raw is None else str(raw)
    text = raw.lstrip("\ufeff \r\n\t")
    if not text.strip():
        return None
    if len(text) > MAX_CHARS:
        text = text[:MAX_CHARS]

    if text.lstrip().startswith("{"):
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict):
            kind = _classify_document(doc)
            if kind:
                return kind

    kind = _detect_json_lines(text)
    if kind:
        return kind
    if _looks_sqlmap(text):
        return "sqlmap"
    hinted = _filename_hint(filename)
    if hinted:
        return hinted
    if _plain_hosts(text):
        return "subfinder"
    return detect_web_active(raw, filename) or detect_ad_active(raw, filename)


# ------------------------------------------------------------------- nuclei
def _analyze_nuclei(text: str, lines: list[str], filename: str, warnings: list[str]) -> tuple[dict, list[dict]]:
    facts: dict = {"scanner": "nuclei", "results": [], "summary": {}}
    findings: list[dict] = []
    malformed: list[int] = []
    seen: set = set()
    templates: set[str] = set()
    hosts: set[str] = set()
    severity_counts: dict[str, int] = {}
    missing_location = False
    valid_results = 0

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            malformed.append(lineno)
            continue
        if not isinstance(obj, dict):
            malformed.append(lineno)
            continue

        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        valid_results += 1
        template_id = str(obj.get("template-id") or obj.get("template") or "").strip()
        name = str(info.get("name") or template_id or "Unnamed nuclei template").strip()
        raw_severity = str(info.get("severity") or "").strip()
        severity = NUCLEI_SEVERITY.get(raw_severity.lower())
        if severity is None:
            severity = "Info"
            if raw_severity:
                _add_warning(warnings, f"nuclei: unrecognised severity '{raw_severity[:24]}' on line "
                                       f"{lineno} mapped to Info.")
        matched_at = obj.get("matched-at") or obj.get("matched") or obj.get("url") or obj.get("host")
        matched_at = str(matched_at).strip() if matched_at else None
        host = str(obj.get("host") or "").strip() or None
        matcher = str(obj.get("matcher-name") or "").strip() or None
        asset = matched_at or host
        cwes, cves = _classify_ids(info, template_id)

        entry = {
            "template_id": template_id or None,
            "name": name,
            "severity": severity,
            "raw_severity": raw_severity or None,
            "type": obj.get("type"),
            "host": host,
            "matched_at": matched_at,
            "matcher_name": matcher,
            "cwe": cwes,
            "cve": cves,
            "tags": _as_list(info.get("tags"))[:20],
            "line": lineno,
        }
        facts["results"].append(entry)
        templates.add(template_id or name)
        if host:
            hosts.add(host)
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

        if not asset:
            if not missing_location:
                missing_location = True
                _add_warning(warnings, f"nuclei: result on line {lineno} has no host/matched-at; "
                                       "line citations for that result were omitted.")
            continue
        rule = "NUCLEI-" + _slug(template_id or name)
        key = (rule, asset, matcher)
        if key in seen:
            continue
        seen.add(key)

        description = str(info.get("description") or "").strip()
        impact = (f"{description[:360]} (nuclei template '{template_id or name}' matched at "
                  f"{asset}.)") if description else \
            f"The nuclei template '{template_id or name}' matched at {asset}, confirming the condition it tests."
        remediation = str(info.get("remediation") or "").strip()[:400] or (
            "Review the template's reference/advisory, apply the vendor fix and re-run the template to confirm.")
        references = []
        for ref in _as_list(info.get("reference"))[:5]:
            if ref.startswith(("http://", "https://")):
                references.append(ref)

        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        cvss = classification.get("cvss-metrics") or classification.get("cvss_metrics") or info.get("cvss-metrics")
        cvss = str(cvss).strip() if cvss else None
        cwe = " / ".join(cwes[:3] + cves[:3]) or "Unmapped"
        finding = _active_finding(
            rule, f"{name} ({template_id})" if template_id and template_id != name else name,
            cwe, [_span(filename, lines, lineno, '"template-id"')], impact, remediation,
            severity=severity, confidence="Confirmed", asset=asset, cvss=cvss,
            references=references)
        if finding["evidence"]:
            findings.append(finding)

    if malformed:
        _add_warning(warnings, _malformed_warning("nuclei", malformed))
    if not facts["results"] and text.strip():
        _add_warning(warnings, "nuclei: no valid JSON result objects were found.")
    facts["results"] = _bounded(facts["results"], "nuclei", warnings)
    facts["summary"] = {"results": valid_results,
                        "templates": sorted(templates)[:50],
                        "hosts": sorted(hosts)[:100],
                        "severities": dict(sorted(severity_counts.items()))}
    return facts, findings


# ------------------------------------------------------------------- sqlmap
def _sqlmap_target(lines: list[str]) -> str | None:
    for line in lines[:120]:
        match = SQLMAP_URL.search(line)
        if match:
            return match.group(0).rstrip(".,);")
    return None


def _analyze_sqlmap(text: str, lines: list[str], filename: str, warnings: list[str]) -> tuple[dict, list[dict]]:
    target = _sqlmap_target(lines)
    dbms = None
    for line in lines:
        match = SQLMAP_DBMS.search(line.strip())
        if match:
            dbms = match.group("value")
            break
    vulnerabilities: list[dict] = []
    findings: list[dict] = []
    seen: set = set()
    parameters = 0

    def add(parameter: str, place: str, techniques: list[str], title: str | None,
            payload: str | None, lineno: int, type_line: int | None, heading_line: int | None) -> None:
        key = (parameter.lower(), place.lower())
        if key in seen:
            return
        seen.add(key)
        record = {"parameter": parameter, "location": place,
                  "techniques": techniques, "title": title, "payload": payload[:200] if payload else None,
                  "line": lineno, "type_line": type_line}
        vulnerabilities.append(record)
        asset = f"{target} [{place} parameter '{parameter}']" if target else f"{place} parameter '{parameter}'"
        spans = [_span(filename, lines, heading_line, "identified the following injection point"),
                 _span(filename, lines, lineno, "Parameter:"),
                 _span(filename, lines, type_line, "Type:")]
        finding = _active_finding(
            "SQLMAP-SQLI",
            f"SQL injection confirmed in {place} parameter '{parameter}'"
            + (f": {', '.join(techniques[:3])}" if techniques else ""),
            "CWE-89 / OWASP A03:2021", spans,
            f"sqlmap confirmed that the {place} parameter '{parameter}' is injectable"
            + (f" ({', '.join(techniques)})" if techniques else "")
            + ". An attacker can change the SQL statement the application executes, which can lead to reading "
              "or modifying database contents and, depending on database privileges, further compromise. The log "
              "confirms injectability; it does not evidence that data was returned.",
            "Use parameterised queries / prepared statements for every query built from this input, validate "
            "input against an allow-list, apply least-privilege database accounts and return generic error pages.",
            severity="Critical", confidence="Confirmed", asset=asset,
            cvss=vector(ac="L", pr="L" if place.lower() in {"cookie", "http header", "referer", "user-agent"} else "N",
                        c="H", i="H", a="H"))
        if finding["evidence"]:
            findings.append(finding)

    for index, line in enumerate(lines):
        stripped = line.strip()
        if not stripped:
            continue
        parameter_match = SQLMAP_PARAM.match(stripped)
        if parameter_match:
            parameters += 1
            name = parameter_match.group("name")
            place = parameter_match.group("place").strip()
            types: list[str] = []
            titles: list[str] = []
            payloads: list[str] = []
            type_line = None
            for offset in range(index + 1, min(len(lines), index + 41)):
                candidate = lines[offset].strip()
                if not candidate:
                    break
                if candidate.startswith("---") or SQLMAP_PARAM.match(candidate) or candidate.startswith("["):
                    break
                type_match = SQLMAP_TYPE.match(candidate)
                if type_match:
                    types.append(type_match.group("value"))
                    type_line = type_line or offset + 1
                    continue
                title_match = SQLMAP_TITLE.match(candidate)
                if title_match:
                    titles.append(title_match.group("value"))
                    continue
                payload_match = SQLMAP_PAYLOAD.match(candidate)
                if payload_match:
                    payloads.append(payload_match.group("value"))
            if types and any(SQLMAP_TECHNIQUE.search(kind) for kind in types):
                heading_line = next((n + 1 for n in range(max(0, index - 60), index)
                                     if SQLMAP_HEADING.search(lines[n])), None)
                add(name, place, types, titles[0] if titles else None,
                    payloads[0] if payloads else None, index + 1, type_line, heading_line)
            continue

        if SQLMAP_NEGATIVE.search(stripped):
            continue
        explicit = SQLMAP_INJECTABLE.search(stripped)
        if explicit:
            detail = explicit.group("detail").strip().strip("'\"")
            place = explicit.group("place").strip()
            # Only accept messages that literally name the parameter as injectable.
            if "not" in detail.lower().split():
                continue
            add(explicit.group("name"), place, [detail] if detail else [], None, None,
                index + 1, None, None)

    if not findings:
        _add_warning(warnings, NO_FINDING_SQLMAP_WARNING)
    facts = {"scanner": "sqlmap", "target": target, "dbms": dbms,
             "parameters": parameters, "vulnerabilities": _bounded(vulnerabilities, "sqlmap", warnings),
             "summary": {"parameters": parameters, "confirmed": len(vulnerabilities)}}
    return facts, findings


# -------------------------------------------------------------------- httpx
def _analyze_httpx(text: str, lines: list[str], filename: str, warnings: list[str]) -> tuple[dict, list[dict]]:
    facts: dict = {"scanner": "httpx", "services": [], "summary": {}}
    findings: list[dict] = []
    malformed: list[int] = []
    statuses: dict[str, int] = {}
    technologies: set[str] = set()
    hosts: set[str] = set()

    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            malformed.append(lineno)
            continue
        if not isinstance(obj, dict) or not (obj.get("url") or obj.get("host")):
            malformed.append(lineno)
            continue
        url = str(obj.get("url") or obj.get("host")).strip()
        status = obj.get("status_code")
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = None
        tech = _as_list(obj.get("tech"))[:20]
        host = str(obj.get("host") or "").strip() or None
        entry = {"url": url, "host": host, "port": obj.get("port"), "scheme": obj.get("scheme"),
                 "status_code": status, "title": str(obj.get("title") or "")[:160] or None,
                 "webserver": obj.get("webserver"), "tech": tech,
                 "content_type": obj.get("content_type"), "content_length": obj.get("content_length"),
                 "final_url": obj.get("final_url"), "line": lineno}
        facts["services"].append(entry)
        if host:
            hosts.add(host)
        statuses[str(status) if status is not None else "unknown"] = \
            statuses.get(str(status) if status is not None else "unknown", 0) + 1
        technologies.update(tech)

    if malformed:
        _add_warning(warnings, _malformed_warning("httpx", malformed))
    facts["services"] = _bounded(facts["services"], "httpx", warnings)
    facts["summary"] = {"services": len(facts["services"]), "hosts": len(hosts),
                        "statuses": dict(sorted(statuses.items())),
                        "technologies": sorted(technologies)[:50]}
    if facts["services"]:
        spans = [_span(filename, lines, service["line"], '"url"') for service in facts["services"][:3]]
        finding = _active_finding(
            "ACTIVE-HTTPX-SURFACE",
            f"HTTP services observed: {len(facts['services'])} endpoint(s) across {len(hosts)} host(s)",
            "Unmapped", spans,
            "The listed HTTP endpoints answer from the tested vantage point and disclose status codes, titles and "
            "technology fingerprints. This is attack-surface information, not evidence of a vulnerability.",
            "Confirm every exposed service is intended, remove or authenticate administrative/debug endpoints, "
            "and keep the identified server/application versions patched.",
            severity="Info", confidence="Firm", asset=None)
        if finding["evidence"]:
            findings.append(finding)
    elif text.strip():
        _add_warning(warnings, "httpx: no valid JSON result lines were found.")
    return facts, findings


# --------------------------------------------------------------------- ffuf
def _locate(lines: list[str], candidates: list[str], start: int = 0) -> int | None:
    for needle in candidates:
        if not needle:
            continue
        for index in range(start, len(lines)):
            if needle in lines[index]:
                return index + 1
    for needle in candidates:
        if not needle:
            continue
        for index, line in enumerate(lines):
            if needle in line:
                return index + 1
    return None


def _ffuf_entry(item: dict, linen: int | None) -> dict:
    status = item.get("status")
    try:
        status = int(status)
    except (TypeError, ValueError):
        status = None
    return {"input": item.get("input") if isinstance(item.get("input"), dict) else None,
            "url": item.get("url"), "status": status, "length": item.get("length"),
            "words": item.get("words"), "lines": item.get("lines"),
            "content_type": item.get("content-type") or item.get("content_type"),
            "redirect": item.get("redirectlocation") or item.get("redirect_location"),
            "line": linen}


def _analyze_ffuf(text: str, lines: list[str], filename: str, warnings: list[str]) -> tuple[dict, list[dict]]:
    doc = None
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        _add_warning(warnings, f"ffuf: malformed JSON output ({exc.msg} at line {exc.lineno}); "
                               "attempting JSON-lines fallback.")

    results: list[dict] = []
    commandline = None
    if isinstance(doc, dict) and isinstance(doc.get("results"), list):
        commandline = (doc.get("config") or {}).get("commandline") if isinstance(doc.get("config"), dict) else None
        cursor = 0
        for item in doc["results"]:
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "")
            linen = _locate(lines, [url, json.dumps(url)], cursor)
            if linen is not None:
                cursor = linen - 1
            results.append(_ffuf_entry(item, linen))
    elif isinstance(doc, list):
        for item in doc:
            if isinstance(item, dict):
                results.append(_ffuf_entry(item, _locate(lines, [str(item.get("url") or "")])))
    elif isinstance(doc, dict) and doc.get("url"):
        results.append(_ffuf_entry(doc, _locate(lines, [str(doc.get("url") or "")])))
    else:
        malformed = 0
        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped or stripped[0] != "{":
                continue
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if isinstance(item, dict) and "url" in item:
                results.append(_ffuf_entry(item, lineno))
        if malformed:
            _add_warning(warnings, f"ffuf: {malformed} malformed result line(s) skipped.")

    statuses: dict[str, int] = {}
    for entry in results:
        key = str(entry["status"]) if entry["status"] is not None else "unknown"
        statuses[key] = statuses.get(key, 0) + 1
    target = None
    if results and results[0].get("url"):
        match = re.match(r"https?://[^/]+", str(results[0]["url"]))
        target = match.group(0) if match else None
    facts = {"scanner": "ffuf", "target": target, "commandline": str(commandline)[:300] if commandline else None,
             "results": _bounded(results, "ffuf", warnings),
             "summary": {"results": len(results), "statuses": dict(sorted(statuses.items()))}}
    findings: list[dict] = []
    if results:
        spans = [_span(filename, lines, entry["line"], '"url"')
                 for entry in results if entry["line"] is not None][:3]
        finding = _active_finding(
            "ACTIVE-FFUF-SURFACE",
            f"ffuf enumeration discovered {len(results)} response(s)"
            + (f" on {target}" if target else ""),
            "Unmapped", spans,
            "The enumerated paths/parameters answer with the listed status codes, extending the reachable attack "
            "surface (for example administrative panels, backups or hidden parameters). This is reconnaissance, "
            "not evidence of a vulnerability.",
            "Confirm each discovered resource is intended; remove backups/debug endpoints or protect them with "
            "authentication and network restrictions, then re-test the reduced surface.",
            severity="Info", confidence="Firm", asset=None)
        if finding["evidence"]:
            findings.append(finding)
    elif text.strip():
        _add_warning(warnings, "ffuf: no result objects were parsed from the output.")
    return facts, findings


# ---------------------------------------------------------------- subfinder
def _analyze_subfinder(text: str, lines: list[str], filename: str, warnings: list[str]) -> tuple[dict, list[dict]]:
    subdomains: list[dict] = []
    malformed: list[int] = []
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        record = None
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                obj = None
            if isinstance(obj, dict) and obj.get("host"):
                record = {"host": str(obj["host"]).strip(), "input": obj.get("input"),
                          "source": obj.get("source"), "line": lineno}
            elif obj is not None:
                malformed.append(lineno)
                continue
        if record is None:
            if HOSTNAME.match(stripped) or IPV4.match(stripped):
                record = {"host": stripped, "input": None, "source": None, "line": lineno}
            else:
                malformed.append(lineno)
                continue
        subdomains.append(record)

    if malformed:
        _add_warning(warnings, _malformed_warning("subfinder", malformed))
    unique = sorted({entry["host"].lower() for entry in subdomains})
    facts = {"scanner": "subfinder", "subdomains": _bounded(subdomains, "subfinder", warnings),
             "summary": {"hosts": len(unique), "sources": sorted({str(e["source"]) for e in subdomains
                                                                   if e.get("source")})[:20]}}
    findings: list[dict] = []
    if subdomains:
        spans = [_span(filename, lines, entry["line"]) for entry in subdomains[:3]]
        finding = _active_finding(
            "ACTIVE-SUBFINDER-SURFACE",
            f"Subdomain enumeration discovered {len(unique)} unique host(s)",
            "Unmapped", spans,
            "The discovered hostnames resolve or were enumerated for the target and widen the external attack "
            "surface (staging systems, forgotten services, third-party hosting). This is reconnaissance, not "
            "evidence of a vulnerability.",
            "Decommission unused hostnames, review DNS ownership including dangling CNAMEs, and inventory every "
            "host before testing it for weaknesses.",
            severity="Info", confidence="Firm", asset=None)
        if finding["evidence"]:
            findings.append(finding)
    elif text.strip():
        _add_warning(warnings, "subfinder: no hostnames were parsed from the output.")
    return facts, findings


# ------------------------------------------------------------------- public
def analyze_active(raw: str, filename: str = "input.txt", active_type: str = "auto") -> dict:
    """Analyze authorised Active Mode output with exact source-line citations."""
    warnings: list[str] = []
    text, lines = _bounded_text(raw, warnings)
    kind = active_type or "auto"
    if kind == "auto":
        kind = detect_active_type(text, filename)
    if kind not in ACTIVE_TYPES:
        if kind is None:
            raise ValueError("Cannot identify Active Mode artifact: choose its tool type explicitly or provide "
                             "a supported web, network or Active Directory output file.")
        raise ValueError(f"Unsupported active artifact type: {active_type}")

    if kind in WEB_ACTIVE_TYPES:
        facts, findings = analyze_web_active(text, filename, kind)
    elif kind in AD_ACTIVE_TYPES:
        facts, findings = analyze_ad_active(text, filename, kind)
    elif kind == "nuclei":
        facts, findings = _analyze_nuclei(text, lines, filename, warnings)
    elif kind == "sqlmap":
        facts, findings = _analyze_sqlmap(text, lines, filename, warnings)
    elif kind == "httpx":
        facts, findings = _analyze_httpx(text, lines, filename, warnings)
    elif kind == "ffuf":
        facts, findings = _analyze_ffuf(text, lines, filename, warnings)
    else:
        facts, findings = _analyze_subfinder(text, lines, filename, warnings)

    facts.setdefault("scanner", kind)
    findings = [finding for finding in findings if finding.get("evidence")]
    if len(findings) > MAX_FINDINGS:
        _add_warning(warnings, f"Finding cap reached: {len(findings) - MAX_FINDINGS} additional finding(s) "
                               f"were omitted (limit {MAX_FINDINGS}).")
        findings = findings[:MAX_FINDINGS]
    return {"facts": facts, "warnings": list(dict.fromkeys(warnings)), "findings": sort_findings(findings)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze authorised Active Mode tool output (offline).")
    parser.add_argument("artifact", help="Path to nuclei/sqlmap/httpx/ffuf/subfinder output")
    parser.add_argument("--type", default="auto", choices=("auto",) + ACTIVE_TYPES)
    parser.add_argument("--json-out", help="Write the full result as JSON")
    args = parser.parse_args()

    path = Path(args.artifact)
    raw = path.read_text(encoding="utf-8", errors="replace")
    result = analyze_active(raw, path.name, args.type)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"OK wrote {args.json_out}")
    else:
        print(json.dumps({"scanner": result["facts"].get("scanner"),
                          "findings": len(result["findings"]),
                          "warnings": result["warnings"]}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
