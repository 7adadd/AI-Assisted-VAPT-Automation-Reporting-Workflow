"""Deterministic parsers for scoped Web Active Mode tools (no network execution)."""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Iterable

try:
    from .finding_common import evidence, make_finding, sort_findings, vector
except ImportError:
    from finding_common import evidence, make_finding, sort_findings, vector

WEB_ACTIVE_TYPES = ("dalfox", "katana", "arjun", "gospider", "nikto", "whatweb", "wafw00f")
MAX_RESULTS = 500
MAX_FINDINGS = 100


def _span(filename: str, lines: list[str], line: int | None, needle: str | None = None) -> dict | None:
    if not isinstance(line, int) or not 1 <= line <= len(lines):
        return None
    text = lines[line - 1].strip()
    if needle and needle.lower() in text.lower() and len(text) > 500:
        start = max(0, text.lower().index(needle.lower()) - 80)
        text = text[start:start + 500].strip()
    return evidence(filename, lines, line, snippet=text[:600])


def _finding(rule: str, title: str, cwe: str, spans: Iterable[dict | None], impact: str,
             remediation: str, *, severity: str = "Info", confidence: str = "Firm",
             asset: str | None = None, cvss: str | None = None) -> dict:
    kwargs = {"severity": severity, "max_severity": severity, "confidence": confidence, "asset": asset}
    finding = make_finding(rule, title, cwe, spans, impact, remediation, cvss=cvss, **kwargs) if cvss else \
        make_finding(rule, title, cwe, spans, impact, remediation, **kwargs)
    finding["source_type"] = "Active"
    return finding


def _surface(tool: str, entries: list[dict], lines: list[str], filename: str, text: str,
             title: str, impact: str) -> tuple[dict, list[dict]]:
    facts = {"scanner": tool, "results": entries[:MAX_RESULTS],
             "summary": {"results": len(entries), "truncated": max(0, len(entries) - MAX_RESULTS)}}
    if not entries:
        return facts, []
    spans = [_span(filename, lines, item.get("line")) for item in entries[:3]]
    finding = _finding(f"ACTIVE-{tool.upper().replace('-', '_')}-SURFACE", title, "Unmapped", spans,
                       impact,
                       "Review each observed technology, parameter and endpoint, remove unintended exposure, "
                       "and use the verified inventory to narrow the next authorized test.",
                       asset=None)
    return facts, [finding] if finding["evidence"] else []


def _objects(lines: list[str]) -> tuple[list[tuple[int, dict]], list[int]]:
    objects, malformed = [], []
    for lineno, line in enumerate(lines, 1):
        value = line.strip()
        if not value:
            continue
        if value.startswith("["):
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                objects.append((lineno, parsed))
            continue
        if not value.startswith("{"):
            continue
        try:
            obj = json.loads(value)
        except json.JSONDecodeError:
            malformed.append(lineno)
            continue
        if isinstance(obj, dict):
            objects.append((lineno, obj))
    return objects, malformed


def _locate(lines: list[str], *needles: str) -> int | None:
    for needle in needles:
        if not needle:
            continue
        for index, line in enumerate(lines):
            if needle in line:
                return index + 1
    return None


def _parse_dalfox(text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    objects, malformed = _objects(lines)
    results, findings, seen = [], [], set()
    for lineno, obj in objects:
        if isinstance(obj.get("meta"), dict) and not any(key in obj for key in ("type", "poc", "data", "payload")):
            continue
        item = obj.get("result") if isinstance(obj.get("result"), dict) else obj
        kind = str(item.get("type") or item.get("result_type") or item.get("class") or "").upper()
        poc = str(item.get("poc") or item.get("data") or item.get("url") or item.get("matched-at") or "").strip()
        param = str(item.get("param") or item.get("parameter") or "").strip()
        payload = str(item.get("payload") or "").strip()
        vulnerable = (kind in {"V", "R", "A", "VULNERABLE", "REFLECTED", "AST", "DOM"} or
                      item.get("vulnerable") is True or (poc and payload and kind != "I"))
        entry = {"type": kind or None, "poc": poc or None, "parameter": param or None,
                 "payload": payload[:300] or None, "confidence": item.get("confidence"),
                 "line": lineno}
        results.append(entry)
        if not vulnerable or not poc:
            continue
        key = (kind, poc, param)
        if key in seen:
            continue
        seen.add(key)
        confirmed = kind in {"V", "A", "VULNERABLE", "AST", "DOM"} or item.get("vulnerable") is True
        title_kind = "DOM/verified XSS" if kind in {"A", "AST", "DOM"} else "Reflected XSS"
        finding = _finding(
            "DALFOX-XSS", f"{title_kind} in parameter '{param or 'unspecified'}'", "CWE-79 / OWASP A03:2021",
            [_span(filename, lines, lineno, '"poc"')],
            f"Dalfox reported {kind or 'an XSS result'} at {poc}"
            + (f" in parameter '{param}'" if param else "")
            + ". The result identifies an attacker-controlled script-capable browser context; validate the exact "
              "execution context and affected user role before reporting business impact.",
            "Encode output for its HTML/JavaScript/attribute context, validate expected input, adopt a restrictive "
            "CSP as defense in depth, and add a regression test using the cited parameter.",
            severity="Medium", confidence="Confirmed" if confirmed else "Firm", asset=poc,
            cvss=vector(ui="R", s="C", c="L", i="L"))
        if finding["evidence"]:
            findings.append(finding)
    facts, surface = _surface("dalfox", results, lines, filename, text,
                              f"Dalfox observed {len(results)} result(s), including {len(findings)} XSS candidate(s)",
                              "Dalfox output records reflection or script-execution evidence for the tested URL. "
                              "Information-only entries are not treated as vulnerabilities.")
    return facts, findings[:MAX_FINDINGS] or surface


def _parse_crawler(tool: str, text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    objects, _ = _objects(lines)
    entries = []
    for lineno, obj in objects:
        request = obj.get("request") if isinstance(obj.get("request"), dict) else {}
        response = obj.get("response") if isinstance(obj.get("response"), dict) else {}
        url = (obj.get("url") or obj.get("endpoint") or obj.get("link") or request.get("endpoint") or
               response.get("url") or obj.get("source"))
        if url:
            entries.append({"url": str(url), "method": obj.get("method") or request.get("method"),
                            "status": obj.get("status") or obj.get("status_code") or response.get("status_code"),
                            "line": lineno})
    if not entries:  # plain URL output from crawlers
        for lineno, line in enumerate(lines, 1):
            value = line.strip()
            if value.startswith(("http://", "https://")):
                entries.append({"url": value, "line": lineno})
    return _surface(tool, entries, lines, filename, text,
                    f"{tool} discovered {len(entries)} in-scope URL(s)",
                    "Crawling identified additional application endpoints and forms. URLs are attack surface, "
                    "not vulnerabilities; out-of-scope discoveries are excluded by the execution layer.")


def _parse_arjun(text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    entries = []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        doc = None
    documents = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []
    if isinstance(doc, dict) and not doc.get("url") and all(isinstance(value, dict) for value in doc.values()):
        documents = [{"url": url, **value} for url, value in doc.items()]
    for obj in documents:
        url = str(obj.get("url") or obj.get("target") or "")
        params = obj.get("params") or obj.get("parameters") or []
        if isinstance(params, dict):
            params = list(params)
        if url:
            entries.append({"url": url, "method": obj.get("method") or "GET",
                            "parameters": [str(p) for p in params][:200],
                            "line": _locate(lines, url, '"params"', '"parameters"')})
    if not entries:
        objects, _ = _objects(lines)
        for lineno, obj in objects:
            url = str(obj.get("url") or obj.get("target") or "")
            params = obj.get("params") or obj.get("parameters") or []
            if url:
                entries.append({"url": url, "method": obj.get("method") or "GET",
                                "parameters": [str(p) for p in params][:200] if isinstance(params, list) else [],
                                "line": lineno})
    count = sum(len(e["parameters"]) for e in entries)
    return _surface("arjun", entries, lines, filename, text,
                    f"Arjun discovered {count} parameter candidate(s) on {len(entries)} endpoint(s)",
                    "Arjun identified parameter names accepted by the application. These candidates guide bounded "
                    "follow-up tests; their existence alone is not a vulnerability.")


def _parse_nikto(text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        doc = None
    documents = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []
    entries, findings = [], []
    for obj in documents:
        host = obj.get("host") or obj.get("ip") or obj.get("target")
        vulnerabilities = obj.get("vulnerabilities") or obj.get("items") or []
        if not isinstance(vulnerabilities, list):
            continue
        for item in vulnerabilities:
            if not isinstance(item, dict):
                continue
            message = str(item.get("msg") or item.get("message") or item.get("description") or "").strip()
            if not message:
                continue
            url = str(item.get("url") or obj.get("url") or host or "")
            line = _locate(lines, message, str(item.get("id") or ""), url)
            entries.append({"message": message, "url": url, "id": item.get("id"), "line": line})
            finding = _finding("NIKTO-OBSERVATION", f"Nikto: {message[:140]}", "Unmapped",
                               [_span(filename, lines, line, message[:80])],
                               f"Nikto reported this server-side observation at {url or 'the tested host'}. "
                               "It requires configuration and version review before assessing exploitability.",
                               "Validate the cited server behavior, disable unsafe methods/files/defaults where "
                               "possible, and apply the relevant vendor hardening guidance.",
                               severity="Low", confidence="Firm", asset=url or None)
            if finding["evidence"]:
                findings.append(finding)
    facts = {"scanner": "nikto", "results": entries[:MAX_RESULTS], "summary": {"results": len(entries)}}
    return facts, findings[:MAX_FINDINGS]


def _parse_fingerprint(tool: str, text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    objects, _ = _objects(lines)
    entries = []
    if not objects:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        for obj in parsed if isinstance(parsed, list) else [parsed] if isinstance(parsed, dict) else []:
            objects.append((_locate(lines, '"url"', '"waf"', '"plugins"') or 1, obj))
    for lineno, obj in objects:
        if tool == "wafw00f":
            detected = obj.get("detected")
            name = obj.get("waf") or obj.get("firewall") or obj.get("name")
            entries.append({"url": obj.get("url"), "waf": name, "detected": detected,
                            "manufacturer": obj.get("manufacturer"), "line": lineno})
        else:
            plugins = obj.get("plugins") if isinstance(obj.get("plugins"), dict) else {}
            tech = sorted(plugins)[:50]
            entries.append({"url": obj.get("target") or obj.get("url"), "technologies": tech,
                            "plugins": {k: plugins[k] for k in tech[:10]}, "line": lineno})
    label = "WAF fingerprint(s)" if tool == "wafw00f" else "technology fingerprint record(s)"
    return _surface(tool, entries, lines, filename, text, f"{tool} returned {len(entries)} {label}",
                    "Fingerprint output helps prioritize review and routing. It does not prove a vulnerability or "
                    "that a WAF provides complete protection.")


def detect_web_active(raw: str, filename: str = "input.txt") -> str | None:
    name = Path(filename).name.lower()
    for kind in WEB_ACTIVE_TYPES:
        if kind in name:
            return kind
    lower = raw.lower()
    if "dalfox" in name or ('"poc"' in lower and '"payload"' in lower and '"param"' in lower):
        return "dalfox"
    if '"plugins"' in lower and ('"target"' in lower or '"http_status"' in lower):
        return "whatweb"
    if '"detected"' in lower and ('"waf"' in lower or '"firewall"' in lower):
        return "wafw00f"
    if '"vulnerabilities"' in lower and ('"banner"' in lower or '"port"' in lower):
        return "nikto"
    if '"params"' in lower and '"method"' in lower and '"url"' in lower:
        return "arjun"
    if '"request"' in lower and '"response"' in lower and '"endpoint"' in lower:
        return "katana"
    if '"input"' in lower and '"output"' in lower and '"source"' in lower:
        return "gospider"
    return None


def analyze_web_active(raw: str, filename: str, kind: str) -> tuple[dict, list[dict]]:
    lines = raw.lstrip("\ufeff").splitlines()
    if kind == "dalfox":
        return _parse_dalfox(raw, lines, filename)
    if kind in {"katana", "gospider"}:
        return _parse_crawler(kind, raw, lines, filename)
    if kind == "arjun":
        return _parse_arjun(raw, lines, filename)
    if kind == "nikto":
        return _parse_nikto(raw, lines, filename)
    if kind in {"whatweb", "wafw00f"}:
        return _parse_fingerprint(kind, raw, lines, filename)
    raise ValueError(f"Unsupported Web active artifact type: {kind}")


__all__ = ["WEB_ACTIVE_TYPES", "detect_web_active", "analyze_web_active"]
