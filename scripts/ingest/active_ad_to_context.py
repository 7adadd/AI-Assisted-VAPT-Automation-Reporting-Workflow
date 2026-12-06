"""Deterministic parsers for scoped Active Directory tool output (no network execution)."""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Iterable

try:
    from .finding_common import evidence, make_finding, sort_findings, vector
except ImportError:
    from finding_common import evidence, make_finding, sort_findings, vector

AD_ACTIVE_TYPES = ("enum4linux-ng", "smbmap", "certipy", "dnsrecon")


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


def _locate(lines: list[str], *needles: str) -> int | None:
    for needle in needles:
        if not needle:
            continue
        for index, line in enumerate(lines):
            if needle in line:
                return index + 1
    return None


def _load_json(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _surface(tool: str, entries: list[dict], filename: str, lines: list[str], title: str,
             impact: str) -> tuple[dict, list[dict]]:
    facts = {"scanner": tool, "results": entries[:500], "summary": {"results": len(entries)}}
    if not entries:
        return facts, []
    finding = _finding(f"ACTIVE-{tool.upper().replace('-', '_')}-SURFACE", title, "Unmapped",
                       [_span(filename, lines, item.get("line")) for item in entries[:3]], impact,
                       "Validate the collected configuration and identities, remove unintended exposure, and "
                       "use the inventory to guide the next authorized Active Directory review.", asset=None)
    return facts, [finding] if finding["evidence"] else []


def _parse_enum_ng(text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    doc = _load_json(text)
    entries = []

    def walk(value, path=""):
        if isinstance(value, dict):
            for key, item in value.items():
                walk(item, f"{path}.{key}" if path else str(key))
        elif isinstance(value, list):
            for index, item in enumerate(value[:500]):
                walk(item, f"{path}[{index}]")
        elif isinstance(value, (str, int, float, bool)):
            entries.append({"path": path, "value": value, "line": _locate(lines, f'"{path.rsplit(".", 1)[-1]}"')})
    if doc is not None:
        walk(doc)
    findings = []
    lowered = text.lower()
    for needle, title, impact in (
        ("smb signing not required", "SMB signing is not required",
         "The host accepts SMB sessions without requiring packet signing, enabling tampering and relay opportunities."),
        ("password must not expire", "Password policy permits non-expiring credentials",
         "Non-expiring credentials increase the useful lifetime of a compromised account."),
    ):
        if needle in lowered:
            line = _locate(lines, needle, "SMB signing", "Password must not expire")
            finding = _finding("AD-ENUMNG-CONFIG", title, "CWE-732", [_span(filename, lines, line, needle)], impact,
                               "Require SMB signing where supported and review the observed password/account policy "
                               "against the organization's baseline.", severity="Medium", asset=None)
            if finding["evidence"]:
                findings.append(finding)
    facts, surface = _surface("enum4linux-ng", entries, filename, lines,
                              f"enum4linux-ng collected {len(entries)} configuration value(s)",
                              "SMB/RPC/LDAP enumeration identified host, share, user, group and policy metadata. "
                              "Collection results are inventory until a specific unsafe configuration is cited.")
    return facts, findings + surface


def _parse_smbmap(text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    entries, findings = [], []
    for lineno, line in enumerate(lines, 1):
        clean = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        if not clean:
            continue
        if re.search(r"(?i)\b(?:ADMIN\$|C\$|IPC\$|[A-Z][A-Z0-9 _-]{1,30})\b", clean) and \
                re.search(r"(?i)\b(?:READ|WRITE|NO ACCESS)\b", clean):
            writable = bool(re.search(r"(?i)\bWRITE\b", clean))
            share = clean.split()[0]
            entries.append({"share": share, "writable": writable, "line": lineno, "raw": clean[:300]})
            if writable:
                finding = _finding("AD-SMBMAP-WRITE", f"Writable SMB share observed: {share}", "CWE-732",
                                   [_span(filename, lines, lineno, share)],
                                   f"SMBMap reports WRITE access on share '{share}'. An authorized identity can "
                                   "modify content; sensitive scripts, binaries or documents stored there may be at risk.",
                                   "Remove write permission for this account/group unless required, review share "
                                   "contents and audit changes. Do not treat administrative-only access as anonymous access.",
                                   severity="Medium", confidence="Firm", asset=share)
                if finding["evidence"]:
                    findings.append(finding)
        if re.search(r"(?i)smb signing.*(?:disabled|not required)", clean):
            finding = _finding("AD-SMB-SIGNING", "SMB signing is not required", "CWE-732",
                               [_span(filename, lines, lineno, "signing")],
                               "The SMB service does not require packet signing, allowing tampering and relay "
                               "opportunities in a position to intercept traffic.",
                               "Require SMB signing on the host and clients after compatibility testing.",
                               severity="Medium", asset=None)
            if finding["evidence"]:
                findings.append(finding)
    facts = {"scanner": "smbmap", "shares": entries[:200], "summary": {"shares": len(entries)}}
    if not findings and entries:
        finding = _finding("ACTIVE-SMBMAP-SURFACE", f"SMBMap enumerated {len(entries)} share(s)", "Unmapped",
                           [_span(filename, lines, item["line"]) for item in entries[:3]],
                           "The listed shares and permissions define reachable SMB attack surface; read-only "
                           "access is inventory rather than a vulnerability.",
                           "Review every share for least privilege and sensitive content.",
                           severity="Info", asset=None)
        if finding["evidence"]:
            findings.append(finding)
    return facts, findings[:100]


def _walk_certipy(value, lines: list[str], filename: str, entries: list[dict], findings: list[dict]) -> None:
    if isinstance(value, dict):
        vulnerabilities = value.get("Vulnerabilities") or value.get("vulnerabilities")
        name = str(value.get("TemplateName") or value.get("CAName") or value.get("Name") or
                   value.get("name") or "AD CS object")
        if vulnerabilities:
            if isinstance(vulnerabilities, dict):
                items = list(vulnerabilities.items())
            elif isinstance(vulnerabilities, list):
                items = [(str(v), v) for v in vulnerabilities]
            else:
                items = [(str(vulnerabilities), vulnerabilities)]
            for esc, reason in items:
                line = _locate(lines, str(esc), name, '"Vulnerabilities"')
                reason_text = str(reason)[:500]
                entries.append({"object": name, "vulnerability": str(esc), "reason": reason_text, "line": line})
                finding = _finding("ADCS-CERTIPY", f"AD CS {esc}: {name}", "CWE-269 / CWE-732",
                                   [_span(filename, lines, line, str(esc))],
                                   f"Certipy flags {esc} on {name}: {reason_text}. This is a certificate-based "
                                   "privilege-escalation configuration path; validate issuance and enrollment rights "
                                   "before attempting any proof of concept.",
                                   "Review the CA/template ACLs and enrollment settings, disable manager approval/"
                                   "supply-in-request or dangerous EKU combinations as applicable, and re-run Certipy "
                                   "after remediation.",
                                   severity="High", confidence="Firm", asset=name)
                if finding["evidence"]:
                    findings.append(finding)
        for child in value.values():
            _walk_certipy(child, lines, filename, entries, findings)
    elif isinstance(value, list):
        for child in value[:500]:
            _walk_certipy(child, lines, filename, entries, findings)


def _parse_certipy(text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    entries, findings = [], []
    doc = _load_json(text)
    if doc is not None:
        _walk_certipy(doc, lines, filename, entries, findings)
    facts = {"scanner": "certipy", "results": entries[:200], "summary": {"results": len(entries)}}
    return facts, findings[:100]


def _parse_dnsrecon(text: str, lines: list[str], filename: str) -> tuple[dict, list[dict]]:
    doc = _load_json(text)
    records = []
    for item in doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []:
        if not isinstance(item, dict):
            continue
        record = {"type": item.get("type"), "name": item.get("name") or item.get("host"),
                  "address": item.get("address") or item.get("target") or item.get("ip"),
                  "line": _locate(lines, str(item.get("name") or item.get("host") or ""),
                                  str(item.get("address") or item.get("target") or ""))}
        records.append(record)
    return _surface("dnsrecon", records, filename, lines,
                    f"DNSRecon collected {len(records)} DNS record(s)",
                    "Standard DNS enumeration identified name-service and SRV records for the authorized domain. "
                    "No zone transfer or dictionary brute force is inferred from this output.")


def detect_ad_active(raw: str, filename: str = "input.txt") -> str | None:
    name = Path(filename).name.lower()
    for kind in AD_ACTIVE_TYPES:
        if kind in name:
            return kind
    lower = raw.lower()
    if '"vulnerabilities"' in lower and ('"certificatetemplates"' in lower or '"certificateauthorities"' in lower or "esc" in lower):
        return "certipy"
    if "smbmap - samba share enumerator" in lower or "working on it" in lower and "smb" in lower:
        return "smbmap"
    if '"type"' in lower and ('"soa"' in lower or '"srv"' in lower) and '"name"' in lower:
        return "dnsrecon"
    if '"os_info"' in lower or '"smb_sessions"' in lower or '"password_policy"' in lower:
        return "enum4linux-ng"
    return None


def analyze_ad_active(raw: str, filename: str, kind: str) -> tuple[dict, list[dict]]:
    lines = raw.lstrip("\ufeff").splitlines()
    if kind == "enum4linux-ng":
        return _parse_enum_ng(raw, lines, filename)
    if kind == "smbmap":
        return _parse_smbmap(raw, lines, filename)
    if kind == "certipy":
        return _parse_certipy(raw, lines, filename)
    if kind == "dnsrecon":
        return _parse_dnsrecon(raw, lines, filename)
    raise ValueError(f"Unsupported AD active artifact type: {kind}")


__all__ = ["AD_ACTIVE_TYPES", "detect_ad_active", "analyze_ad_active"]
