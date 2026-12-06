"""Line-cited analysis of ldapdomaindump JSON bundles."""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Iterable

try:
    from .finding_common import evidence, make_finding, sort_findings, vector
except ImportError:
    from finding_common import evidence, make_finding, sort_findings, vector


def _attrs(item):
    if not isinstance(item, dict):
        return {}
    attributes = item.get("attributes") if isinstance(item.get("attributes"), dict) else item
    return {str(k).lower(): v for k, v in attributes.items()}


def _flag(attrs: dict, *names: str, bit: int | None = None) -> bool:
    for name in names:
        value = attrs.get(name.lower())
        if value is True or (isinstance(value, str) and value.lower() in {"true", "1", name.lower()}):
            return True
    for key in ("useraccountcontrol", "user_account_control", "uac"):
        value = attrs.get(key)
        if bit is not None and isinstance(value, int):
            return bool(value & bit)
        values = value if isinstance(value, list) else [value]
        if bit is not None and any(isinstance(v, int) and v & bit for v in values):
            return True
        for name in names:
            if any(isinstance(v, str) and v.upper() == name.upper() for v in values):
                return True
    return False


def _identity(attrs: dict, fallback: str) -> str:
    for key in ("samaccountname", "name", "dn", "distinguishedname"):
        value = attrs.get(key)
        if isinstance(value, list) and value:
            value = value[0]
        if value:
            return str(value)
    return fallback


def _line(files: dict[str, str], filename: str, *needles: str) -> int | None:
    lines = files.get(filename, "").splitlines()
    for needle in needles:
        if not needle:
            continue
        for index, line in enumerate(lines):
            if needle in line:
                return index + 1
    return None


def _span(files: dict[str, str], filename: str, line: int | None) -> dict | None:
    if filename not in files:
        return None
    return evidence(filename, files[filename].splitlines(), line)


def _finding(rule: str, title: str, cwe: str, spans: Iterable[dict | None], impact: str,
             remediation: str, *, severity: str, confidence: str = "Firm", asset: str | None = None,
             cvss: str | None = None) -> dict:
    kwargs = {"severity": severity, "max_severity": severity, "confidence": confidence, "asset": asset}
    finding = make_finding(rule, title, cwe, spans, impact, remediation, cvss=cvss, **kwargs) if cvss else \
        make_finding(rule, title, cwe, spans, impact, remediation, **kwargs)
    finding["source_type"] = "Active"
    return finding


def analyze_ldapdump(files: dict[str, str], filename: str = "ldapdomaindump-bundle.json") -> dict:
    warnings, findings = [], []
    documents: dict[str, list] = {}
    for name, text in files.items():
        if not name.lower().endswith(".json"):
            continue
        try:
            value = json.loads(text)
        except json.JSONDecodeError as exc:
            warnings.append(f"{name}: malformed ldapdomaindump JSON ({exc.msg})")
            continue
        documents[name] = value if isinstance(value, list) else [value]
    users_name = next((name for name in documents if "users" in Path(name).name.lower()), None)
    groups_name = next((name for name in documents if "groups" in Path(name).name.lower()), None)
    computers_name = next((name for name in documents if "computers" in Path(name).name.lower()), None)
    policy_name = next((name for name in documents if "policy" in Path(name).name.lower()), None)
    users = documents.get(users_name, []) if users_name else []
    groups = documents.get(groups_name, []) if groups_name else []
    computers = documents.get(computers_name, []) if computers_name else []

    for index, item in enumerate(users[:1000]):
        attrs = _attrs(item)
        identity = _identity(attrs, f"user[{index}]")
        disabled = _flag(attrs, "ACCOUNTDISABLE", "UF_ACCOUNTDISABLE", bit=0x2)
        if disabled:
            continue
        spns = attrs.get("serviceprincipalname") or attrs.get("spns") or []
        if spns and users_name:
            line = _line(files, users_name, '"servicePrincipalName"', '"serviceprincipalname"', identity)
            finding = _finding("LDAP-KERBEROAST", f"Kerberoastable account observed via LDAP: {identity}",
                               "CWE-521 / CWE-916", [_span(files, users_name, line)],
                               f"{identity} has a servicePrincipalName and is enabled. Domain users may request "
                               "a service ticket and attempt offline password cracking; no crack is claimed here.",
                               "Use a gMSA or a long random service password, enforce AES where compatible, and "
                               "remove unused SPNs.", severity="Medium", asset=identity,
                               cvss=vector(ac="H", pr="L", c="H"))
            if finding["evidence"]:
                findings.append(finding)
        if _flag(attrs, "DONT_REQUIRE_PREAUTH", "UF_DONT_REQUIRE_PREAUTH", bit=0x400000) and users_name:
            line = _line(files, users_name, "DONT_REQUIRE_PREAUTH", "userAccountControl", identity)
            finding = _finding("LDAP-ASREP", f"AS-REP roastable account observed via LDAP: {identity}",
                               "CWE-308 / CWE-521", [_span(files, users_name, line)],
                               f"{identity} does not require Kerberos pre-authentication, allowing an AS-REP to be "
                               "requested for offline password analysis without a prior domain credential.",
                               "Re-enable Kerberos pre-authentication and rotate the account password.",
                               severity="High", asset=identity, cvss=vector(ac="H", c="H"))
            if finding["evidence"]:
                findings.append(finding)
        description = attrs.get("description") or ""
        if isinstance(description, list):
            description = " ".join(map(str, description))
        if users_name and re.search(r"(?i)(?:pass(?:word|wd)?|pwd|secret|token)\s*[=:]", str(description)):
            line = _line(files, users_name, '"description"', identity)
            finding = _finding("LDAP-DESC-SECRET", f"Credential-like text in AD description: {identity}",
                               "CWE-256 / CWE-312", [_span(files, users_name, line)],
                               f"The description attribute of {identity} appears to contain a credential. The "
                               "value is redacted; rotate it if it is still valid.",
                               "Remove the credential from directory attributes, rotate it, and review other users "
                               "and comments for the same practice.", severity="High", asset=identity,
                               cvss=vector(pr="L", c="H", i="H", a="N"))
            if finding["evidence"]:
                findings.append(finding)

    if policy_name:
        for item in documents[policy_name]:
            attrs = _attrs(item)
            raw_length = next((attrs[k] for k in ("minpwdlength", "min_password_length", "minimum_password_length")
                               if k in attrs), None)
            try:
                length = int(raw_length)
            except (TypeError, ValueError):
                continue
            if 0 <= length < 8:
                line = _line(files, policy_name, '"minPwdLength"', '"min_password_length"', str(raw_length))
                finding = _finding("LDAP-PASSWORD-POLICY", f"Weak minimum password length: {length}",
                                   "CWE-521", [_span(files, policy_name, line)],
                                   f"The domain policy permits passwords of {length} characters, making brute-force "
                                   "and guessing attacks easier.",
                                   "Set a risk-based minimum length (12+ for standard users and stronger for "
                                   "privileged/service accounts), with MFA and lockout monitoring.",
                                   severity="Medium", asset=None)
                if finding["evidence"]:
                    findings.append(finding)

    first_file = users_name or groups_name or computers_name or next(iter(documents), None)
    if first_file:
        count = len(users) + len(groups) + len(computers)
        finding = _finding("ACTIVE-LDAP-INVENTORY",
                           f"LDAP inventory: {len(users)} user(s), {len(groups)} group(s), {len(computers)} computer(s)",
                           "Unmapped", [_span(files, first_file, 1)],
                           f"ldapdomaindump returned {count} directory object(s) plus policy information. This is "
                           "authenticated/anonymous inventory, not proof of exploitation.",
                           "Review the collected identities and policy fields, remove stale objects, and investigate "
                           "only the specifically cited unsafe settings.", severity="Info", asset=None)
        if finding["evidence"]:
            findings.append(finding)
    elif not documents:
        warnings.append("No supported ldapdomaindump JSON files were parsed")
    facts = {"scanner": "ldapdomaindump", "summary": {"users": len(users), "groups": len(groups),
             "computers": len(computers), "files": sorted(documents)},
             "users": [_identity(_attrs(item), f"user[{i}]") for i, item in enumerate(users[:500])],
             "groups": [_identity(_attrs(item), f"group[{i}]") for i, item in enumerate(groups[:500])]}
    return {"facts": facts, "warnings": list(dict.fromkeys(warnings)), "findings": sort_findings(findings[:100])}


__all__ = ["analyze_ldapdump"]
