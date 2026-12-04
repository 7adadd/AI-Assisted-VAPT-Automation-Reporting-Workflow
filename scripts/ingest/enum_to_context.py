#!/usr/bin/env python3
"""Parse enum4linux / SMB / LDAP / banner enumeration text into line-cited context."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


def format_enum_context(raw_text: str, max_lines: int = 250) -> str:
    out_lines = []
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.rstrip()
        if not stripped:
            continue
        out_lines.append(f"[enum:line {idx}] {stripped}")
        if len(out_lines) >= max_lines:
            out_lines.append(f"[enum:truncated] stopped at {max_lines} non-empty lines")
            break
    return "\n".join(out_lines)


try:
    from .finding_common import evidence, make_finding, sort_findings, vector
except ImportError:  # imported as a top-level module
    from finding_common import evidence, make_finding, sort_findings, vector

DESC_SECRET = re.compile(r"(?i)\b(pass(word|wd)?|pwd|pw|cred(ential)?s?)\b\s*[:=]\s*\S+|\b\w*pass\w*\d\w*!?|"
                         r"\b[A-Z][a-z]{3,}\d{2,4}[!@#$%]")
DEFAULT_SHARES = {"IPC$", "NETLOGON", "SYSVOL", "PRINT$"}
NULL_SESSION = re.compile(r"(?i)server allows session using username\s*'',\s*password\s*''|null session\s*:\s*(?:allowed|yes|true)")


def _desc_snippet(text: str) -> str:
    """Mask a user description that carries a credential-like value."""
    m = re.search(r"(?i)\bdesc(?:ription)?\s*:\s*", text)
    if m and DESC_SECRET.search(text[m.end():]):
        return text[:m.end()] + "[REDACTED]"
    return text


def analyze_enum(raw: str, filename: str) -> dict:
    """Extract conservative, line-cited LDAP, SMB and Kerberos observations."""
    facts: dict = {"domain": None, "domain_sid": None, "target": None, "password_policy": {},
                   "users": [], "groups": [], "shares": [], "ldap": [],
                   "smb": [], "kerberos": []}
    findings: list[dict] = []
    warnings: list[str] = []
    lines = raw.splitlines()
    section = ""

    def add(rule, title, cwe, n, impact, remediation, snippet=None, **kw):
        findings.append(make_finding(rule, title, cwe, [evidence(filename, lines, n, snippet=snippet)],
                                     impact, remediation, asset=facts["target"], **kw))

    for line_number, line in enumerate(lines, 1):
        text = line.strip()
        if not text:
            continue
        start = re.search(r"(?i)starting enum4linux(?:-ng)?\s+against\s+([\w.:-]+)|^target\s*[:=]\s*([\w.:-]+)", text)
        if start and not facts["target"]:
            facts["target"] = start.group(1) or start.group(2)
        heading = re.match(r"^\[\+\]\s*(.+?):\s*(.*)$", text)
        if heading:
            label, value = heading.groups()
            key = label.lower()
            if key == "domain name":
                facts["domain"] = value
            elif key == "domain sid":
                facts["domain_sid"] = value
            if "password policy" in key or "password info" in key:
                section = "policy"
            elif "users enumerated" in key or key.startswith("users"):
                section = "users"
            elif "groups enumerated" in key or key.startswith("groups"):
                section = "groups"
            elif "shares enumerated" in key or key.startswith("share"):
                section = "shares"
            elif key not in {"domain name", "domain sid"}:
                section = ""
            continue

        policy = re.match(r"^(Minimum password length|Password complexity|Account lockout threshold|Max password age)\s*:\s*(.*)$", text, re.I)
        if policy and (section == "policy" or not section):
            key, value = policy.groups()
            facts["password_policy"][key.lower().replace(" ", "_")] = value
            if key.lower() == "minimum password length" and re.fullmatch(r"\d+", value) and int(value) < 8:
                add("ENUM-PWLEN", f"Weak minimum password length ({value} characters)", "CWE-521", line_number,
                    f"The domain policy accepts {value}-character passwords, well below the 12-14 characters "
                    "recommended by NIST SP 800-63B / CIS, which makes spraying and offline cracking practical.",
                    "Set the Default Domain Policy minimum length to at least 14 (or use fine-grained policies "
                    "for privileged accounts) and add a banned-password list.",
                    severity="Low", max_severity="Low")
            if key.lower() == "password complexity" and re.match(r"(?i)disabled|off|0", value):
                add("ENUM-PWCOMPLEX", "Password complexity disabled", "CWE-521", line_number,
                    "Users may choose dictionary passwords; combined with a short minimum length this "
                    "makes password spraying effective.", "Enable complexity or a banned-password filter.",
                    severity="Low", max_severity="Low")
            if key.lower() == "account lockout threshold" and re.search(r"^(?:none|0\b|disabled\b|never\b)", value, re.I):
                add("ENUM-LOCKOUT", "No account lockout threshold", "CWE-307", line_number,
                    "Unlimited authentication attempts allow online password spraying and brute force against every "
                    "enumerated account without lockout.",
                    "Configure a lockout threshold (e.g. 5-10 attempts with a 15-minute window) and alert on "
                    "repeated failures; consider Smart Lockout where available.",
                    cvss=vector(ac="H", c="H", i="L"))
            continue

        if section == "users" and re.match(r"^[\w.$@-]+\s*\|", text):
            user = text.split("|", 1)[0].strip()
            desc = text.split("|", 1)[1]
            facts["users"].append({"name": user, "line": line_number})
            if re.search(r"\bDONT_REQ_PREAUTH\b", text, re.I):
                facts["kerberos"].append({"user": user, "preauth_required": False, "line": line_number})
                add("ENUM-ASREP", f"AS-REP roastable account (pre-auth disabled): {user}", "CWE-308 / CWE-521",
                    line_number,
                    f"{user} does not require Kerberos pre-authentication; an unauthenticated attacker can request "
                    "an AS-REP and crack it offline.",
                    "Enable Kerberos pre-authentication on the account and rotate its password.",
                    cvss=vector(ac="H", c="H"))
            spn = re.search(r"\bSPN\s*:\s*([^\s)]+)", text, re.I)
            if spn:
                facts["kerberos"].append({"user": user, "spn": spn.group(1), "line": line_number})
                add("ENUM-KERBEROAST", f"Kerberoastable service account (SPN {spn.group(1)}): {user}",
                    "CWE-521 / CWE-916", line_number,
                    f"Any authenticated user can request a service ticket for {user} and crack it offline.",
                    "Use a gMSA or a 25+ character random password, enforce AES-only encryption.",
                    cvss=vector(ac="H", pr="L", c="H"))
            if DESC_SECRET.search(desc.split(":", 1)[-1]):
                add("ENUM-DESC-SECRET", f"Credential stored in user description: {user}", "CWE-256 / CWE-312",
                    line_number,
                    f"The description of {user} is readable by any authenticated (and here enumerated) user and "
                    "appears to contain a password. Value redacted.",
                    "Remove the value, rotate the password and audit description/info attributes domain-wide.",
                    snippet=_desc_snippet(text), cvss=vector(pr="L", c="H", i="H"))
            continue
        if section == "groups" and "(rid:" in text.lower():
            facts["groups"].append({"description": text, "line": line_number})
            continue
        if section == "shares":
            share = re.match(r"^([\w.$-]+)\s+(Disk|IPC|Printer)\b.*?\(Access:\s*([^)]*)\)", text, re.I)
            if share:
                name, kind, access = share.groups()
                facts["shares"].append({"name": name, "type": kind, "access": access, "line": line_number})
                anon = re.search(r"(?i)everyone|anonymous|guest|null", access) is not None
                if re.search(r"\b(?:READ/WRITE|WRITE|FULL CONTROL)\b", access, re.I):
                    who = "anonymous / Everyone" if anon else "authenticated users"
                    add("ENUM-SHARE-WRITE", f"SMB share writable by {who}: {name}", "CWE-732", line_number,
                        f"{who.capitalize()} can write to {name}; planted files (shortcut/SCF lures, tampered "
                        "documents or scripts) can capture hashes or execute in other users' context.",
                        "Restrict share and NTFS permissions to the owning team; remove write access for broad groups.",
                        cvss=vector(pr="N" if anon else "L", c="L", i="L"))
                elif name.upper() not in DEFAULT_SHARES and anon and re.search(r"(?i)\bREAD\b", access):
                    add("ENUM-SHARE-ANON", f"SMB share readable anonymously: {name}", "CWE-284", line_number,
                        "Unauthenticated users can read the share contents.",
                        "Disable guest/null access to the share.", cvss=vector(c="L"))
                continue

        # Explicit tool observations only.
        if NULL_SESSION.search(text):
            facts["smb"].append({"null_session": True, "line": line_number})
            add("ENUM-NULL-SESSION", "SMB null session permitted", "CWE-306", line_number,
                "Anonymous RPC access allows enumeration of users, groups and policy, feeding password spraying.",
                "Set RestrictAnonymous=1/RestrictAnonymousSAM=1 and disable anonymous SID/name translation.",
                cvss=vector(c="L"))
        elif re.search(r"\b(?:LDAP signing|LDAP server signing)\s*:\s*(?:not required|disabled|none)\b", text, re.I):
            facts["ldap"].append({"signing": "not required", "line": line_number})
            add("ENUM-LDAP-SIGN", "LDAP signing not required", "CWE-345", line_number,
                "Unsigned LDAP binds allow NTLM relay to LDAP (e.g. to grant RBCD or add shadow credentials).",
                "Set 'Domain controller: LDAP server signing requirements' = Require signing and enable "
                "LDAP channel binding.", cvss=vector(av="A", ac="H", c="H", i="H"))
        elif re.search(r"\b(?:LDAP anonymous bind|anonymous LDAP bind)\s*:\s*(?:success(?:ful)?|allowed|enabled)\b", text, re.I):
            facts["ldap"].append({"anonymous_bind": "allowed", "line": line_number})
            add("ENUM-LDAP-ANON", "Anonymous LDAP bind permitted", "CWE-306", line_number,
                "Directory objects may be readable without credentials.",
                "Disable anonymous binds (dsHeuristics) and restrict directory ACLs.", cvss=vector(c="L"))
        elif re.search(r"\b(?:SMB signing|message signing)\s*:\s*(?:not required|disabled|enabled but not required)\b", text, re.I):
            facts["smb"].append({"signing": "not required", "line": line_number})
            add("ENUM-SMB-SIGN", "SMB signing not required", "CWE-345", line_number,
                "Without mandatory signing, captured NTLM authentication can be relayed to this host.",
                "Require SMB signing on servers and clients (RequireSecuritySignature=1).",
                cvss=vector(av="A", ac="H", c="H", i="H"))
        elif re.search(r"\b(?:SMBv1|SMB1)\s*:\s*(?:enabled|supported|true)\b", text, re.I):
            facts["smb"].append({"smbv1": "supported", "line": line_number})
            add("ENUM-SMBV1", "SMBv1 enabled", "CWE-327", line_number,
                "SMBv1 lacks modern integrity protections and is the transport of historic wormable flaws.",
                "Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false) after checking dependencies.",
                severity="Medium", max_severity="Medium", confidence="Review Candidate")
        elif re.search(r"\b(?:DONT_REQ_PREAUTH|UF_DONT_REQUIRE_PREAUTH)\b", text, re.I):
            facts["kerberos"].append({"preauth_required": False, "line": line_number})
            add("ENUM-ASREP", "AS-REP roastable account reported", "CWE-308", line_number,
                "Pre-authentication is disabled for an account; its AS-REP can be cracked offline.",
                "Enable Kerberos pre-authentication and rotate the password.", cvss=vector(ac="H", c="H"))
    return {"facts": facts, "findings": sort_findings(findings), "warnings": warnings}


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert enumeration text output to line-cited LLM context.")
    ap.add_argument("enum_file", help="Path to raw enumeration output file")
    ap.add_argument("--out", help="Output text file path")
    ap.add_argument("--max-lines", type=int, default=250)
    args = ap.parse_args()

    raw = Path(args.enum_file).read_text(encoding="utf-8", errors="replace")
    ctx = format_enum_context(raw, max_lines=args.max_lines)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(ctx, encoding="utf-8")
        print(f"OK wrote {out_p}")
    else:
        print(ctx)
    return 0


if __name__ == "__main__":
    sys.exit(main())
