#!/usr/bin/env python3
"""Parse local HTTP captures and Burp XML into cited, passive observations."""
from __future__ import annotations

import argparse
import base64
import html
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit


def format_http_context(raw_text: str, max_lines: int = 180) -> str:
    out = []
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        out.append(f"[http:line {idx}] {line.rstrip()}")
        if len(out) >= max_lines:
            out.append(f"[http:truncated] stopped at {max_lines} lines")
            break
    return "\n".join(out)


def _parse_message(text: str, base_line: int, filename: str) -> dict:
    lines = text.splitlines()
    if not lines:
        return {}
    start = lines[0].strip()
    headers: dict[str, list[str]] = {}
    header_lines: dict[str, list[int]] = {}
    blank = next((i for i, line in enumerate(lines[1:], 1) if not line.strip()), len(lines))
    for i, line in enumerate(lines[1:blank], 1):
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.lower().strip()
        headers.setdefault(key, []).append(val.strip())
        header_lines.setdefault(key, []).append(base_line + i)
    body = "\n".join(lines[blank + 1:]) if blank < len(lines) else ""
    body_start = base_line + blank + 1
    return {"start": start, "start_line": base_line, "headers": headers, "header_lines": header_lines,
            "body": body, "body_start": body_start, "lines": lines, "file": filename}


def _burp_items(raw: str, filename: str) -> list[tuple[str, str, str]]:
    if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
        raise ValueError("DTD/entities are not permitted in Burp XML")
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Burp XML: {exc}") from exc
    if root.tag != "items":
        raise ValueError("Expected Burp <items> XML export")
    items = []
    for index, item in enumerate(root.findall("item"), 1):
        def decode(tag: str) -> str:
            el = item.find(tag)
            if el is None:
                return ""
            value = el.text or ""
            if el.attrib.get("base64", "false").lower() == "true":
                try:
                    value = base64.b64decode(value, validate=True).decode("utf-8", errors="replace")
                except ValueError as exc:
                    raise ValueError(f"Invalid base64 in Burp item {index}") from exc
            return value.replace("\r\n", "\n")
        items.append((decode("request"), decode("response"), f"{filename}#item-{index}"))
    return items


def _messages(raw: str, filename: str) -> list[tuple[dict, dict]]:
    if raw.lstrip().startswith("<items") or raw.lstrip().startswith("<?xml"):
        captures = _burp_items(raw, filename)
        # Burp exports often encode message text; references are to decoded item lines,
        # not falsely to lines of the XML carrier.
        return [(_parse_message(req, 1, item + ":request"),
                 _parse_message(resp, 1, item + ":response")) for req, resp, item in captures]
    lines = raw.replace("\r\n", "\n").splitlines()
    separators = [i for i, line in enumerate(lines) if line.strip() == "=== RESPONSE ==="]
    if separators:
        points = [-1] + separators + [len(lines)]
        return [(_parse_message("\n".join(lines[points[i] + 1:points[i + 1]]), points[i] + 2, filename),
                 _parse_message("\n".join(lines[points[i + 1] + 1:points[i + 2]]), points[i + 1] + 2, filename))
                for i in range(0, len(points) - 2, 2)]
    response = next((i for i, line in enumerate(lines[1:], 1) if line.startswith("HTTP/")), None)
    if response is not None:
        return [(_parse_message("\n".join(lines[:response]), 1, filename),
                 _parse_message("\n".join(lines[response:]), response + 1, filename))]
    single = _parse_message(raw, 1, filename)
    return [(single, {})] if not single.get("start", "").startswith("HTTP/") else [({}, single)]


def _jwt_flags(msg: dict) -> list[dict]:
    results = []
    for key in ("authorization", "cookie"):
        for line_number, value in zip(msg["header_lines"].get(key, []), msg["headers"].get(key, [])):
            for token in re.findall(r"(?:^|[\s=;])(?:Bearer\s+)?(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)", value):
                try:
                    header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
                    payload = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
                except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
                    continue
                results.append({"line": line_number, "alg": header.get("alg"),
                                "claims": {k: payload.get(k) for k in ("exp", "nbf", "aud", "iss") if k in payload}})
    return results


try:
    from .finding_common import make_finding, sort_findings, vector
except ImportError:  # imported as a top-level module
    from finding_common import make_finding, sort_findings, vector

SESSION_COOKIE = re.compile(r"(?i)sess|sid$|^sid|auth|token|jwt|login|remember|^id$|connect\.sid|asp\.net|jsession|phpsess")
SECRET_JSON = re.compile(r'(?i)("(?:[\w-]*(?:api[_-]?key|apikey|password|passwd|secret|token|session|private[_-]?key|credential)[\w-]*)"\s*:\s*")([^"]*)(")')


def _safe_snippet(line: str) -> str:
    """Redact credentials but keep attack payloads visible as evidence."""
    line = re.sub(r"(?i)(authorization:\s*(?:bearer|basic|token)\s+)\S+", r"\1[REDACTED]", line)

    def cookie_pairs(m):
        def one(pair):
            if "=" not in pair:
                return pair
            name, value = pair.split("=", 1)
            if SESSION_COOKIE.search(name.strip()) or value.strip().startswith("eyJ"):
                return f"{name}=[REDACTED]"
            return pair
        if m.group(1).lower() == "set-cookie":
            head, _, tail = m.group(2).partition(";")
            return m.group(1) + ": " + one(head) + (";" + tail if tail else "")
        return m.group(1) + ": " + ";".join(one(p) for p in m.group(2).split(";"))

    line = re.sub(r"(?i)^(cookie|set-cookie):\s*(.*)$", cookie_pairs, line.strip())
    line = SECRET_JSON.sub(r"\1[REDACTED]\3", line)
    line = re.sub(r"(?i)\b((?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|session(?:id)?)=)([^&\s<>\"']+)", r"\1[REDACTED]", line)
    line = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", "[REDACTED-JWT]", line)
    return line[:300]


def _evidence(msg: dict, line: int, marker: str | None = None) -> dict:
    i = line - msg["start_line"]
    raw = msg["lines"][i] if 0 <= i < len(msg["lines"]) else msg["start"]
    raw = raw.strip()
    if marker and len(raw) > 280:
        hit = raw.lower().find(marker.lower())
        if hit > 120:
            raw = raw[hit - 100:]
    return {"file": msg["file"], "line": line, "line_end": line, "snippet": _safe_snippet(raw)}


def _find_line(msg: dict, needle: str, body_only: bool = True) -> int | None:
    if not msg or not needle:
        return None
    start = msg["body_start"] - msg["start_line"] if body_only else 0
    low = needle.lower()
    for i, text in enumerate(msg["lines"][start:], start):
        if low in text.lower() or low in html.unescape(text).lower() or low in unquote_plus(text).lower():
            return msg["start_line"] + i
    return None


SQL_ERROR = re.compile(
    r"(?i)you have an error in your sql syntax|SQLSTATE\[|ORA-\d{5}|invalid input syntax for type|unterminated quoted string|"
    r"Unclosed quotation mark|quoted string not properly terminated|SQLite3?::|sqlite3\.OperationalError|"
    r"mysql_fetch|mysqli?_|PG::SyntaxError|pg_query\(|Microsoft OLE DB|ODBC SQL Server Driver|syntax error at or near|"
    r"near \".*\": syntax error|com\.mysql\.jdbc|org\.postgresql\.util\.PSQLException")
STACK_TRACE = re.compile(
    r"Traceback \(most recent call last\)|Exception in thread|\bat [\w$.]+\([\w$]+\.java:\d+\)|Werkzeug Debugger|"
    r"Whoops! There was an error|Server Error in '/' Application|<b>(?:Fatal error|Warning|Parse error)</b>:|"
    r"(?:Fatal error|Warning): .+ on line \d+|django\.core\.exceptions|ActionController::|System\.\w+Exception")
SQLI_PAYLOAD = re.compile(r"(?i)'|\"|\bunion\b.+\bselect\b|\bor\s+\d+=\d+|\band\s+\d+=\d+|--|#|/\*|\bsleep\s*\(|"
                          r"\bwaitfor\s+delay|\bcast\s*\(|\bextractvalue\s*\(|\bpg_sleep")
CMD_PAYLOAD = re.compile(r"(?:;|\||&&|`|\$\()\s*(?:id|whoami|uname|cat|ls|dir|ping|nslookup|sleep|type|echo|hostname)\b", re.I)
CMD_PROOF = re.compile(r"uid=\d+\([\w-]+\)\s+gid=\d+|nt authority\\\\?system|Linux \S+ \d+\.\d+\.\d+.*GNU/Linux|"
                       r"Volume Serial Number is", re.I)
FILE_PROOF = re.compile(r"root:[x*]?:0:0:|\[boot loader\]|\[fonts\]|for 16-bit app support|<\?php", re.I)
PATH_PAYLOAD = re.compile(r"(?:\.\./|\.\.\\|%2e%2e(?:%2f|/)|\.\.%2f|^/etc/|^[a-z]:\\|file://|php://|/proc/self)", re.I)
TEMPLATE_PAYLOAD = re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}|\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}|<%=\s*(\d+)\s*\*\s*(\d+)\s*%>|"
                              r"#\{\s*(\d+)\s*\*\s*(\d+)\s*\}|\{\{\s*(\d+)\s*\*\s*'(\d+)'\s*\}\}")
INTERNAL_HOST = re.compile(r"(?i)^(?:https?|gopher|dict|ftp|file)://(?:\[?::1\]?|localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|"
                           r"192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|0\.0\.0\.0|"
                           r"metadata\.google\.internal|[\w-]+\.internal|[\w-]+\.local)(?::\d+)?")
SENSITIVE_FIELDS = re.compile(r'(?i)"(?:api[_-]?key|apikey|password|passwd|token|secret|ssn|credit_?card|email|phone|address|dob)"\s*:')
STATE_CHANGE = re.compile(r"(?i)password|passwd|email|delete|remove|transfer|amount|role|admin|change|update|reset|"
                          r"disable|enable|withdraw|payment")
CSRF_TOKEN = re.compile(r"(?i)csrf|xsrf|token|nonce|authenticity|__requestverification|user_token")
SUCCESS_TEXT = re.compile(r"(?i)password changed|successfully|success|updated|deleted|saved|changed\.")
PRIV_RESPONSE = re.compile(r"(?i)admin(?:istrator)?\s+(?:dashboard|panel|console)|authenticated as\s+(?:subject:\s*)?admin|"
                           r"\brole\"?\s*:\s*\"?admin")
SECURITY_HEADERS = (("content-security-policy", "CSP"), ("x-frame-options", "X-Frame-Options"),
                    ("x-content-type-options", "X-Content-Type-Options"))


def _split_messages(raw: str, filename: str) -> list[tuple[dict, dict]]:
    """Pair requests and responses in raw captures (CRLF or LF, separators or none)."""
    if raw.lstrip().startswith("<items") or raw.lstrip().startswith("<?xml"):
        return _messages(raw, filename)
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    req_re = re.compile(r"^[A-Z]{3,10} \S+ HTTP/\d(?:\.\d)?\s*$")
    resp_re = re.compile(r"^HTTP/\d(?:\.\d)?\s+\d{3}\b")
    starts = []
    prev_blank = True
    for i, line in enumerate(lines):
        stripped = line.strip()
        if re.fullmatch(r"=+\s*(?:REQUEST|RESPONSE)\s*=+", stripped, re.I):
            prev_blank = True
            continue
        if prev_blank and (req_re.match(stripped) or resp_re.match(stripped)):
            starts.append((i, "resp" if resp_re.match(stripped) else "req"))
        prev_blank = not stripped
    if not starts:
        single = _parse_message(raw, 1, filename)
        return [(single, {})] if single else []
    msgs = []
    for n, (i, kind) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        block = lines[i:end]
        while block and (not block[-1].strip() or re.fullmatch(r"=+\s*(?:REQUEST|RESPONSE)\s*=+", block[-1].strip(), re.I)):
            block.pop()
        msgs.append((kind, _parse_message("\n".join(block), i + 1, filename)))
    pairs, pending = [], None
    for kind, msg in msgs:
        if kind == "req":
            if pending:
                pairs.append((pending, {}))
            pending = msg
        else:
            pairs.append((pending or {}, msg))
            pending = None
    if pending:
        pairs.append((pending, {}))
    return pairs


def _params(request: dict, url) -> list[dict]:
    """Every user-controlled input with its decoded value and real source line."""
    out = []
    if not request:
        return out
    for key, value in parse_qsl(url.query if url else "", keep_blank_values=True):
        out.append({"name": key, "value": value, "location": "query", "line": request["start_line"]})
    body = request.get("body", "")
    content_type = " ".join(request.get("headers", {}).get("content-type", [])).lower()
    body_line = lambda needle: next((request["body_start"] + i for i, s in enumerate(body.splitlines()) if needle in s),
                                    request["body_start"])
    if "x-www-form-urlencoded" in content_type or (body and re.fullmatch(r"[\w.\-%+]+=[^\n]*", body.strip())):
        for key, value in parse_qsl(body.strip(), keep_blank_values=True):
            out.append({"name": key, "value": value, "location": "body", "line": body_line(key + "=")})
    elif "json" in content_type:
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                for key, value in data.items():
                    if isinstance(value, (str, int, float, bool)):
                        out.append({"name": str(key), "value": str(value), "location": "json", "line": body_line(f'"{key}"')})
        except json.JSONDecodeError:
            pass
    elif "xml" in content_type and body:
        out.append({"name": "<xml body>", "value": body, "location": "xml", "line": request["body_start"]})
    for line, header in zip(request["header_lines"].get("cookie", []), request["headers"].get("cookie", [])):
        for part in header.split(";"):
            if "=" in part:
                key, value = part.strip().split("=", 1)
                out.append({"name": key, "value": value, "location": "cookie", "line": line})
    return out


def analyze_http(raw_text: str, filename: str = "capture.http") -> dict:
    """Return only locally observed facts; every finding cites the exact request/response lines."""
    transactions, findings, warnings = [], [], []
    header_gaps = []   # aggregated once per artifact
    seen = set()

    def add(rule, key, title, cwe, spans, impact, fix, **kw):
        if (rule, key) in seen:
            return
        seen.add((rule, key))
        findings.append(make_finding(rule, title, cwe, [s for s in spans if s], impact, fix, **kw))

    for request, response in _split_messages(raw_text, filename):
        if not request and not response:
            continue
        first = request.get("start", "") if request else ""
        method_match = re.match(r"^([A-Z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?$", first)
        if request and not method_match:
            raise ValueError("Expected an HTTP request line")
        if response and not re.match(r"^HTTP/\d(?:\.\d)?\s+\d{3}", response["start"]):
            raise ValueError("Expected an HTTP response status line")
        method, target = method_match.groups() if method_match else (None, None)
        url = urlsplit(target) if target else None
        req_headers = request.get("headers", {}) if request else {}
        headers = response.get("headers", {}) if response else {}
        host = (req_headers.get("host") or [None])[0]
        scheme = url.scheme if url and url.scheme else ("https" if host and host.endswith(":443") else None)
        params = _params(request, url)
        status = int(response["start"].split()[1]) if response else None
        resp_type = " ".join(headers.get("content-type", [])).lower()
        body = response.get("body", "") if response else ""
        authed = any(p["location"] == "cookie" and SESSION_COOKIE.search(p["name"]) for p in params) or "authorization" in req_headers
        pr = "L" if authed else "N"
        asset = f"{method} {host or ''}{url.path if url else ''}" if method else filename
        norm_path = re.sub(r"/{2,}", "/", unquote_plus(url.path)) if url else None
        row = {"method": method, "host": host, "scheme": scheme, "path": url.path if url else None,
               "normalized_path": norm_path,
               "query_params": [p["name"] for p in params if p["location"] == "query"],
               "parameters": [p["name"] for p in params if p["location"] != "cookie"],
               "request_headers": sorted(req_headers), "cookies": [p["name"] for p in params if p["location"] == "cookie"],
               "set_cookies": [c.split("=", 1)[0].strip() for c in headers.get("set-cookie", [])],
               "request_body_present": bool(request.get("body")) if request else False, "status": status,
               "response_content_type": resp_type or None, "response_headers": sorted(headers),
               "response_body_present": bool(body), "response_body_length": len(body), "source": filename,
               "request_line": request.get("start_line") if request else None,
               "response_line": response.get("start_line") if response else None,
               "authenticated": authed, "reflections": []}
        transactions.append(row)
        req_ev = (lambda line, marker=None: _evidence(request, line, marker)) if request else (lambda *a, **k: None)
        resp_ev = (lambda line, marker=None: _evidence(response, line, marker)) if response else (lambda *a, **k: None)
        ok = status is not None and 200 <= status < 400
        if not response:
            warnings.append("No response: response-dependent checks (headers/cookies/reflection) were not assessed.")

        for p in params:
            value = unquote_plus(p["value"]) if p["location"] != "xml" else p["value"]
            where = f"{p['location']} parameter '{p['name']}'" if p["location"] != "xml" else "XML request body"
            pline = p["line"]
            # --- SQL injection -------------------------------------------------
            if response and p["location"] != "xml" and SQLI_PAYLOAD.search(value):
                err = SQL_ERROR.search(body)
                union = re.search(r"(?i)\bunion\b.+\bselect\b", value)
                leaked = re.search(r"\b[a-f0-9]{32}\b|\b[a-f0-9]{40}\b|\$2[aby]\$\d\d\$", body)
                if err:
                    rl = _find_line(response, err.group(0))
                    add("HTTP-SQLI", p["name"], f"SQL injection (error-based) in {where}", "CWE-89 / OWASP A03:2021",
                        [req_ev(pline, p["value"][:20]), resp_ev(rl)],
                        f"A quote-breaking payload in {p['name']} produced a database error ('{err.group(0)}'), showing "
                        "the input is concatenated into the SQL statement. Error/boolean/time-based extraction of the "
                        "database (users, password hashes) is possible.",
                        "Use parameterised queries / prepared statements for every query built from this input, "
                        "apply least-privilege DB accounts and return generic error pages.",
                        cvss=vector(pr=pr, c="H", i="H", a="H"), asset=asset, confidence="Firm")
                elif union and ok and leaked:
                    rl = _find_line(response, leaked.group(0))
                    add("HTTP-SQLI", p["name"], f"SQL injection (UNION-based) in {where} - data extracted",
                        "CWE-89 / OWASP A03:2021", [req_ev(pline), resp_ev(rl)],
                        f"A UNION SELECT injected through {p['name']} returned database rows, including what appear to "
                        "be password hashes (values redacted in facts). Full read access to the database is demonstrated.",
                        "Use parameterised queries, validate the expected type (integer id), and rotate exposed "
                        "credentials; store passwords with a slow salted hash (bcrypt/Argon2).",
                        cvss=vector(pr=pr, c="H", i="H", a="H"), asset=asset, confidence="Confirmed")
            # --- OS command injection -----------------------------------------
            if response and CMD_PAYLOAD.search(value):
                proof = CMD_PROOF.search(body)
                if proof:
                    add("HTTP-CMDI", p["name"], f"OS command injection in {where}", "CWE-78 / OWASP A03:2021",
                        [req_ev(pline), resp_ev(_find_line(response, proof.group(0)))],
                        f"A shell metacharacter in {p['name']} executed an additional command whose output "
                        f"('{proof.group(0)[:40]}') is returned, giving remote code execution as the web-server user.",
                        "Never pass user input to a shell; call the binary with an argument array (no shell) and "
                        "validate the input strictly (e.g. IP address regex / ipaddress module).",
                        cvss=vector(pr=pr, c="H", i="H", a="H"), asset=asset, confidence="Confirmed")
            # --- path traversal / LFI -------------------------------------------
            if p["location"] != "xml" and PATH_PAYLOAD.search(value):
                proof = FILE_PROOF.search(body) if response else None
                if proof:
                    add("HTTP-LFI", p["name"], f"Path traversal / local file inclusion in {where}", "CWE-22 / CWE-98 / OWASP A01:2021",
                        [req_ev(pline), resp_ev(_find_line(response, proof.group(0)))],
                        f"{p['name']} accepted a traversal path and the response contains the target file's content "
                        "(/etc/passwd). Arbitrary server files (configuration, credentials, source) are readable; "
                        "with PHP include() this can escalate to code execution.",
                        "Map the parameter to an allow-list of page identifiers; never build filesystem paths from "
                        "input; set open_basedir / allow_url_include=Off.",
                        cvss=vector(pr=pr, c="H"), asset=asset, confidence="Confirmed")
                else:
                    add("HTTP-PATH-INDICATOR", p["name"], f"File-path payload in {where} (no file content observed)",
                        "CWE-22", [req_ev(pline)],
                        "The request carries a traversal/file-scheme payload but the captured response does not "
                        "prove file disclosure.", "Verify server-side path handling; use an allow-list.",
                        severity="Low", confidence="Review Candidate", asset=asset)
            # --- XXE ----------------------------------------------------------------
            if p["location"] == "xml" and re.search(r"(?is)<!DOCTYPE[^>]*\[.*<!ENTITY\s+\w+\s+SYSTEM", value):
                proof = FILE_PROOF.search(body) if response else None
                doctype = _find_line(request, "<!ENTITY") or pline
                if proof:
                    add("HTTP-XXE", "xml", "XML external entity (XXE) injection - local file disclosed",
                        "CWE-611 / OWASP A05:2021", [req_ev(doctype), resp_ev(_find_line(response, proof.group(0)))],
                        "The XML parser resolved an external SYSTEM entity and returned the referenced file's content "
                        "in the response. Arbitrary file read and SSRF from the server are possible.",
                        "Disable DTD processing and external entity resolution in the XML parser "
                        "(e.g. defusedxml, XMLConstants.FEATURE_SECURE_PROCESSING, disallow-doctype-decl).",
                        cvss=vector(pr=pr, c="H"), asset=asset, confidence="Confirmed")
                else:
                    add("HTTP-XXE-INDICATOR", "xml", "XXE payload in XML body (no entity expansion observed)", "CWE-611",
                        [req_ev(doctype)], "An external-entity payload was sent; the response does not show expansion.",
                        "Disable DTDs in the XML parser.", severity="Low", confidence="Review Candidate", asset=asset)
            # --- SSRF -----------------------------------------------------------------
            if p["location"] != "xml" and re.match(r"(?i)^(?:https?|gopher|dict|ftp|file)://", value):
                internal = INTERNAL_HOST.match(value)
                hostpart = urlsplit(value).hostname or ""
                reflected = response and ok and hostpart and hostpart in body
                if internal and reflected:
                    add("HTTP-SSRF", p["name"], f"Server-side request forgery via {where}", "CWE-918 / OWASP A10:2021",
                        [req_ev(pline), resp_ev(_find_line(response, hostpart))],
                        f"The server fetched {value[:80]} (an internal address) and returned its content, exposing "
                        "internal-only services (here an admin panel) and cloud metadata endpoints to external users.",
                        "Do not fetch user-supplied URLs; if required, resolve and validate against an allow-list of "
                        "hosts, block private/link-local ranges after DNS resolution and disable redirects.",
                        cvss=vector(pr=pr, s="C", c="H", i="L"), asset=asset, confidence="Firm")
                else:
                    add("HTTP-SSRF-INDICATOR", p["name"], f"URL-valued input {where} (SSRF candidate)", "CWE-918",
                        [req_ev(pline)], "The server may fetch this URL; the capture does not prove it.",
                        "Validate fetched URLs against an allow-list.", severity="Low",
                        confidence="Review Candidate", asset=asset)
            # --- SSTI -------------------------------------------------------------------
            tpl = TEMPLATE_PAYLOAD.search(value)
            if tpl:
                a, b = [g for g in tpl.groups() if g][:2]
                product = str(int(a) * int(b))
                evaluated = response and re.search(r"(?<!\d)" + product + r"(?!\d)", body) and tpl.group(0) not in body
                if evaluated:
                    add("HTTP-SSTI", p["name"], f"Server-side template injection in {where}", "CWE-1336 / OWASP A03:2021",
                        [req_ev(pline), resp_ev(_find_line(response, product))],
                        f"The template expression {tpl.group(0)} was evaluated server-side (response shows {product}). "
                        "Template engines such as Jinja2 allow escaping to arbitrary code execution.",
                        "Never concatenate input into a template source; pass it as a context variable to a fixed "
                        "template and enable sandboxing (jinja2.sandbox) where user templates are unavoidable.",
                        cvss=vector(pr=pr, c="H", i="H", a="H"), asset=asset, confidence="Confirmed")
            # --- reflected / stored XSS ----------------------------------------------
            if response and p["location"] in ("query", "body", "json") and len(value) >= 3 and value != p["name"]:
                raw_hit = value in body
                encoded_hit = not raw_hit and html.escape(value) in body
                if raw_hit or encoded_hit:
                    row["reflections"].append({"parameter": p["name"], "encoded": encoded_hit})
                markup = re.search(r"<[a-z!/]|javascript:|\bon\w+\s*=|['\"]\s*>", value, re.I)
                if raw_hit and markup and ("html" in resp_type or not resp_type):
                    stored = method == "POST" and re.search(r"(?i)comment|message|guestbook|post|review|xss_s|feedback", (url.path if url else "") + p["name"])
                    label = "Stored XSS candidate" if stored else "Reflected XSS"
                    add("HTTP-XSS", p["name"], f"{label}: unencoded markup from {where} rendered in HTML",
                        "CWE-79 / OWASP A03:2021", [req_ev(pline), resp_ev(_find_line(response, value))],
                        f"The value of {p['name']} (containing HTML/script syntax) is written into the HTML response "
                        "without encoding, so script runs in the victim's browser session "
                        + ("for every visitor of the page." if stored else "when they open a crafted link."),
                        "HTML-encode output for its context (templating auto-escaping), validate input, and deploy "
                        "a restrictive Content-Security-Policy; mark session cookies HttpOnly.",
                        cvss=vector(pr="L" if stored else "N", ui="R", s="C", c="L", i="L"), asset=asset,
                        confidence="Firm")
        url_secrets = [p for p in params if p["location"] == "query" and p["value"]
                       and re.search(r"(?i)pass|pwd|token|secret|api_?key", p["name"])]
        if url_secrets:
            names = ", ".join(p["name"] for p in url_secrets)
            add("HTTP-SECRET-IN-URL", request["start_line"], f"Sensitive values sent in URL query string ({names})",
                "CWE-598", [req_ev(request["start_line"])],
                "Secrets in URLs are stored in browser history, proxy/web-server logs and Referer headers.",
                "Send secrets only in POST bodies over TLS and never accept them via GET.",
                cvss=vector(ac="H", c="L"), asset=asset)
        # --- IDOR ---------------------------------------------------------------------------
        if request and response and ok and authed:
            for p in params:
                if p["location"] in ("query", "json", "body") and re.search(r"(?i)^(?:id|uid|user(?:_?id|name)?|account(?:_?id)?|"
                                                                           r"customer(?:_?id)?|profile|owner)$", p["name"]):
                    if p["value"] and p["value"] in body and SENSITIVE_FIELDS.search(body):
                        field = SENSITIVE_FIELDS.search(body).group(0)
                        add("HTTP-IDOR", p["name"], f"Possible IDOR: object '{p['value']}' returned via {p['location']} parameter '{p['name']}'",
                            "CWE-639 / OWASP A01:2021", [req_ev(p["line"]), resp_ev(_find_line(response, field.split(':')[0].strip('"')))],
                            f"The response returns sensitive fields ({field.strip(':')}) for the object selected by "
                            f"{p['name']}={p['value']}. If the session belongs to a different user, any user can read "
                            "other accounts by changing the identifier.",
                            "Derive the account from the authenticated session server-side (ignore client ids) or "
                            "enforce an ownership check on every object access; use unguessable identifiers.",
                            cvss=vector(pr="L", c="H"), asset=asset, confidence="Review Candidate")
        # --- CSRF ----------------------------------------------------------------------------
        if request and response and ok and authed and method in ("GET", "POST"):
            names = " ".join(p["name"] for p in params if p["location"] != "cookie")
            state = STATE_CHANGE.search(names + " " + (url.path if url else ""))
            has_token = any(CSRF_TOKEN.search(p["name"]) for p in params if p["location"] != "cookie") or \
                any(h in req_headers for h in ("x-csrf-token", "x-xsrf-token", "x-requested-with"))
            success = SUCCESS_TEXT.search(body)
            if state and not has_token and success and (method == "GET" or "password" in names.lower() or "email" in names.lower()):
                referer = (req_headers.get("referer") or [""])[0]
                foreign = bool(referer and host and urlsplit(referer).hostname not in (host.split(":")[0],))
                spans = [req_ev(request["start_line"])]
                if foreign:
                    spans.append(req_ev(request["header_lines"]["referer"][0]))
                spans.append(resp_ev(_find_line(response, success.group(0))))
                add("HTTP-CSRF", norm_path, f"Cross-site request forgery on state-changing {method} {norm_path}",
                    "CWE-352 / OWASP A01:2021", spans,
                    "The state-changing request (" + ", ".join(p["name"] for p in params if p["location"] != "cookie")[:80] +
                    f") carries no anti-CSRF token" + (" and was accepted from a foreign Referer" if foreign else "") +
                    (", via GET" if method == "GET" else "") + ". A malicious page can make a logged-in victim perform it"
                    " (e.g. change their password, leading to account takeover).",
                    "Require a per-session anti-CSRF token on all state-changing requests, accept them only via POST, "
                    "set SameSite=Lax/Strict session cookies, and require the current password for password changes.",
                    cvss=vector(ui="R", i="H"), asset=asset, confidence="Firm" if foreign else "Review Candidate")
        # --- JWT -----------------------------------------------------------------------------
        for jwt in _jwt_flags(request) if request else []:
            if str(jwt["alg"]).lower() == "none":
                if response and ok and (PRIV_RESPONSE.search(body) or re.search(r"(?i)/admin", norm_path or "")):
                    proof = PRIV_RESPONSE.search(body)
                    add("HTTP-JWT-NONE", jwt["line"], "JWT signature not verified: alg=none token accepted for privileged access",
                        "CWE-347 / OWASP A07:2021",
                        [req_ev(jwt["line"]), resp_ev(_find_line(response, proof.group(0)) if proof else response["start_line"])],
                        f"An unsigned token (alg=none) was accepted and the server returned a {status} privileged "
                        "response. Anyone can forge tokens for any identity (here: administrator).",
                        "Verify signatures with a fixed algorithm allow-list (e.g. jwt.decode(token, key, "
                        "algorithms=['RS256'])) and reject alg=none and unsigned tokens.",
                        cvss=vector(c="H", i="H"), asset=asset, confidence="Confirmed")
                else:
                    add("HTTP-JWT-NONE", jwt["line"], "JWT advertises alg=none (server acceptance not shown)", "CWE-347",
                        [req_ev(jwt["line"])], "An unsigned token was sent; acceptance is not evidenced by the capture.",
                        "Reject alg=none server-side.", severity="Medium", max_severity="Medium",
                        confidence="Review Candidate", asset=asset)
            if "exp" not in jwt["claims"]:
                add("HTTP-JWT-EXP", jwt["line"], "JWT without exp claim (non-expiring token)", "CWE-613",
                    [req_ev(jwt["line"])], "Stolen tokens remain valid indefinitely.",
                    "Issue short-lived tokens with exp and validate it server-side.", severity="Low", asset=asset)
        if not response:
            continue
        # --- verbose errors ------------------------------------------------------------------
        trace = STACK_TRACE.search(body)
        db_err = SQL_ERROR.search(body)
        if trace or (db_err and not any(f["rule_id"] == "HTTP-SQLI" for f in findings)):
            hit = (trace or db_err).group(0)
            add("HTTP-ERROR-DISCLOSURE", hit[:30], "Verbose error / stack trace disclosed", "CWE-209 / OWASP A05:2021",
                [resp_ev(_find_line(response, hit))],
                "Detailed errors reveal framework, file paths, queries or library versions that help targeting.",
                "Return generic error pages in production and log details server-side.",
                severity="Low", asset=asset)
        # --- CORS ------------------------------------------------------------------------------
        acao = (headers.get("access-control-allow-origin") or [""])[0]
        acac = (headers.get("access-control-allow-credentials") or [""])[0].lower() == "true"
        origin = (req_headers.get("origin") or [""])[0]
        if acao and acac and (acao == "null" or (origin and acao == origin and urlsplit(origin).hostname != (host or "").split(":")[0])):
            add("HTTP-CORS", acao, "CORS reflects arbitrary Origin with credentials", "CWE-942 / OWASP A05:2021",
                [resp_ev(response["header_lines"]["access-control-allow-origin"][0])],
                "Any website can read authenticated responses from this endpoint in the victim's browser.",
                "Allow-list trusted origins exactly; never reflect Origin together with Allow-Credentials.",
                cvss=vector(ui="R", c="H"), asset=asset)
        # --- open redirect ----------------------------------------------------------------------
        location = (headers.get("location") or [""])[0]
        if status and 300 <= status < 400 and location:
            for p in params:
                if p["value"] and unquote_plus(p["value"]) == location and re.match(r"(?i)^(?:https?:)?//", location):
                    add("HTTP-OPEN-REDIRECT", p["name"], f"Open redirect via {p['location']} parameter '{p['name']}'",
                        "CWE-601", [req_ev(p["line"]), resp_ev(response["header_lines"]["location"][0])],
                        "Users can be redirected to attacker-controlled sites from a trusted domain (phishing, OAuth token theft).",
                        "Redirect only to relative paths or an allow-list of destinations.",
                        cvss=vector(ui="R", s="C", c="L", i="L"), asset=asset)
        # --- cookies ----------------------------------------------------------------------------
        for line, cookie in zip(response["header_lines"].get("set-cookie", []), headers.get("set-cookie", [])):
            name = cookie.split("=", 1)[0].strip()
            if not SESSION_COOKIE.search(name):
                continue
            missing = [flag for flag in ("httponly", "secure", "samesite")
                       if not re.search(r"(?i)(?:^|;)\s*" + flag + r"(?:\s*=|\s*;|\s*$)", cookie)
                       and not (flag == "secure" and scheme == "http")]
            if missing:
                add("HTTP-COOKIE", name, f"Cookie {name}: missing {', '.join(missing)}", "CWE-1004 / CWE-614 / CWE-1275",
                    [resp_ev(line)],
                    f"The session cookie {name} lacks {', '.join(missing)}: script access (XSS session theft), "
                    "transmission over cleartext and cross-site sending (CSRF) are not prevented.",
                    f"Set-Cookie: {name}=...; HttpOnly; Secure; SameSite=Lax (or Strict).",
                    severity="Low", asset=asset)
        # --- security headers (aggregated, HTML documents only) ------------------------------------
        if ok and "html" in resp_type:
            missing = [label for name, label in SECURITY_HEADERS if name not in headers]
            if scheme == "https" and "strict-transport-security" not in headers:
                missing.append("HSTS")
            if missing:
                header_gaps.append((response, missing, asset))
    if header_gaps:
        union = sorted({m for _, missing, _ in header_gaps for m in missing})
        findings.append(make_finding(
            "HTTP-HEADERS", f"Missing browser security headers: {', '.join(union)}", "CWE-693 / OWASP A05:2021",
            [_evidence(resp, resp["start_line"]) for resp, _, _ in header_gaps[:3]],
            f"{len(header_gaps)} HTML response(s) lack {', '.join(union)}; browsers get no defence-in-depth against "
            "XSS (CSP), clickjacking (X-Frame-Options/frame-ancestors) and MIME sniffing.",
            "Add Content-Security-Policy (script-src 'self'; frame-ancestors 'none'), X-Content-Type-Options: nosniff"
            + (" and Strict-Transport-Security" if "HSTS" in union else "") + " at the web server or framework middleware.",
            severity="Low", asset=header_gaps[0][2]))
    if not transactions:
        raise ValueError("No HTTP messages found")
    return {"facts": {"transactions": transactions,
                      "summary": {"transactions": len(transactions),
                                  "with_response": sum(1 for t in transactions if t["status"] is not None),
                                  "hosts": sorted({t["host"] for t in transactions if t["host"]})}},
            "findings": sort_findings(findings), "warnings": list(dict.fromkeys(warnings))}


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert raw HTTP request/response to line-cited context.")
    ap.add_argument("http_file", help="Path to raw HTTP file")
    ap.add_argument("--out", help="Output context text file")
    ap.add_argument("--max-lines", type=int, default=180)
    args = ap.parse_args()

    raw = Path(args.http_file).read_text(encoding="utf-8", errors="replace")
    ctx = format_http_context(raw, max_lines=args.max_lines)
    if args.out:
        op = Path(args.out)
        op.parent.mkdir(parents=True, exist_ok=True)
        op.write_text(ctx, encoding="utf-8")
        print(f"OK wrote {op}")
    else:
        print(ctx)
    return 0


if __name__ == "__main__":
    sys.exit(main())
