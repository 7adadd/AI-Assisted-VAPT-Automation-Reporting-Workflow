#!/usr/bin/env python3
"""Parse Nmap XML (-oX / -oA) into grounded, citation-tagged LLM context."""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List


def parse_nmap_xml(xml_path: Path) -> Dict:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    hosts_data: List[Dict] = []

    for host in root.findall("host"):
        status_el = host.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        addr_el = host.find("address")
        addr = addr_el.attrib.get("addr", "unknown") if addr_el is not None else "unknown"

        ports_list: List[Dict] = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                proto = port.attrib.get("protocol", "tcp")
                portid = port.attrib.get("portid", "?")
                st_el = port.find("state")
                p_state = st_el.attrib.get("state", "unknown") if st_el is not None else "unknown"
                svc_el = port.find("service")
                svc_name = svc_el.attrib.get("name", "unknown") if svc_el is not None else "unknown"
                product = svc_el.attrib.get("product", "") if svc_el is not None else ""
                version = svc_el.attrib.get("version", "") if svc_el is not None else ""
                extrainfo = svc_el.attrib.get("extrainfo", "") if svc_el is not None else ""
                ver_str = " ".join(x for x in [product, version, extrainfo] if x).strip() or "unspecified"

                scripts = []
                for sc in port.findall("script"):
                    scripts.append({
                        "id": sc.attrib.get("id", ""),
                        "output": " ".join((sc.attrib.get("output", "") or "").split())[:300],
                    })

                ports_list.append({
                    "port": portid,
                    "proto": proto,
                    "state": p_state,
                    "service": svc_name,
                    "version": ver_str,
                    "scripts": scripts,
                })

        hosts_data.append({"address": addr, "state": state, "ports": ports_list})

    return {
        "scanner": root.attrib.get("scanner", "nmap"),
        "args": root.attrib.get("args", ""),
        "hosts": hosts_data,
    }


def format_context(data: Dict) -> str:
    lines = [
        f"[nmap:args] {data['args']}",
        "",
    ]
    for h in data["hosts"]:
        lines.append(f"[nmap:host {h['address']}] state={h['state']}")
        for p in h["ports"]:
            cite = f"[nmap:port {p['port']}/{p['proto']}]"
            lines.append(f"{cite} state={p['state']} service={p['service']} version=\"{p['version']}\"")
            for sc in p["scripts"]:
                lines.append(f"  {cite}[script:{sc['id']}] {sc['output']}")
        lines.append("")
    return "\n".join(lines).strip()


# The analysis API deliberately does not change the historical XML parser or CLI.
# It rejects DTDs even though Nmap itself commonly emits a harmless DOCTYPE.
_PORT_ROW = re.compile(
    r"^\s*(\d{1,5})/(tcp|udp|sctp)\s+"
    r"(open\|filtered|closed\|filtered|open|closed|filtered|unfiltered)\s+"
    r"(\S+)(?:\s+(.*))?$", re.I
)
_REPORT = re.compile(r"^Nmap scan report for (.+?)(?: \(([^()]*)\))?$", re.I)
_SCRIPT = re.compile(r"^\s*\|[ _]([\w.-]+):\s*(.*)$")
_FORBIDDEN_XML = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)



def _xml_starts(raw_text: str, root: ET.Element, warnings: List[str]) -> Dict[int, int]:
    """Locate start tags lexically in source order; never guess a source line."""
    tokens = []
    pos = 0
    while pos < len(raw_text):
        start = raw_text.find("<", pos)
        if start < 0:
            break
        if raw_text.startswith("<!--", start):
            end = raw_text.find("-->", start + 4)
            pos = end + 3 if end >= 0 else len(raw_text)
            continue
        if raw_text.startswith("<![CDATA[", start):
            end = raw_text.find("]]>", start + 9)
            pos = end + 3 if end >= 0 else len(raw_text)
            continue
        quote = None
        end = start + 1
        while end < len(raw_text):
            char = raw_text[end]
            if quote:
                if char == quote:
                    quote = None
            elif char in "\"'":
                quote = char
            elif char == ">":
                break
            end += 1
        tag = raw_text[start:end + 1]
        match = re.match(r"<([A-Za-z_][\w.:-]*)(?=[\s/>])", tag)
        if match:
            tokens.append((match.group(1), raw_text.count("\n", 0, start) + 1))
        pos = end + 1

    elements = list(root.iter())
    if len(elements) != len(tokens) or any(el.tag != token[0] for el, token in zip(elements, tokens)):
        warnings.append("Ambiguous XML source match: element/start-tag sequence differs; line citations omitted.")
        return {}
    return {id(el): token[1] for el, token in zip(elements, tokens)}


def _script_fact(sc: ET.Element, source_lines: Dict[int, int]) -> Dict:
    return {"id": sc.get("id", ""), "output": sc.get("output", ""),
            "line": source_lines.get(id(sc))}


def _analyze_xml(raw_text: str, filename: str, warnings: List[str]) -> Dict:
    # Do not let ElementTree expand declared entities or consult external DTDs.
    benign_doctype = re.compile(r"<!DOCTYPE\s+nmaprun\s*>", re.I)
    doctype = benign_doctype.search(raw_text)
    if doctype:
        if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", raw_text[:doctype.start()], re.I):
            raise ValueError("Nmap XML DTD and entity declarations are not accepted")
        # Only the exact empty declaration Nmap emits is accepted; keep its
        # newline(s) so source line positions do not shift.
        xml_input = raw_text[:doctype.start()] + re.sub(r"[^\n]", " ", doctype.group()) + raw_text[doctype.end():]
    else:
        xml_input = raw_text
    if _FORBIDDEN_XML.search(xml_input):
        raise ValueError("Nmap XML DTD and entity declarations are not accepted")
    try:
        root = ET.fromstring(xml_input)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ValueError("Expected a Nmap <nmaprun> XML document")
    locations = _xml_starts(raw_text, root, warnings)
    hosts = []
    ports_table = []
    for host in root.findall("host"):
        # Prefer IP addresses over MAC addresses for the asset identifier.
        addresses = [a.get("addr", "") for a in sorted(host.findall("address"), key=lambda a: a.get("addrtype") == "mac")
                     if a.get("addr")]
        hostnames = [h.get("name", "") for h in host.findall("hostnames/hostname") if h.get("name")]
        address = addresses[0] if addresses else (hostnames[0] if hostnames else "unknown")
        status = host.find("status")
        os_matches = [{"name": o.get("name", ""), "accuracy": o.get("accuracy", ""),
                       "line": locations.get(id(o))} for o in host.findall("os/osmatch")]
        host_fact = {"address": address, "addresses": addresses, "hostnames": hostnames,
                     "state": status.get("state", "unknown") if status is not None else "unknown",
                     "os": os_matches, "scripts": [_script_fact(s, locations) for s in host.findall("hostscript/script")],
                     "ports": [], "line": locations.get(id(host))}
        for port in host.findall("ports/port"):
            service = port.find("service")
            state = port.find("state")
            entry = {"host": address, "port": port.get("portid", "?"),
                     "proto": port.get("protocol", "tcp"),
                     "state": state.get("state", "unknown") if state is not None else "unknown",
                     "service": service.get("name", "unknown") if service is not None else "unknown",
                     "product": service.get("product", "") if service is not None else "",
                     "version": service.get("version", "") if service is not None else "",
                     "extrainfo": service.get("extrainfo", "") if service is not None else "",
                     "method": service.get("method", "") if service is not None else "",
                     "confidence": service.get("conf", "") if service is not None else "",
                     "tunnel": service.get("tunnel", "") if service is not None else "",
                     "cpe": [c.text for c in port.findall("service/cpe") if c.text],
                     "scripts": [_script_fact(s, locations) for s in port.findall("script")],
                     "line": locations.get(id(port)),
                     "service_line": locations.get(id(service)) if service is not None else None}
            host_fact["ports"].append(entry)
            ports_table.append(entry)
        hosts.append(host_fact)
    scan_date = ""
    if (root.get("start") or "").isdigit():
        import datetime
        scan_date = datetime.datetime.fromtimestamp(int(root.get("start")), datetime.timezone.utc).strftime("%Y-%m-%d")
    return {"scanner": root.get("scanner", "nmap"), "args": root.get("args", ""), "scan_date": scan_date,
            "nmap_version": root.get("version", ""), "hosts": hosts, "ports_table": ports_table}


def _analyze_text(raw_text: str, warnings: List[str]) -> Dict:
    hosts: List[Dict] = []
    ports_table: List[Dict] = []
    current = None
    script = None
    args = ""
    in_fingerprint = False
    section = ""
    scan_date = ""
    for line_no, line in enumerate(raw_text.splitlines(), 1):
        if line.startswith("# Nmap ") and " as: " in line and not args:
            args = line.split(" as: ", 1)[1]
            started = re.search(r"initiated \w{3} (\w{3}) +(\d{1,2}) [\d:]+ (\d{4})", line)
            if started:
                import datetime
                scan_date = datetime.datetime.strptime(" ".join(started.groups()), "%b %d %Y").strftime("%Y-%m-%d")
        report = _REPORT.match(line)
        if report:
            name, ip = report.groups()
            address = ip or name
            current = {"address": address, "addresses": [address],
                       "hostnames": [name] if ip else [], "state": "unknown",
                       "os": [], "scripts": [], "ports": [], "line": line_no}
            hosts.append(current)
            script = None
            section = ""
            in_fingerprint = False
            continue
        if not current:
            continue
        if line.startswith("Host is up"):
            current["state"] = "up"
        elif line.startswith("Host seems down"):
            current["state"] = "down"
        if line.startswith(("OS details:", "Aggressive OS guesses:", "Running:")):
            current["os"].append({"name": line.split(":", 1)[1].strip(),
                                  "accuracy": "", "line": line_no})
        if line.startswith("SF-") or line.startswith("SF:"):
            in_fingerprint = True
            continue
        row = _PORT_ROW.match(line) if not in_fingerprint else None
        if row and 0 < int(row.group(1)) <= 65535:
            port, proto, state, service, version = row.groups()
            product, ver, extra = _parse_banner(version or "")
            entry = {"host": current["address"], "port": port, "proto": proto.lower(),
                     "state": state.lower(), "service": service.split("/", 1)[-1], "product": product,
                     "version": ver, "extrainfo": extra, "method": "",
                     "tunnel": "ssl" if service.lower().startswith(("ssl/", "tls/")) else "",
                     "cpe": [], "confidence": "", "scripts": [], "line": line_no}
            current["ports"].append(entry)
            ports_table.append(entry)
            script = None
            section = "port"
            continue
        if line.startswith("Host script results:"):
            section = "host"
            script = None
            continue
        match = _SCRIPT.match(line) if not in_fingerprint else None
        if match:
            # A script directly after a port belongs to that port; the host section is separate.
            target = (current["ports"][-1]["scripts"]
                      if section == "port" and current["ports"] else current["scripts"])
            script = {"id": match.group(1), "output": match.group(2), "line": line_no,
                      "evidence_line": line_no}
            target.append(script)
            continue
        if script and re.match(r"^\s*\|(?:_|\s)", line) and not in_fingerprint:
            continuation = re.sub(r"^\s*\|_?\s?", "", line).strip()
            script["output"] += "\n" + continuation
            if re.search(r"\b(?:disabled|not required|VULNERABLE)\b", continuation, re.I):
                script["evidence_line"] = line_no
            continue
        if line and not line.startswith("|"):
            script = None
        if line.startswith("Service detection performed."):
            in_fingerprint = False
    return {"scanner": "nmap", "args": args, "scan_date": scan_date, "hosts": hosts, "ports_table": ports_table}



# ======================================================================
# Stage 1 analysis (API). Context-aware, evidence-bound recon rules.
# ======================================================================
try:  # imported as package (ingest.nmap_to_context) or as a top-level module
    from .finding_common import evidence as _ev, make_finding, sort_findings, vector  # type: ignore
except ImportError:  # pragma: no cover - CLI / sys.path usage
    from finding_common import evidence as _ev, make_finding, sort_findings, vector

import ipaddress

DB_SERVICES = {"mysql", "postgresql", "ms-sql-s", "oracle", "oracle-tns", "mariadb", "db2", "cassandra",
               "couchdb", "neo4j", "influxdb", "cockroachdb"}
UNAUTH_PRONE = {"redis": 6379, "mongodb": 27017, "memcached": 11211, "elasticsearch": 9200,
                "docker": 2375, "etcd": 2379, "kubelet": 10250, "zookeeper": 2181}
NSE_UNAUTH_PROOF = {"redis-info", "mongodb-info", "mongodb-databases", "memcached-info", "docker-version"}
CLEARTEXT_ADMIN = {"telnet": "Telnet", "rlogin": "rlogin", "rsh": "rsh", "rexec": "rexec", "login": "rlogin",
                   "exec": "rexec", "shell": "rsh"}
DEFAULT_PAGES = re.compile(r"(?i)(Apache2? (?:Debian|Ubuntu)? ?Default Page|Welcome to nginx|IIS Windows Server|"
                           r"Test Page for the (?:Apache|Nginx)|It works!?$|Welcome to CentOS|Apache Tomcat/\d)")
WEAK_SSH = re.compile(r"(?i)\b(diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss|arcfour\w*|"
                      r"\w+-cbc|hmac-md5\S*|hmac-sha1-96|3des-cbc|blowfish-cbc)\b")
# (product regex, first non-EOL version, label). Version-only signals are review candidates:
# distributions back-port fixes without changing the upstream version string.
OUTDATED = [
    (r"apache httpd|^apache$", "2.4.0", "Apache httpd 2.2 and earlier are end-of-life"),
    (r"openssh", "7.4", "OpenSSH releases before 7.4 (2016) lack many security fixes"),
    (r"^nginx", "1.20.0", "nginx releases before 1.20 are no longer maintained"),
    (r"^php", "8.1.0", "PHP releases before 8.1 are end-of-life"),
    (r"^mysql", "8.0.0", "MySQL 5.x is end-of-life"),
    (r"mariadb", "10.6.0", "MariaDB releases before 10.6 are end-of-life"),
    (r"postgresql", "13.0", "PostgreSQL 12 and earlier are end-of-life"),
    (r"openssl", "3.0.0", "OpenSSL 1.x is end-of-life"),
    (r"proftpd", "1.3.6", "ProFTPD releases before 1.3.6 contain known vulnerabilities"),
    (r"apache tomcat|tomcat", "9.0.0", "Apache Tomcat 8.5 and earlier are end-of-life"),
    (r"microsoft-iis|microsoft iis", "8.5", "IIS before 8.5 ships with end-of-life Windows Server releases"),
    (r"samba", "4.0.0", "Samba 3.x is end-of-life"),
]
BANNER_TOKEN = re.compile(r"(?i)\b(Apache|nginx|PHP|OpenSSL|OpenSSH|Microsoft-IIS|Werkzeug|Python|MySQL|ProFTPD|"
                          r"vsftpd|Tomcat|lighttpd|Jetty|Express)[/ _-]v?(\d+(?:\.\d+){1,3})\b")
# MariaDB reports "<version>-MariaDB", the reverse of the usual product/version order.
MARIADB_TOKEN = re.compile(r"\b(\d+\.\d+\.\d+)-MariaDB\b")


def _vtuple(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def _exposure(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return "loopback" if host.lower() in {"localhost", "localhost.localdomain"} else "unknown"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"


def _script_line(lines: List[str], sc: Dict, pattern: str) -> int | None:
    """First source line inside this script's output that matches ``pattern``."""
    start = sc.get("line")
    if not isinstance(start, int):
        return None
    rx = re.compile(pattern, re.I)
    for n in range(start, min(len(lines), start + 120) + 1):
        text = lines[n - 1]
        if n > start and (re.match(r"^\s*(?:\d{1,5}/(?:tcp|udp)|Host script results|<script|</port>|<port )", text)):
            break
        if rx.search(text):
            return n
        if "</script>" in text:
            break
    return None


def _parse_banner(text: str) -> tuple[str, str, str]:
    """Split an -oN VERSION column into product / version / extrainfo."""
    m = re.match(r"^(.*?)\s+v?(\d+(?:[.\-_]\w+)*)\s*(.*)$", text.strip())
    return (m.group(1), m.group(2), m.group(3)) if m else (text.strip(), "", "")


def _banners(port: Dict) -> List[tuple[str, str, int | None, Dict | None]]:
    """(product, version, line, script) tuples from the service row and banner NSE output."""
    out = []
    if port.get("product") and port.get("version"):
        out.append((port["product"], port["version"], port["line"], None))
    for sc in port["scripts"]:
        if sc["id"] in {"http-server-header", "ssh-hostkey", "banner", "mysql-info", "http-generator"}:
            for m in BANNER_TOKEN.finditer(sc["output"]):
                out.append((m.group(1), m.group(2), sc.get("line"), sc))
            for m in MARIADB_TOKEN.finditer(sc["output"]):
                out.append(("MariaDB", m.group(1), sc.get("line"), sc))
    return out


def analyze_nmap(raw_text: str, filename: str) -> dict:
    """Passively analyze Nmap XML or -oN output with source-line evidence."""
    warnings: List[str] = []
    lines = raw_text.splitlines()
    if raw_text.lstrip().startswith("<"):
        facts = _analyze_xml(raw_text, filename, warnings)
    else:
        facts = _analyze_text(raw_text, warnings)
    findings: List[Dict] = []
    seen: set = set()

    def add(f: Dict | None) -> None:
        if not f or not f["evidence"]:
            return
        key = (f["rule_id"], f["asset"])
        if key not in seen:
            seen.add(key)
            findings.append(f)

    for host in facts["hosts"]:
        host["exposure"] = _exposure(host["address"])
    exposure_by_host = {h["address"]: h["exposure"] for h in facts["hosts"]}
    for port in facts["ports_table"]:
        port["scan_date"] = facts.get("scan_date") or "9999-12-31"
        port["exposure"] = exposure_by_host.get(port["host"], "unknown")
        port["banner"] = " ".join(x for x in (port.get("product"), port.get("version"), port.get("extrainfo")) if x)
        port["risk_rules"] = []
        if port["state"] != "open":
            continue
        before = len(findings)
        for f in _port_findings(port, filename, lines, warnings):
            add(f)
        port["risk_rules"] = [f["rule_id"] for f in findings[before:]]
    for host in facts["hosts"]:
        for sc in host["scripts"]:
            for f in _nse_rules(sc, {"host": host["address"], "port": None, "proto": "", "exposure": host["exposure"],
                                     "service": "", "line": host.get("line"),
                                     "scan_date": facts.get("scan_date") or "9999-12-31"}, filename, lines):
                add(f)
    facts["all_ports"] = facts["ports_table"]
    facts["ports_table"] = [p for p in facts["ports_table"] if p["state"] == "open"]
    facts["summary"] = {
        "hosts": len(facts["hosts"]), "hosts_up": sum(1 for h in facts["hosts"] if h["state"] == "up"),
        "open_ports": len(facts["ports_table"]),
        "exposure": sorted({h["exposure"] for h in facts["hosts"]}),
    }
    if facts["summary"]["exposure"] == ["loopback"]:
        warnings.append("Scan target is loopback only: exposure-based rules are suppressed because services "
                        "bound to 127.0.0.1 are not reachable from the network. Re-scan from the network vantage point.")
    return {"facts": facts, "findings": sort_findings(findings), "warnings": warnings}


def _port_findings(port: Dict, filename: str, lines: List[str], warnings: List[str]) -> List[Dict]:
    out: List[Dict] = []
    host, exposure = port["host"], port["exposure"]
    endpoint = f"{host}:{port['port']}/{port['proto']}"
    service = port["service"].lower().rstrip("?")
    remote = exposure in {"private", "public", "unknown"}
    row = _ev(filename, lines, port.get("line"))
    scripts = {sc["id"].lower(): sc for sc in port["scripts"]}
    tls = "ssl" in service or port.get("tunnel") == "ssl" or service in {"https", "imaps", "pop3s", "ldaps"}

    # --- cleartext remote administration
    if service in CLEARTEXT_ADMIN or (port["port"] == "23" and service in {"unknown", "telnet"}):
        out.append(make_finding(
            "NMAP-CLEARTEXT-ADMIN", f"{CLEARTEXT_ADMIN.get(service, 'Telnet')} remote administration on {endpoint}",
            "CWE-319", [row],
            "Credentials and session data for this remote-login protocol travel unencrypted and can be captured by anyone on the network path.",
            "Disable the service and use SSH with key-based authentication; if it must remain, restrict it to a management VLAN.",
            severity="Medium" if remote else "Low", max_severity="Medium", confidence="Confirmed", asset=endpoint))

    # --- FTP
    if service == "ftp":
        anon = scripts.get("ftp-anon")
        if anon and re.search(r"Anonymous FTP login allowed", anon["output"], re.I):
            writable = bool(re.search(r"(?m)^\s*[d-]rwx.{5}w", anon["output"]))
            line = _script_line(lines, anon, r"Anonymous FTP login allowed")
            out.append(make_finding(
                "NMAP-FTP-ANON", f"Anonymous FTP login allowed on {endpoint}", "CWE-306",
                [_ev(filename, lines, line)],
                "Any unauthenticated user can list" + (" and write" if writable else "") + " files on the FTP server.",
                "Disable anonymous FTP (vsftpd: anonymous_enable=NO) or confine it to an empty, read-only chroot.",
                cvss=vector(c="L", i="L" if writable else "N"), confidence="Confirmed", asset=endpoint))
        elif remote:
            out.append(make_finding(
                "NMAP-FTP-CLEARTEXT", f"Cleartext FTP service on {endpoint}", "CWE-319", [row],
                "FTP sends credentials and file contents unencrypted.",
                "Replace FTP with SFTP, or require explicit FTPS (ssl_enable=YES, force_local_logins_ssl=YES).",
                severity="Low", confidence="Confirmed", asset=endpoint))
        if re.search(r"vsftpd\s+2\.3\.4", port["banner"], re.I):
            out.append(make_finding(
                "NMAP-VSFTPD-BACKDOOR", f"vsFTPd 2.3.4 (backdoored release) on {endpoint}", "CWE-506", [row],
                "This exact release shipped with a backdoor that spawns a root shell on port 6200 when a username ends in ':)'.",
                "Replace the binary with a clean vsftpd release from the distribution and investigate the host for compromise.",
                cvss=vector(c="H", i="H", a="H"), confidence="Firm", asset=endpoint))

    # --- databases and services that are often deployed without authentication
    if service in DB_SERVICES and remote:
        out.append(make_finding(
            "NMAP-DB-EXPOSED", f"{port['service'].rstrip('?')} database listener reachable on {endpoint}", "CWE-284", [row],
            "The database accepts connections from the scan vantage point; any weak or default credential becomes directly exploitable.",
            "Bind the database to localhost/an internal interface (e.g. MySQL bind-address=127.0.0.1) and firewall the port to application hosts only.",
            severity="Medium", max_severity="Medium", confidence="Confirmed", asset=endpoint))
    proof = next((scripts[s] for s in NSE_UNAUTH_PROOF if s in scripts and scripts[s]["output"].strip()), None)
    if service in UNAUTH_PRONE and remote:
        if proof:
            out.append(make_finding(
                "NMAP-UNAUTH-SERVICE", f"Unauthenticated {service} access on {endpoint}", "CWE-306",
                [row, _ev(filename, lines, proof.get("line"))],
                f"NSE script {proof['id']} retrieved server information without credentials, so data (and often command execution) is reachable by any client.",
                f"Enable authentication for {service} (e.g. Redis requirepass + protected-mode yes), bind it to localhost, and firewall the port.",
                cvss=vector(c="H", i="H"), confidence="Confirmed", asset=endpoint))
        else:
            out.append(make_finding(
                "NMAP-UNAUTH-PRONE", f"{service} service exposed on {endpoint}", "CWE-306", [row],
                f"{service} is frequently deployed without authentication; anonymous access was not tested by this scan.",
                f"Verify that {service} requires authentication and restrict network access to trusted hosts.",
                severity="Medium", max_severity="Medium", confidence="Review Candidate", asset=endpoint))
    empty_pw = scripts.get("mysql-empty-password") or scripts.get("ms-sql-empty-password")
    if empty_pw and re.search(r"(?i)has empty password|empty password|login success", empty_pw["output"]):
        line = _script_line(lines, empty_pw, r"empty password|login success")
        out.append(make_finding(
            "NMAP-DB-EMPTY-PASSWORD", f"Database account with empty password on {endpoint}", "CWE-521",
            [_ev(filename, lines, line)],
            "An account authenticates without a password, giving full database access to anyone who can reach the port.",
            "Set strong passwords on every database account and remove anonymous/test accounts (mysql_secure_installation).",
            cvss=vector(c="H", i="H", a="H"), confidence="Confirmed", asset=endpoint))
    mysql_info = scripts.get("mysql-info")
    if mysql_info and "SupportsLoadDataLocal" in mysql_info["output"]:
        line = _script_line(lines, mysql_info, r"SupportsLoadDataLocal")
        out.append(make_finding(
            "NMAP-MYSQL-LOCAL-INFILE", f"MySQL/MariaDB advertises LOAD DATA LOCAL on {endpoint}", "CWE-73",
            [_ev(filename, lines, line, marker=r"SupportsLoadDataLocal")],
            "With LOCAL INFILE enabled, a malicious or compromised server can read files from connecting clients, and SQL injection can be used to read client-side files.",
            "Set local_infile=0 in the server configuration ([mysqld] section) unless bulk loading is required.",
            severity="Low", confidence="Review Candidate", asset=endpoint))

    # --- remote desktop / VNC / SMB
    if service in {"ms-wbt-server", "rdp"} and remote:
        nla = scripts.get("rdp-enum-encryption")
        no_nla = bool(nla and re.search(r"CredSSP.*?(?:FAIL|not supported)|Native RDP:\s*SUCCESS|RDSTLS:\s*FAIL", nla["output"], re.I | re.S))
        out.append(make_finding(
            "NMAP-RDP-EXPOSED", f"RDP exposed on {endpoint}" + (" without NLA enforcement" if no_nla else ""), "CWE-284",
            [row, _ev(filename, lines, _script_line(lines, nla, r"Native RDP|CredSSP")) if nla else None],
            "RDP is a frequent brute-force and exploitation target" + ("; legacy (non-NLA) logons are accepted, exposing the login screen pre-authentication." if no_nla else "."),
            "Restrict RDP to a VPN/jump host, enforce Network Level Authentication and account lockout.",
            severity="Medium", max_severity="Medium", confidence="Confirmed", asset=endpoint))
    if service.startswith("vnc") and remote:
        vinfo = scripts.get("vnc-info")
        noauth = bool(vinfo and re.search(r"(?i)\bNone\b", vinfo["output"]) and "Security types" in vinfo["output"])
        out.append(make_finding(
            "NMAP-VNC-NOAUTH" if noauth else "NMAP-VNC-EXPOSED",
            f"VNC {'without authentication ' if noauth else ''}on {endpoint}", "CWE-306",
            [row, _ev(filename, lines, _script_line(lines, vinfo, r"\bNone\b")) if noauth else None],
            "Unauthenticated VNC grants full interactive desktop control." if noauth else "VNC exposes a remote desktop login reachable from the network.",
            "Require VNC authentication, tunnel VNC over SSH/VPN, and firewall the port.",
            cvss=vector(c="H", i="H", a="H") if noauth else None, severity="Medium", max_severity="Medium",
            confidence="Confirmed", asset=endpoint))
    if service in {"microsoft-ds", "netbios-ssn"} and exposure == "public":
        out.append(make_finding(
            "NMAP-SMB-INTERNET", f"SMB exposed to the Internet on {endpoint}", "CWE-284", [row],
            "SMB on a public address is a prime target for worms and credential relay/brute-force attacks.",
            "Block TCP 139/445 at the perimeter; SMB should only be reachable internally or over a VPN.",
            severity="Medium", max_severity="Medium", confidence="Confirmed", asset=endpoint))

    # --- web
    if service.startswith("http") or service in {"https", "http-alt", "http-proxy", "ssl/http"}:
        redirect = scripts.get("http-title")
        redirects_to_https = bool(redirect and re.search(r"(?i)redirect to https://", redirect["output"]))
        if not tls and remote and not redirects_to_https:
            out.append(make_finding(
                "NMAP-HTTP-CLEARTEXT", f"Unencrypted HTTP service on {endpoint}", "CWE-319", [row],
                "Traffic to this service (including any session cookies or credentials) is not protected by TLS.",
                "Serve the application over HTTPS only and redirect HTTP to HTTPS with HSTS.",
                severity="Low", confidence="Confirmed", asset=endpoint))
        title = scripts.get("http-title")
        if title and DEFAULT_PAGES.search(title["output"]):
            out.append(make_finding(
                "NMAP-HTTP-DEFAULT-PAGE", f"Default web server page served on {endpoint}", "CWE-1188",
                [_ev(filename, lines, title.get("line"))],
                "A vendor default page indicates an unconfigured or forgotten virtual host and discloses the server family.",
                "Remove the default document root content or disable the default virtual host.",
                severity="Low", confidence="Confirmed", asset=endpoint))
        if re.search(r"(?i)werkzeug", port["banner"] + " ".join(s["output"] for s in port["scripts"])):
            hdr = scripts.get("http-server-header")
            out.append(make_finding(
                "NMAP-DEV-SERVER", f"Werkzeug development server on {endpoint}", "CWE-489",
                [_ev(filename, lines, hdr.get("line")) if hdr else row],
                "Werkzeug is Flask's development server: it is not hardened for production and, if the debugger is enabled, exposes an interactive Python console.",
                "Run the application behind a production WSGI server (gunicorn/uWSGI) and ensure FLASK_DEBUG/debug=False.",
                severity="Medium" if remote else "Low", max_severity="Medium", confidence="Confirmed", asset=endpoint))
        methods = scripts.get("http-methods")
        if methods:
            risky = set(re.findall(r"\b(PUT|DELETE|TRACE|CONNECT|PROPFIND|MOVE|COPY)\b",
                                   (re.search(r"(?is)Potentially risky methods:(.*)", methods["output"]) or [None, ""])[1]))
            if risky:
                line = _script_line(lines, methods, r"Potentially risky methods")
                out.append(make_finding(
                    "NMAP-HTTP-METHODS", f"Risky HTTP methods enabled on {endpoint}: {', '.join(sorted(risky))}", "CWE-749",
                    [_ev(filename, lines, line)],
                    "PUT/DELETE may allow file upload or deletion; TRACE enables cross-site tracing.",
                    "Allow only the methods the application needs (Apache: <LimitExcept GET POST>; TraceEnable Off).",
                    severity="Medium" if risky & {"PUT", "DELETE", "MOVE", "COPY"} else "Low", max_severity="Medium",
                    confidence="Review Candidate", asset=endpoint))
        git = scripts.get("http-git")
        if git and re.search(r"(?i)Git repository found", git["output"]):
            out.append(make_finding(
                "NMAP-HTTP-GIT", f"Exposed .git repository on {endpoint}", "CWE-527",
                [_ev(filename, lines, _script_line(lines, git, r"Git repository found"))],
                "The full source history (often including secrets) can be downloaded from the web root.",
                "Remove .git from the document root and deny access to dot-directories in the web server configuration.",
                cvss=vector(c="H"), confidence="Confirmed", asset=endpoint))
        if "http-open-proxy" in scripts and re.search(r"(?i)potentially OPEN proxy", scripts["http-open-proxy"]["output"]):
            sc = scripts["http-open-proxy"]
            out.append(make_finding(
                "NMAP-OPEN-PROXY", f"Open HTTP proxy on {endpoint}", "CWE-441",
                [_ev(filename, lines, _script_line(lines, sc, r"open proxy"))],
                "Anyone can relay traffic through the host, hiding attacks or reaching internal networks.",
                "Require authentication on the proxy and restrict client source addresses.",
                severity="Medium", max_severity="Medium", confidence="Review Candidate", asset=endpoint))

    # --- version banners: disclosure + outdated software
    disclosed = False
    for product, version, line, sc in _banners(port):
        if not disclosed and sc is not None and sc["id"] == "http-server-header":
            disclosed = True
            out.append(make_finding(
                "NMAP-BANNER-VERSION", f"Server version disclosed on {endpoint}", "CWE-200",
                [_ev(filename, lines, line)],
                f"The response banner reveals '{product}/{version}', letting attackers map the exact build to public exploits.",
                "Suppress version details (Apache: ServerTokens Prod + ServerSignature Off; nginx: server_tokens off).",
                severity="Low", confidence="Confirmed", asset=endpoint))
        for rx, minimum, label in OUTDATED:
            if re.search(rx, product.strip(), re.I) and _vtuple(version) and _vtuple(version) < _vtuple(minimum):
                out.append(make_finding(
                    "NMAP-OUTDATED-" + re.sub(r"\W+", "-", product.upper()).strip("-"),
                    f"Outdated {product} {version} on {endpoint}", "CWE-1104", [_ev(filename, lines, line)],
                    f"{label}; unpatched public vulnerabilities are likely. Version strings can be misleading when the vendor back-ports fixes.",
                    f"Upgrade {product} to a supported release (≥ {minimum}) and confirm the patch level with the package manager.",
                    severity="Medium", max_severity="Medium", confidence="Review Candidate", asset=endpoint))
                break

    for sc in port["scripts"]:
        out.extend(_nse_rules(sc, port, filename, lines))
    return out


def _nse_rules(sc: Dict, port: Dict, filename: str, lines: List[str]) -> List[Dict]:
    """Rules driven purely by NSE script output (host or port scope)."""
    out: List[Dict] = []
    sid, output = sc["id"].lower(), sc["output"]
    endpoint = f"{port['host']}:{port['port']}/{port['proto']}" if port.get("port") else port["host"]
    remote = port.get("exposure") in {"private", "public", "unknown"}

    def ev_for(pattern: str) -> Dict | None:
        return _ev(filename, lines, _script_line(lines, sc, pattern) or sc.get("line"), marker=pattern)

    if sid == "smb-protocols" and re.search(r"\bNT LM 0\.12\b|\bSMBv?1\b[^\n]*(?:enabled|supported|dangerous)", output, re.I):
        out.append(make_finding(
            "NMAP-SMBV1", f"SMBv1 enabled on {endpoint}", "CWE-327", [ev_for(r"NT LM 0\.12|SMBv?1")],
            "SMBv1 lacks modern integrity protections and is the protocol abused by EternalBlue/WannaCry.",
            "Disable SMBv1 (PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false; Samba: server min protocol = SMB2).",
            severity="Medium", max_severity="Medium", confidence="Confirmed", asset=endpoint))
    if sid in {"smb-security-mode", "smb2-security-mode"}:
        optional = re.search(r"(?:message[ _-]?signing|signing)\s*(?::|=|is)?\s*(?:disabled|not required|enabled but not required)", output, re.I)
        required = re.search(r"(?:message[ _-]?signing|signing)\s*(?::|=|is)?\s*(?:required|enabled and required)\b(?! *not)", output, re.I)
        if optional and not (required and "not required" not in required.group(0).lower()):
            out.append(make_finding(
                "NMAP-SMB-SIGNING", f"SMB signing not required on {endpoint}", "CWE-345",
                [ev_for(r"disabled|not required")],
                "Unsigned SMB sessions can be relayed (NTLM relay) to authenticate as the victim on this host.",
                "Require signing: GPO 'Microsoft network server: Digitally sign communications (always)' = Enabled; Samba: server signing = mandatory.",
                cvss=vector(av="A", ac="H", ui="R", c="H", i="H"), confidence="Confirmed", asset=endpoint))
    if sid == "ssl-enum-ciphers":
        old = sorted(set(re.findall(r"\b(SSLv3|TLSv1\.0|TLSv1\.1)\b", output)))
        if old:
            out.append(make_finding(
                "NMAP-TLS-DEPRECATED", f"Deprecated TLS/SSL protocol versions on {endpoint}: {', '.join(old)}", "CWE-327",
                [ev_for(r"SSLv3|TLSv1\.0|TLSv1\.1")],
                "Legacy protocol versions are vulnerable to downgrade and padding-oracle attacks (POODLE, BEAST).",
                "Allow only TLS 1.2 and TLS 1.3 (Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3; nginx: ssl_protocols TLSv1.2 TLSv1.3).",
                severity="Medium", max_severity="Medium", confidence="Confirmed", asset=endpoint))
        weak = re.search(r"(?i)least strength:\s*([C-F])\b|_(?:RC4|3DES|DES|NULL|EXPORT|anon)_", output)
        if weak:
            out.append(make_finding(
                "NMAP-TLS-WEAK-CIPHERS", f"Weak TLS cipher suites on {endpoint}", "CWE-326",
                [ev_for(r"least strength|RC4|3DES|_DES_|NULL|EXPORT|anon")],
                "Weak suites (RC4/3DES/NULL/EXPORT/anonymous) allow traffic decryption or man-in-the-middle.",
                "Disable weak suites and prefer AEAD ciphers (Mozilla 'intermediate' configuration).",
                severity="Medium", max_severity="Medium", confidence="Confirmed", asset=endpoint))
    if sid == "sslv2" and re.search(r"SSLv2 supported", output, re.I):
        out.append(make_finding(
            "NMAP-SSLV2", f"SSLv2 supported on {endpoint}", "CWE-327", [ev_for(r"SSLv2")],
            "SSLv2 is cryptographically broken (DROWN) and can expose session keys of other TLS connections using the same key.",
            "Disable SSLv2 entirely.", cvss=vector(ac="H", c="H"), confidence="Confirmed", asset=endpoint))
    if sid == "ssl-cert":
        subject = re.search(r"Subject:\s*(.+)", output)
        issuer = re.search(r"Issuer:\s*(.+)", output)
        if subject and issuer and subject.group(1).strip() == issuer.group(1).strip():
            out.append(make_finding(
                "NMAP-TLS-SELF-SIGNED", f"Self-signed TLS certificate on {endpoint}", "CWE-295", [ev_for(r"Issuer:")],
                "Clients cannot authenticate the server, which trains users to accept certificate warnings and enables interception.",
                "Deploy a certificate issued by a trusted (internal or public) CA.",
                severity="Low", confidence="Confirmed", asset=endpoint))
        after = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", output)
        if after and after.group(1) < port.get("scan_date", "9999-12-31"):
            out.append(make_finding(
                "NMAP-TLS-EXPIRED", f"Expired TLS certificate on {endpoint}", "CWE-298", [ev_for(r"Not valid after")],
                "An expired certificate breaks server authentication and normalises ignoring TLS errors.",
                "Renew the certificate and automate renewal.", severity="Low", confidence="Confirmed", asset=endpoint))
    if sid == "ssh2-enum-algos":
        weak = sorted(set(WEAK_SSH.findall(output)))
        if weak:
            out.append(make_finding(
                "NMAP-SSH-WEAK-ALGOS", f"Weak SSH algorithms offered on {endpoint}", "CWE-327", [ev_for(WEAK_SSH.pattern)],
                f"The server negotiates legacy algorithms ({', '.join(weak[:6])}) that weaken key exchange or integrity.",
                "Remove legacy KexAlgorithms/Ciphers/MACs in sshd_config (e.g. use ssh-audit's hardening guide).",
                severity="Low", confidence="Confirmed", asset=endpoint))
    if sid == "sshv1" and re.search(r"(?i)SSHv1 supported|Server supports SSHv1", output):
        out.append(make_finding(
            "NMAP-SSHV1", f"SSH protocol 1 supported on {endpoint}", "CWE-327", [ev_for(r"SSHv1")],
            "SSH-1 has known cryptographic weaknesses allowing session hijacking.",
            "Set 'Protocol 2' in sshd_config.", cvss=vector(ac="H", c="H", i="H"), confidence="Confirmed", asset=endpoint))
    if sid in {"snmp-info", "snmp-sysdescr", "snmp-interfaces", "snmp-processes"} and output.strip():
        out.append(make_finding(
            "NMAP-SNMP-COMMUNITY", f"SNMP readable with default community on {endpoint}", "CWE-1392",
            [_ev(filename, lines, sc.get("line"))],
            "SNMP answered with system data, so a default/guessable community string is in use; interfaces, processes and routes can be enumerated.",
            "Use SNMPv3 with authPriv, remove 'public'/'private' communities, and restrict SNMP to management hosts.",
            cvss=vector(c="L"), confidence="Firm", asset=endpoint))
    if sid == "dns-recursion" and re.search(r"(?i)Recursion appears to be enabled", output) and remote:
        out.append(make_finding(
            "NMAP-DNS-RECURSION", f"Open DNS recursion on {endpoint}", "CWE-406", [ev_for(r"Recursion")],
            "An open resolver can be abused for DNS amplification DDoS and cache-poisoning attempts.",
            "Restrict recursion to internal clients (BIND: allow-recursion { trusted; };).",
            severity="Medium", max_severity="Medium", confidence="Confirmed", asset=endpoint))
    if sid == "nfs-showmount" and re.search(r"(?m)^\s*\|?_?\s*/\S*\s+(?:\*|0\.0\.0\.0|everyone)", output):
        out.append(make_finding(
            "NMAP-NFS-WORLD", f"NFS export accessible to any host on {endpoint}", "CWE-732", [ev_for(r"\*|everyone")],
            "A world-exported NFS share can be mounted by any client, exposing or allowing modification of files.",
            "Restrict /etc/exports to specific client addresses and use root_squash.",
            cvss=vector(c="H", i="L"), confidence="Firm", asset=endpoint))
    if sid == "smb-enum-shares":
        if re.search(r"(?i)Anonymous access:\s*READ(?:/WRITE)?", output):
            write = bool(re.search(r"(?i)Anonymous access:\s*READ/WRITE", output))
            out.append(make_finding(
                "NMAP-SMB-ANON-SHARE", f"Anonymous SMB share access on {endpoint}", "CWE-284",
                [ev_for(r"Anonymous access:\s*READ")],
                "At least one share is accessible without credentials" + (" with write access" if write else "") + ".",
                "Remove guest/anonymous access from share and NTFS permissions (RestrictNullSessAccess=1).",
                cvss=vector(c="L", i="L" if write else "N"), confidence="Confirmed", asset=endpoint))
    vuln = re.search(r"(?i)State:\s*(?:LIKELY\s+)?VULNERABLE", output)
    if vuln:
        title_line = re.search(r"(?i)VULNERABLE:\s*\n?\s*\|?\s*(.+)", output)
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", output)))
        critical = sid in {"smb-vuln-ms17-010", "smb-vuln-ms08-067", "ssl-heartbleed", "rdp-vuln-ms12-020"}
        out.append(make_finding(
            "NMAP-NSE-VULN-" + sid.upper(), f"{(title_line.group(1).strip() if title_line else sid)[:90]} on {endpoint}",
            ", ".join(cves) or "CWE-1395", [ev_for(r"State:\s*(?:LIKELY\s+)?VULNERABLE")],
            f"NSE script {sc['id']} reported the target as vulnerable" + (f" ({', '.join(cves)})" if cves else "") +
            ". The check is version/behaviour based and should be confirmed in an authorised test.",
            "Apply the vendor patch referenced by the advisory and re-scan to confirm.",
            cvss=vector(c="H", i="H", a="H") if critical else None, severity="High", max_severity="High",
            confidence="Firm" if "LIKELY" not in vuln.group(0).upper() else "Review Candidate", asset=endpoint))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Convert Nmap XML to grounded LLM context.")
    ap.add_argument("xml_file", help="Path to Nmap XML file")
    ap.add_argument("--out", help="Output text file path")
    ap.add_argument("--json-out", help="Optional structured JSON output path")
    args = ap.parse_args()

    data = parse_nmap_xml(Path(args.xml_file))
    ctx = format_context(data)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(ctx, encoding="utf-8")
        print(f"OK wrote {out_p}")
    else:
        print(ctx)

    if args.json_out:
        jp = Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(f"OK wrote {jp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
