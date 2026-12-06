#!/usr/bin/env python3
"""Offline Scope Guard, Active Mode execution, persistence and report tests."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["VAPT_STUDIO_SESSION_TOKEN"] = "unit-test-token"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app import db as store  # noqa: E402
from app.active_scan import ActiveScanner, CommandResult, _redact  # noqa: E402
from app.scope_guard import ScopeGuard, ScopeViolation, parse_scope  # noqa: E402

HEADERS = {"Origin": "http://127.0.0.1:8000", "X-VAPT-Session": "unit-test-token"}
NUCLEI = json.dumps({
    "template-id": "exposed-lab-config", "info": {"name": "Lab config exposure", "severity": "high"},
    "host": "http://10.10.1.5", "matched-at": "http://10.10.1.5/config",
}) + "\n"


def sse_events(text: str):
    events = []
    for block in text.strip().split("\n\n"):
        name, data = None, None
        for line in block.splitlines():
            if line.startswith("event: "):
                name = line[7:]
            elif line.startswith("data: "):
                data = json.loads(line[6:])
        if name:
            events.append((name, data))
    return events


def from_wsl(value: str) -> Path:
    if value.startswith("/mnt/") and len(value) > 7:
        return Path(value[5].upper() + ":/" + value[7:])
    raise ValueError(value)


class FakeRunner:
    """Produces local fixtures only; never invokes WSL or touches a target."""

    def __init__(self):
        self.calls = []
        self.first_existing_calls = []

    def available(self, tool):
        return True

    def first_existing(self, paths):
        self.first_existing_calls.append(paths)
        return paths[0]

    def execute(self, spec, log_path):
        self.calls.append(spec)
        if spec.tool == "nmap":
            output = from_wsl(spec.args[spec.args.index("-oX") + 1])
            output.write_text((ROOT / "demo-pack/network/acme-dmz-scan.xml").read_text(encoding="utf-8"), encoding="utf-8")
        elif spec.tool == "subfinder":
            output = from_wsl(spec.args[spec.args.index("-o") + 1])
            output.write_text('{"host":"a.lab.local","source":"fixture"}\n'
                              '{"host":"evil.example.net","source":"fixture"}\n', encoding="utf-8")
        elif spec.tool == "httpx":
            output = from_wsl(spec.args[spec.args.index("-o") + 1])
            output.write_text('{"url":"http://a.lab.local/","status_code":200,"title":"Lab"}\n', encoding="utf-8")
        elif spec.tool == "enum4linux":
            log_path.write_text((ROOT / "lab/ad-lab-dataset/enum4linux_lab.txt").read_text(encoding="utf-8"), encoding="utf-8")
        elif spec.tool == "nuclei":
            output = from_wsl(spec.args[spec.args.index("-o") + 1])
            output.write_text(NUCLEI, encoding="utf-8")
        elif spec.tool == "arjun":
            output = from_wsl(spec.args[spec.args.index("-oJ") + 1])
            output.write_text('{"url":"http://lab.local/","method":"GET","params":["q","id","sessionid"]}',
                              encoding="utf-8")
        elif spec.tool == "dalfox":
            output = from_wsl(spec.args[spec.args.index("--output") + 1])
            output.write_text('{"type":"V","poc":"http://lab.local/?q=xss","param":"q","payload":"probe"}\n',
                              encoding="utf-8")
        elif spec.tool == "bloodhound":
            output_dir = from_wsl(spec.args[spec.args.index("-op") + 1].rstrip("/"))
            output_dir.mkdir(parents=True, exist_ok=True)
            users = {"meta": {"type": "users"}, "data": [{"ObjectIdentifier": "S-1-USER",
                     "Properties": {"name": "USER@LAB.LOCAL", "enabled": True}}]}
            groups = {"meta": {"type": "groups"}, "data": [{"ObjectIdentifier": "S-1-512",
                     "Properties": {"name": "DOMAIN ADMINS@LAB.LOCAL", "highvalue": True},
                     "Members": [{"ObjectIdentifier": "S-1-USER"}]}]}
            (output_dir / "users.json").write_text(json.dumps(users, indent=2), encoding="utf-8")
            (output_dir / "groups.json").write_text(json.dumps(groups, indent=2), encoding="utf-8")
        elif spec.tool == "ldapdomaindump":
            output_dir = from_wsl(spec.args[spec.args.index("-o") + 1])
            output_dir.mkdir(parents=True, exist_ok=True)
            users = [{"attributes": {"sAMAccountName": "svc-web", "userAccountControl": ["NORMAL_ACCOUNT"],
                                    "servicePrincipalName": ["HTTP/web.lab.local"]}}]
            (output_dir / "domain_users.json").write_text(json.dumps(users, indent=2), encoding="utf-8")
            (output_dir / "domain_groups.json").write_text("[]", encoding="utf-8")
        elif spec.tool == "certipy":
            prefix = from_wsl(spec.args[spec.args.index("-output") + 1])
            prefix.with_suffix(".json").write_text(json.dumps({"CertificateTemplates": [{"TemplateName": "LabUser",
                              "Vulnerabilities": {"ESC1": "ENROLLEE_SUPPLIES_SUBJECT"}}]}), encoding="utf-8")
        else:
            log_path.write_text(f"fake {spec.tool} output\n", encoding="utf-8")
        yield {"event": "output", "tool": spec.tool, "line": f"fake {spec.tool} started"}
        yield {"event": "result", "result": CommandResult("Completed", 0)}


class ScopeGuardTests(unittest.TestCase):
    def test_exact_ip_cidr_host_and_wildcard(self):
        guard = ScopeGuard("10.10.1.0/24\n192.168.56.10\nlab.local\n*.example.org", resolver=lambda h: set())
        for target in ("10.10.1.5", "10.10.1.0/25", "192.168.56.10", "LAB.LOCAL", "a.example.org"):
            with self.subTest(target=target):
                self.assertTrue(guard.allows(target, resolve=False))
        for target in ("10.10.2.5", "192.168.56.11", "other.lab.local", "example.org", "evil.example.net"):
            with self.subTest(target=target):
                self.assertFalse(guard.allows(target, resolve=False))
        self.assertFalse(guard.allows("10.10.0.0/16", resolve=False))

    def test_dns_resolution_fails_closed_and_requires_every_address(self):
        network = ipaddress.ip_network("10.10.1.0/24")
        guard = ScopeGuard("10.10.1.0/24", resolver=lambda h: {ipaddress.ip_address("10.10.1.5"),
                                                                 ipaddress.ip_address("203.0.113.5")})
        self.assertFalse(guard.allows("mixed.local"))
        guard = ScopeGuard("10.10.1.0/24", resolver=lambda h: {ipaddress.ip_address("10.10.1.5")})
        self.assertTrue(guard.allows("mixed.local"))
        guard = ScopeGuard("10.10.1.0/24", resolver=lambda h: (_ for _ in ()).throw(OSError("DNS failed")))
        self.assertFalse(guard.allows("unknown.local"))

    def test_url_authority_and_malformed_scope_rejected(self):
        guard = ScopeGuard("10.10.1.5")
        self.assertEqual(guard.require_url("HTTP://10.10.1.5:8080/a?id=1"), "http://10.10.1.5:8080/a?id=1")
        for url in ("http://10.10.1.6/", "file:///etc/passwd", "http://user:pw@10.10.1.5/",
                    "http://10.10.1.5/#fragment", "http://10.10.1.5/?id=1&sessionid=secret"):
            with self.subTest(url=url), self.assertRaises(ScopeViolation):
                guard.require_url(url)
        for scope in ("0.0.0.0/0", "::/0", "", "bad/host", "-oX"):
            with self.subTest(scope=scope), self.assertRaises(ScopeViolation):
                parse_scope(scope)


class ActiveModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aegis-active-")
        store.configure(Path(self.tmp) / "test.db")
        self.client = TestClient(app, base_url="http://127.0.0.1:8000")
        response = self.client.post("/api/engagements", json={"name": "Authorized lab"}, headers=HEADERS)
        self.eid = response.json()["id"]

    def tearDown(self):
        store.configure(None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def authorize(self, scope="10.10.1.5\n*.lab.local"):
        response = self.client.put(f"/api/engagements/{self.eid}/active/scope",
                                   json={"scope_text": scope, "platform": "Private lab", "authorized": True},
                                   headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def test_authorization_and_scope_are_mandatory(self):
        response = self.client.post(f"/api/engagements/{self.eid}/active/scan",
                                    json={"target": "10.10.1.5", "tools": ["nmap"]}, headers=HEADERS)
        self.assertEqual(response.status_code, 409)
        bad = self.client.put(f"/api/engagements/{self.eid}/active/scope",
                              json={"scope_text": "10.10.1.5", "authorized": False}, headers=HEADERS)
        self.assertEqual(bad.status_code, 400)
        detail = self.authorize()
        self.assertTrue(detail["active_ready"])
        self.assertEqual(detail["scope_platform"], "Private lab")
        self.assertTrue(detail["active_authorized"])

    def test_out_of_scope_scan_is_blocked_before_runner(self):
        self.authorize("10.10.1.5")
        fake = FakeRunner()
        with patch("app.main.WSLRunner", return_value=fake):
            response = self.client.post(f"/api/engagements/{self.eid}/active/scan",
                                        json={"target": "10.10.1.6", "tools": ["nmap"]}, headers=HEADERS)
        self.assertEqual(response.status_code, 403, response.text)
        self.assertIn("outside", response.json()["detail"])
        self.assertEqual(fake.calls, [])
        self.assertEqual(store.list_active_commands(self.eid), [])

    def test_wsl_scan_streams_output_and_uses_normal_stage1(self):
        self.authorize("10.10.1.5")
        fake = FakeRunner()
        with patch("app.active_scan.ACTIVE_ROOT", Path(self.tmp) / "active"), patch("app.main.WSLRunner", return_value=fake):
            response = self.client.post(f"/api/engagements/{self.eid}/active/scan",
                                        json={"target": "10.10.1.5", "tools": ["nmap", "enum4linux"], "max_ai": 0},
                                        headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text[:500])
        events = sse_events(response.text)
        names = [name for name, _ in events]
        self.assertIn("command", names)
        self.assertIn("output", names)
        self.assertEqual(names[-1], "done")
        self.assertEqual(sum(name == "stage1" for name in names), 2)
        self.assertEqual([call.tool for call in fake.calls], ["nmap", "enum4linux"])
        commands = store.list_active_commands(self.eid)
        self.assertEqual(len(commands), 2)
        self.assertTrue(all(c["status"] == "Completed" and "wsl.exe" in c["command_text"] for c in commands))
        findings = self.client.get(f"/api/engagements/{self.eid}").json()["findings"]
        self.assertTrue(findings)
        self.assertTrue(all(f["collection_type"] == "Active" and f["source_type"] == "Deterministic" for f in findings))
        self.assertTrue(all(f["evidence_line_start"] >= 1 for f in findings))

    def test_subfinder_discovery_cannot_expand_scope(self):
        self.authorize("lab.local\n*.lab.local")
        fake = FakeRunner()
        active_root = Path(self.tmp) / "active"
        with patch("app.active_scan.ACTIVE_ROOT", active_root), patch("app.main.WSLRunner", return_value=fake):
            response = self.client.post(f"/api/engagements/{self.eid}/active/scan",
                                        json={"target": "lab.local", "tools": ["subfinder", "httpx"], "max_ai": 0},
                                        headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text[:500])
        events = sse_events(response.text)
        filtered = [d for e, d in events if e == "scope_filter"]
        self.assertEqual(filtered[0]["blocked"], 1)
        self.assertEqual([call.tool for call in fake.calls], ["subfinder", "httpx"])
        httpx_call = fake.calls[1]
        target_file = from_wsl(httpx_call.args[httpx_call.args.index("-l") + 1])
        targets = target_file.read_text(encoding="utf-8")
        self.assertIn("http://a.lab.local/", targets)
        self.assertNotIn("evil.example.net", targets)
        self.assertEqual(sum(e == "stage1" for e, _ in events), 2)

    def test_arjun_parameters_flow_only_to_scoped_injection_tools(self):
        self.authorize("lab.local\n*.lab.local")
        fake = FakeRunner()
        with patch("app.active_scan.ACTIVE_ROOT", Path(self.tmp) / "active"), patch("app.main.WSLRunner", return_value=fake):
            response = self.client.post(f"/api/engagements/{self.eid}/active/scan",
                                        json={"target": "lab.local", "tools": ["arjun", "dalfox", "sqlmap", "nuclei"],
                                              "max_ai": 0}, headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertTrue(all("sessionid" not in command["command_text"]
                            for command in store.list_active_commands(self.eid)))
        by_tool = {call.tool: call for call in fake.calls}
        self.assertIn("q=1&id=1", by_tool["dalfox"].args[1])
        self.assertIn("q=1&id=1", by_tool["sqlmap"].args[by_tool["sqlmap"].args.index("-u") + 1])
        self.assertIn("q=1&id=1", by_tool["nuclei"].args[by_tool["nuclei"].args.index("-u") + 1])
        self.assertTrue(any(f["rule_id"] == "DALFOX-XSS" for f in
                            self.client.get(f"/api/engagements/{self.eid}").json()["findings"]))

    def test_ad_bundles_and_credentials_redaction(self):
        self.authorize("10.10.1.5\nlab.local")
        fake = FakeRunner()
        password = "AD-SECRET-DO-NOT-LOG-917!"
        with patch("app.active_scan.ACTIVE_ROOT", Path(self.tmp) / "active"), patch("app.main.WSLRunner", return_value=fake):
            response = self.client.post(f"/api/engagements/{self.eid}/active/scan",
                                        json={"target": "10.10.1.5", "tools": ["ldapdomaindump", "bloodhound", "certipy"],
                                              "ad_domain": "lab.local", "ad_username": "svc-review", "ad_password": password,
                                              "max_ai": 0}, headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text[:500])
        self.assertNotIn(password, response.text)
        commands = store.list_active_commands(self.eid)
        self.assertEqual(len(commands), 3)
        self.assertTrue(all(password not in command["command_text"] for command in commands))
        self.assertTrue(all("[REDACTED]" in command["command_text"] for command in commands))
        by_tool = {call.tool: call for call in fake.calls}
        self.assertIn("DCOnly", by_tool["bloodhound"].args)
        self.assertIn("-dc-only", by_tool["certipy"].args)
        findings = self.client.get(f"/api/engagements/{self.eid}").json()["findings"]
        rules = {finding["rule_id"] for finding in findings}
        self.assertIn("AD-PATH-T0", rules)
        self.assertIn("LDAP-KERBEROAST", rules)
        self.assertIn("ADCS-CERTIPY", rules)
        self.assertTrue(all(f["collection_type"] == "Active" for f in findings))
        bloodhound_artifact = next(a for a in store.list_artifacts(self.eid) if a["artifact_type"] == "bloodhound")
        bundle = store.get_artifact(bloodhound_artifact["id"], include_raw=True)
        self.assertIn("users.json", bundle["files"])
        self.assertIn("groups.json", bundle["files"])
        graphs = self.client.get(f"/api/engagements/{self.eid}/ad-graph").json()["graphs"]
        self.assertEqual(len(graphs), 1)
        self.assertEqual(graphs[0]["paths"][0]["principal"], "USER@LAB.LOCAL")
        self.assertEqual(_redact(f"password={password}", (password,)), "password=[REDACTED]")
        certipy_finding = next(f for f in findings if f["rule_id"] == "ADCS-CERTIPY")
        self.client.patch(f"/api/findings/{certipy_finding['id']}", json={"review_status": "Verified"}, headers=HEADERS)
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["md"] = Path(cmd[cmd.index("--md") + 1]).read_text(encoding="utf-8")

        with patch("app.main.subprocess.run", side_effect=fake_run):
            exported = self.client.post(f"/api/engagements/{self.eid}/export", json={}, headers=HEADERS)
        self.assertEqual(exported.status_code, 200, exported.text)
        self.assertNotIn(password, seen["md"])
        self.assertIn("[REDACTED]", seen["md"])
        self.assertIn("AD CS review (Certipy)", seen["md"])
        shutil.rmtree(ROOT / "reports" / "engagements" / str(self.eid), ignore_errors=True)

    def test_hexstrike_import_is_active_grounded_and_audited(self):
        self.authorize("10.10.1.5")
        response = self.client.post(f"/api/engagements/{self.eid}/active/import",
                                    files={"file": ("hexstrike-nuclei.jsonl", NUCLEI, "application/x-ndjson")},
                                    headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text)
        finding = response.json()["findings"][0]
        self.assertEqual(finding["collection_type"], "Active")
        self.assertEqual(finding["source_type"], "Deterministic")
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["evidence_line_start"], 1)
        self.assertIn("exposed-lab-config", finding["evidence_snippet"])
        command = store.list_active_commands(self.eid)[0]
        self.assertEqual((command["tool"], command["status"]), ("hexstrike-import", "Imported"))
        self.assertIn("no command executed", command["command_text"])

    def test_rules_of_engagement_reaches_markdown_and_pdf_data(self):
        self.authorize("10.10.1.5")
        imported = self.client.post(f"/api/engagements/{self.eid}/active/import",
                                    files={"file": ("nuclei.jsonl", NUCLEI, "application/x-ndjson")},
                                    headers=HEADERS).json()
        finding = imported["findings"][0]
        self.client.patch(f"/api/findings/{finding['id']}", json={"review_status": "Verified"}, headers=HEADERS)
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["data"] = json.loads(Path(cmd[2]).read_text(encoding="utf-8"))
            seen["md"] = Path(cmd[cmd.index("--md") + 1]).read_text(encoding="utf-8")

        with patch("app.main.subprocess.run", side_effect=fake_run):
            response = self.client.post(f"/api/engagements/{self.eid}/export", json={}, headers=HEADERS)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("# Rules of Engagement", seen["md"])
        self.assertIn("10.10.1.5", seen["md"])
        self.assertIn("hexstrike-import", seen["md"])
        self.assertIn("Active / Deterministic", seen["md"])
        self.assertEqual(seen["data"]["active_commands"][0]["status"], "Imported")
        shutil.rmtree(ROOT / "reports" / "engagements" / str(self.eid), ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
