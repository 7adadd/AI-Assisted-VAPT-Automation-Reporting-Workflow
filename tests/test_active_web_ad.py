#!/usr/bin/env python3
"""Offline Web/AD Active Mode parser and bundle evidence tests."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from analysis_pipeline import extract  # noqa: E402
from app.active_scan import _arjun_discovery, _arjun_parameters  # noqa: E402
from ingest.active_to_context import analyze_active, detect_active_type  # noqa: E402
from ingest.bloodhound_to_context import analyze_bloodhound  # noqa: E402
from ingest.ldap_to_context import analyze_ldapdump  # noqa: E402


def compact(value) -> str:
    return json.dumps(value, separators=(",", ":"))


class WebActiveTests(unittest.TestCase):
    def test_dalfox_only_explicit_xss_becomes_finding(self):
        rows = [
            {"type": "I", "poc": "http://lab.local/?q=1", "param": "q", "payload": "probe"},
            {"type": "V", "poc": "http://lab.local/?q=xss", "param": "q", "payload": "<svg onload=alert(1)>"},
        ]
        raw = "\n".join(compact(row) for row in rows)
        result = analyze_active(raw, "dalfox.jsonl", "dalfox")
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["rule_id"], "DALFOX-XSS")
        self.assertEqual(finding["severity"], "Medium")
        self.assertEqual(finding["confidence"], "Confirmed")
        self.assertEqual(finding["evidence"][0]["line"], 2)
        self.assertIn('"type":"V"', finding["evidence"][0]["snippet"])
        self.assertEqual(detect_active_type(raw, "dalfox.jsonl"), "dalfox")

    def test_dalfox_v3_uses_data_as_poc(self):
        raw = compact({"type": "V", "data": "http://lab.local/search?q=%3Csvg%3E", "param": "q",
                       "payload": "<svg onload=alert(1)>", "confidence": "high"})
        finding = analyze_active(raw, "dalfox.jsonl", "dalfox")["findings"][0]
        self.assertEqual(finding["rule_id"], "DALFOX-XSS")
        self.assertEqual(finding["confidence"], "Confirmed")
        self.assertEqual(finding["asset"], "http://lab.local/search?q=%3Csvg%3E")

    def test_reflected_result_is_not_verified_execution(self):
        raw = compact({"type": "R", "poc": "http://lab.local/?q=x", "param": "q", "payload": "probe"})
        finding = analyze_active(raw, "dalfox.jsonl", "dalfox")["findings"][0]
        self.assertEqual(finding["confidence"], "Firm")
        self.assertIn("Reflected XSS", finding["title"])

    def test_crawlers_and_arjun_are_surface_not_vulnerabilities(self):
        katana = compact({"request": {"endpoint": "http://lab.local/search", "method": "GET"},
                          "response": {"status_code": 200}})
        result = analyze_active(katana, "katana.jsonl", "katana")
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["severity"], "Info")
        arjun = compact({"http://lab.local/search": {"method": "GET", "params": ["q", "id"]}})
        result = analyze_active(arjun, "arjun.json", "arjun")
        self.assertEqual(result["facts"]["results"][0]["parameters"], ["q", "id"])
        self.assertEqual(result["findings"][0]["severity"], "Info")

    def test_arjun_forwarding_filters_secret_and_unsafe_names(self):
        raw = compact({"url": "http://lab.local", "params": ["q", "id", "sessionid", "bad name", "auth_token"]})
        self.assertEqual(_arjun_parameters(raw), ["q", "id"])
        mapped = compact({"http://lab.local/search": {"method": "GET", "params": ["q"]}})
        self.assertEqual(_arjun_discovery(mapped), ("http://lab.local/search", ["q"]))

    def test_nikto_and_fingerprints(self):
        nikto = compact({"host": "lab.local", "port": 80, "banner": "nginx",
                         "vulnerabilities": [{"id": "001", "url": "/", "msg": "Directory indexing found"}]})
        result = analyze_active(nikto, "nikto.json", "nikto")
        self.assertEqual(result["findings"][0]["severity"], "Low")
        self.assertIn("Directory indexing", result["findings"][0]["title"])
        whatweb = compact([{"target": "http://lab.local", "plugins": {"nginx": {}, "PHP": {}}}])
        result = analyze_active(whatweb, "whatweb.json", "whatweb")
        self.assertEqual(result["findings"][0]["severity"], "Info")
        waf = compact([{"url": "http://lab.local", "detected": True, "waf": "Cloudflare"}])
        result = analyze_active(waf, "wafw00f.json", "wafw00f")
        self.assertEqual(result["findings"][0]["severity"], "Info")


class ADActiveTests(unittest.TestCase):
    def test_smbmap_write_and_signing(self):
        raw = ("SMBMap - Samba Share Enumerator\n"
               "SHARED   READ, WRITE\n"
               "SMB signing disabled\n")
        result = analyze_active(raw, "smbmap.log", "smbmap")
        self.assertTrue(any(f["rule_id"] == "AD-SMBMAP-WRITE" for f in result["findings"]))
        self.assertTrue(any(f["rule_id"] == "AD-SMB-SIGNING" for f in result["findings"]))
        for finding in result["findings"]:
            self.assertGreaterEqual(finding["evidence"][0]["line"], 1)

    def test_certipy_vulnerability_has_cited_esc(self):
        raw = json.dumps({"CertificateTemplates": [{"TemplateName": "LabUser", "Enabled": True,
                          "Vulnerabilities": {"ESC1": "ENROLLEE_SUPPLIES_SUBJECT"}}]}, indent=2)
        result = analyze_active(raw, "certipy.json", "certipy")
        finding = result["findings"][0]
        self.assertEqual(finding["severity"], "High")
        self.assertIn("ESC1", finding["title"])
        self.assertIn("ESC1", finding["evidence"][0]["snippet"])

    def test_enum_ng_and_dnsrecon(self):
        enum_raw = json.dumps({"smb_info": {"signing": "SMB signing not required"}}, indent=2)
        result = analyze_active(enum_raw, "enum4linux-ng.json", "enum4linux-ng")
        self.assertTrue(any(f["rule_id"] == "AD-ENUMNG-CONFIG" for f in result["findings"]))
        dns_raw = compact([{"type": "SRV", "name": "_ldap._tcp.lab.local", "address": "10.0.0.5"}])
        result = analyze_active(dns_raw, "dnsrecon.json", "dnsrecon")
        self.assertEqual(result["findings"][0]["severity"], "Info")

    def test_ldapdump_findings_and_grounding(self):
        users = [{"attributes": {"sAMAccountName": "svc-web", "userAccountControl": ["NORMAL_ACCOUNT"],
                                "servicePrincipalName": ["HTTP/web.lab.local"], "description": "service account"}},
                 {"attributes": {"sAMAccountName": "old.user", "userAccountControl": ["DONT_REQUIRE_PREAUTH"],
                                "description": "password=LabOnly123"}}]
        policy = [{"attributes": {"minPwdLength": 5}}]
        files = {"domain_users.json": json.dumps(users, indent=2), "domain_policy.json": json.dumps(policy, indent=2),
                 "domain_groups.json": "[]"}
        result = analyze_ldapdump(files)
        rules = {f["rule_id"] for f in result["findings"]}
        self.assertIn("LDAP-KERBEROAST", rules)
        self.assertIn("LDAP-ASREP", rules)
        self.assertIn("LDAP-DESC-SECRET", rules)
        self.assertIn("LDAP-PASSWORD-POLICY", rules)
        extracted = extract('{"artifact_bundle":["domain_users.json"]}', "ldap-bundle.json", "ldap", files=files)
        self.assertTrue(extracted["findings"])
        self.assertTrue(all(f["grounding_status"] == "Grounded" for f in extracted["findings"]))
        self.assertTrue(all(f["collection_type"] == "Active" for f in extracted["findings"]))
        for finding in extracted["findings"]:
            self.assertTrue(finding["evidence"])
            for ref in finding["evidence"]:
                self.assertIn(ref["file"], files)
                self.assertLessEqual(ref["line"], len(files[ref["file"]].splitlines()))

    def test_bloodhound_bundle_joins_cross_file_path_with_real_citations(self):
        users = {"meta": {"type": "users", "count": 1}, "data": [
            {"ObjectIdentifier": "S-1-USER", "Properties": {"name": "USER@LAB.LOCAL", "enabled": True}}]}
        groups = {"meta": {"type": "groups", "count": 1}, "data": [
            {"ObjectIdentifier": "S-1-512", "Properties": {"name": "DOMAIN ADMINS@LAB.LOCAL", "highvalue": True},
             "Members": [{"ObjectIdentifier": "S-1-USER"}]}]}
        files = {"users.json": json.dumps(users, indent=2), "groups.json": json.dumps(groups, indent=2)}
        result = analyze_bloodhound("ignored", "bloodhound-bundle.json", files=files)
        path = next(f for f in result["findings"] if f["rule_id"] == "AD-PATH-T0")
        cited_files = {e["file"] for e in path["evidence"]}
        self.assertIn("users.json", cited_files)
        self.assertIn("groups.json", cited_files)
        extracted = extract('{"artifact_bundle":["users.json","groups.json"]}',
                            "bloodhound-bundle.json", "bloodhound", files=files)
        grounded_path = next(f for f in extracted["findings"] if f["rule_id"] == "AD-PATH-T0")
        self.assertEqual(grounded_path["grounding_status"], "Grounded")
        self.assertTrue(extracted["facts"]["attack_paths"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
