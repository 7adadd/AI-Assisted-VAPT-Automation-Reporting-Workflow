#!/usr/bin/env python3
"""Per-sample expectations for the deterministic (Stage 1) engines and the Stage 2 grounding guard."""
from __future__ import annotations

import json
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "ingest"))

from analysis_pipeline import extract, validate_finding_enrichment  # noqa: E402
from finding_common import cvss31  # noqa: E402

HTTP_EXPECT = {  # sample -> (rule_id, severity, confidence, request line, response line)
    "dvwa/dvwa-01-sqli-union.http": ("HTTP-SQLI", "High", "Confirmed", 1, 12),
    "dvwa/dvwa-02-xss-reflected.http": ("HTTP-XSS", "Medium", "Firm", 1, 12),
    "dvwa/dvwa-03-xss-stored.http": ("HTTP-XSS", "Medium", "Firm", 6, 12),
    "dvwa/dvwa-04-cmdi-ping.http": ("HTTP-CMDI", "High", "Confirmed", 6, 14),
    "dvwa/dvwa-05-lfi-traversal.http": ("HTTP-LFI", "Medium", "Confirmed", 1, 9),
    "dvwa/dvwa-06-csrf-password.http": ("HTTP-CSRF", "Medium", "Firm", 1, 11),
    "portswigger/ps-01-ssrf-stock-check.http": ("HTTP-SSRF", "High", "Firm", 6, 13),
    "portswigger/ps-02-xxe-product-xml.http": ("HTTP-XXE", "Medium", "Confirmed", 7, 17),
    "portswigger/ps-03-ssti-greeting.http": ("HTTP-SSTI", "Critical", "Confirmed", 1, 10),
    "portswigger/ps-04-idor-account-export.http": ("HTTP-IDOR", "Medium", "Review Candidate", 1, 11),
    "portswigger/ps-05-jwt-unverified-signature.http": ("HTTP-JWT-NONE", "Critical", "Confirmed", 3, 9),
    "portswigger/ps-06-sqli-blind-tracking-cookie.http": ("HTTP-SQLI", "High", "Firm", 3, 9),
}


def text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def timed_extract(*args, **kwargs):
    t0 = time.perf_counter()
    result = extract(*args, **kwargs)
    return result, (time.perf_counter() - t0) * 1000


class CommonInvariants:
    def assert_invariants(self, result, budget_ms, elapsed):
        self.assertLess(elapsed, budget_ms, f"Stage 1 took {elapsed:.0f} ms")
        for f in result["findings"]:
            self.assertEqual(f["grounding_status"], "Grounded", f["title"])
            self.assertIn(f["confidence"], ("Confirmed", "Firm", "Review Candidate"))
            self.assertTrue(f["rule_id"])
            self.assertEqual(f["source_type"], "Deterministic")
            self.assertGreater(f["evidence_line_start"], 0)
            if f["cvss_vector"]:
                score, sev = cvss31(f["cvss_vector"])
                self.assertEqual((score, sev), (f["cvss_score"], f["severity"]), f["title"])


class NmapQuality(unittest.TestCase, CommonInvariants):
    def test_lab_scan_realistic_severities(self):
        for name in ("nmap-lab.xml", "nmap-lab.nmap"):
            result, ms = timed_extract(text(f"evidence/week2/{name}"), name)
            self.assert_invariants(result, 200, ms)
            sev = {f["severity"] for f in result["findings"]}
            self.assertFalse(sev & {"High", "Critical"}, "loopback-only lab services must not be High/Critical")
            rules = {f["rule_id"] for f in result["findings"]}
            self.assertTrue({"NMAP-WERKZEUG-DEV"} & rules or any("Werkzeug" in f["title"] for f in result["findings"]))
            self.assertTrue(any("loopback" in w.lower() for w in result["warnings"]))

    def test_multi_host_text_and_rules(self):
        scan = """# Nmap 7.95 scan initiated Mon Nov 30 10:00:00 2026 as: nmap -sV -sC 10.0.0.0/24
Nmap scan report for 10.0.0.5
Host is up (0.0010s latency).
PORT     STATE SERVICE     VERSION
21/tcp   open  ftp         vsftpd 3.0.3
| ftp-anon: Anonymous FTP login allowed (FTP code 230)
|_drwxr-xr-x    2 0        0            4096 Jan 01 00:00 pub
445/tcp  open  microsoft-ds
3306/tcp open  mysql       MySQL 5.5.62
Host script results:
| smb2-security-mode:
|   3:1:1:
|_    Message signing enabled but not required

Nmap scan report for 10.0.0.9
Host is up (0.0010s latency).
PORT    STATE SERVICE VERSION
80/tcp  open  http    nginx 1.24.0
443/tcp open  ssl/http nginx 1.24.0
"""
        result, ms = timed_extract(scan, "subnet.nmap")
        self.assert_invariants(result, 200, ms)
        hosts = {p["host"] for p in result["facts"]["ports_table"]}
        self.assertEqual(hosts, {"10.0.0.5", "10.0.0.9"})
        titles = " | ".join(f["title"] for f in result["findings"])
        self.assertIn("Anonymous FTP", titles)
        self.assertRegex(titles, r"(?i)SMB signing")
        self.assertRegex(titles, r"(?i)MySQL|database")
        web = [f for f in result["findings"] if f.get("asset", "").startswith("10.0.0.9")]
        self.assertFalse(any(f["severity"] in ("High", "Critical") for f in web), "80/443 alone is never High")


class ADQuality(unittest.TestCase, CommonInvariants):
    def test_fixture_tier0_findings(self):
        result, ms = timed_extract(text("lab/ad-lab-dataset/bloodhound_lab.json"), "bloodhound_lab.json")
        self.assert_invariants(result, 200, ms)
        rules = [f["rule_id"] for f in result["findings"]]
        self.assertEqual(rules.count("AD-PATH-T0"), 2)  # svc-backup / svc-sync folded into parent paths
        self.assertEqual(rules.count("AD-DCSYNC"), 1)
        for rule in ("AD-KERBEROAST", "AD-ASREP", "AD-DESC-SECRET"):
            self.assertIn(rule, rules)
        self.assertEqual(rules.count("AD-ACL-PRIV"), 3)
        self.assertNotIn("TempPass2026", json.dumps(result))
        path = next(f for f in result["findings"] if f["rule_id"] == "AD-PATH-T0" and "m.ali" in f["title"])
        self.assertEqual([h["id"] for h in path["attack_path"]], ["E01", "E02", "E03"])
        self.assertIn("[3]", path["impact"])  # hop-by-hop justification

    def test_sharphound_schema_and_dcsync_requires_both_rights(self):
        users = [{"ObjectIdentifier": "S-1-5-21-9-1105", "Properties": {"name": "ALICE@CORP.LOCAL", "enabled": True,
                  "hasspn": True, "serviceprincipalnames": ["HTTP/web01"], "description": "pwd: Summer2026!"}},
                 {"ObjectIdentifier": "S-1-5-21-9-1106", "Properties": {"name": "BOB@CORP.LOCAL", "enabled": True,
                  "dontreqpreauth": True}},
                 {"ObjectIdentifier": "S-1-5-21-9-500", "Properties": {"name": "ADMINISTRATOR@CORP.LOCAL", "enabled": True}}]
        doc = {"users": users,
               "computers": [{"ObjectIdentifier": "S-1-5-21-9-2001", "Properties": {"name": "WEB01.CORP.LOCAL",
                              "unconstraineddelegation": True},
                              "Sessions": {"Results": [{"UserSID": "S-1-5-21-9-500"}]},
                              "LocalAdmins": {"Results": [{"ObjectIdentifier": "S-1-5-21-9-1105"}]}}],
               "groups": [{"ObjectIdentifier": "S-1-5-21-9-512", "Properties": {"name": "DOMAIN ADMINS@CORP.LOCAL"},
                           "Members": [{"ObjectIdentifier": "S-1-5-21-9-500"}]}],
               "domains": [{"ObjectIdentifier": "S-1-5-21-9", "Properties": {"name": "CORP.LOCAL"},
                            "Aces": [{"PrincipalSID": "S-1-5-21-9-1106", "RightName": "GetChanges", "IsInherited": False},
                                     {"PrincipalSID": "S-1-5-21-9-1106", "RightName": "GetChangesAll", "IsInherited": False},
                                     {"PrincipalSID": "S-1-5-21-9-1105", "RightName": "GetChanges", "IsInherited": False}]}]}
        result, ms = timed_extract(json.dumps(doc, indent=2), "corp_sharphound.json")
        self.assert_invariants(result, 200, ms)
        dcsync = [f for f in result["findings"] if f["rule_id"] == "AD-DCSYNC"]
        self.assertEqual([f["asset"] for f in dcsync], ["BOB@CORP.LOCAL"])  # ALICE has GetChanges only
        rules = {f["rule_id"] for f in result["findings"]}
        self.assertTrue({"AD-SESSION-T0", "AD-DELEG-UNCON", "AD-KERBEROAST", "AD-ASREP", "AD-DESC-SECRET"} <= rules)
        self.assertNotIn("Summer2026", json.dumps(result))

    def test_enum_findings(self):
        result, ms = timed_extract(text("lab/ad-lab-dataset/enum4linux_lab.txt"), "enum4linux_lab.txt")
        self.assert_invariants(result, 200, ms)
        rules = {f["rule_id"] for f in result["findings"]}
        self.assertTrue({"ENUM-DESC-SECRET", "ENUM-LOCKOUT", "ENUM-ASREP", "ENUM-KERBEROAST", "ENUM-SHARE-WRITE"} <= rules)
        self.assertNotIn("TempPass2026", json.dumps(result))


class MobileQuality(unittest.TestCase, CommonInvariants):
    @classmethod
    def setUpClass(cls):
        base = ROOT / "evidence/week3/diva-src"
        cls.files = {p.relative_to(base).as_posix(): p.read_text(encoding="utf-8", errors="replace")
                     for p in base.rglob("*") if p.is_file() and (p.suffix in (".java", ".kt") or p.name == "AndroidManifest.xml")}

    def test_diva_full_tree(self):
        result, ms = timed_extract("\n".join(self.files.values()), "diva-src", "mobile", self.files)
        self.assert_invariants(result, 200, ms)
        self.assertGreater(result["facts"]["skipped_library_files"], 100)
        self.assertFalse(any("android/support" in e["file"] for f in result["findings"] for e in f["evidence"]))
        rules = [f["rule_id"] for f in result["findings"]]
        for rule in ("MOB-DEBUGGABLE", "MOB-BACKUP", "MOB-EXPORTED-PROVIDER", "MOB-LOG-SENSITIVE", "MOB-SQLI",
                     "MOB-PREFS-PLAINTEXT", "MOB-SQLITE-PLAINTEXT", "MOB-FILE-PLAINTEXT", "MOB-EXTERNAL-STORAGE",
                     "MOB-WEBVIEW-UNTRUSTED", "MOB-HARDCODED-SECRET", "MOB-MINSDK"):
            self.assertIn(rule, rules)
        self.assertFalse(any("MainActivity" in f["title"] for f in result["findings"]), "launcher is exported by design")
        dumped = json.dumps(result)
        for secret in ("vendorsecretkey", "123secretapikey123", "secrettveeterapikey"):
            self.assertNotIn(secret, dumped)
        provider = next(f for f in result["findings"] if f["rule_id"] == "MOB-EXPORTED-PROVIDER")
        self.assertEqual(provider["severity"], "High")
        intent = [f for f in result["findings"] if f["rule_id"] == "MOB-EXPORTED-COMPONENT"]
        self.assertTrue(intent and all(f["confidence"] == "Review Candidate" for f in intent))

    def test_manifest_with_dtd_is_rejected(self):
        evil = '<?xml version="1.0"?><!DOCTYPE m [<!ENTITY x SYSTEM "file:///etc/passwd">]><manifest>&x;</manifest>'
        result = extract(evil, "AndroidManifest.xml", "mobile", {"AndroidManifest.xml": evil})
        self.assertIsNone(result["facts"]["manifest"])
        self.assertTrue(any("rejected" in w for w in result["warnings"]))

    def test_kotlin_and_crypto_rules(self):
        kt = '''package com.example.app
import javax.crypto.Cipher
class Vault {
    val apiKey = "AKIAABCDEFGHIJKLMNOP"
    fun enc() { val c = Cipher.getInstance("AES/ECB/PKCS5Padding") }
    fun h() = java.security.MessageDigest.getInstance("MD5")
}'''
        result, ms = timed_extract(kt, "Vault.kt", "mobile", {"com/example/app/Vault.kt": kt})
        self.assert_invariants(result, 200, ms)
        rules = {f["rule_id"] for f in result["findings"]}
        self.assertTrue({"MOB-HARDCODED-SECRET", "MOB-WEAK-CIPHER", "MOB-WEAK-HASH"} <= rules)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", json.dumps(result))


class HttpQuality(unittest.TestCase, CommonInvariants):
    def test_each_challenge_detects_its_vulnerability_with_line_citations(self):
        for rel, (rule, severity, confidence, req_line, resp_line) in HTTP_EXPECT.items():
            with self.subTest(sample=rel):
                result, ms = timed_extract(text(f"lab/challenge-samples/{rel}"), Path(rel).name)
                self.assert_invariants(result, 200, ms)
                f = next((x for x in result["findings"] if x["rule_id"] == rule), None)
                self.assertIsNotNone(f, f"{rule} missing; got {[x['rule_id'] for x in result['findings']]}")
                self.assertEqual((f["severity"], f["confidence"]), (severity, confidence))
                lines = [e["line"] for e in f["evidence"]]
                self.assertIn(req_line, lines)
                self.assertIn(resp_line, lines)
                header_findings = [x for x in result["findings"] if x["rule_id"] == "HTTP-HEADERS"]
                self.assertLessEqual(len(header_findings), 1, "missing headers are aggregated")

    def test_no_xss_for_encoded_or_markup_free_reflection(self):
        enc = ("GET /?q=%3Cb%3E HTTP/1.1\r\nHost: t.local\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
               "<p>&lt;b&gt;</p>\r\n")
        result = extract(enc, "enc.http")
        self.assertFalse(any(f["rule_id"] == "HTTP-XSS" for f in result["findings"]))
        self.assertTrue(result["facts"]["transactions"][0]["reflections"][0]["encoded"])
        sqli = extract(text("lab/challenge-samples/dvwa/dvwa-01-sqli-union.http"), "a.http")
        self.assertFalse(any(f["rule_id"] == "HTTP-XSS" for f in sqli["findings"]))

    def test_multiple_transactions_crlf_and_cookie_flags(self):
        cap = ("POST /login HTTP/1.1\r\nHost: shop.local\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
               "user=a&pass=b\r\n\r\nHTTP/1.1 302 Found\r\nSet-Cookie: sessionid=abc123secret; Path=/\r\n"
               "Location: /home\r\n\r\n"
               "GET /home HTTP/1.1\r\nHost: shop.local\r\nCookie: sessionid=abc123secret\r\n\r\n"
               "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>hi</html>\r\n")
        result = extract(cap, "multi.http")
        self.assertEqual(len(result["facts"]["transactions"]), 2)
        self.assertEqual([t["status"] for t in result["facts"]["transactions"]], [302, 200])
        cookie = next(f for f in result["findings"] if f["rule_id"] == "HTTP-COOKIE")
        self.assertIn("httponly", cookie["title"])
        self.assertNotIn("abc123secret", json.dumps(result["findings"]))
        self.assertFalse(any("HSTS" in f["title"] for f in result["findings"]), "HSTS only applies to HTTPS")


class GroundingGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.extracted = extract(text("lab/challenge-samples/dvwa/dvwa-04-cmdi-ping.http"), "dvwa-04-cmdi-ping.http")
        cls.finding = next(f for f in cls.extracted["findings"] if f["rule_id"] == "HTTP-CMDI")

    def check(self, **proposal):
        return validate_finding_enrichment(self.extracted, dict(self.finding), proposal)

    def test_accepts_grounded_specific_text(self):
        ok, notes = self.check(impact="Commands run as www-data on 127.0.0.1, exposing application secrets and "
                                      "enabling lateral movement from the web tier.",
                               remediation="Replace shell_exec with an argument array and validate the ip parameter "
                                           "against an IPv4 regex before calling ping (see line 6).")
        self.assertEqual(set(ok), {"impact", "remediation"}, notes)

    def test_rejects_fabrications_and_claims(self):
        cases = {
            "host": "Attackers can then pivot to 192.168.50.10 using the same injection technique on the server.",
            "port": "The injection also exposes an administrative service on port 8443 of the same web server.",
            "cve": "This is the same flaw as CVE-2014-6271 (Shellshock) which affects the server's bash binary.",
            "line": "The vulnerable call is on line 42 of the handler and processes the ip parameter unsafely.",
            "file": "The vulnerable code lives in exec_handler.php which passes input straight to shell_exec().",
            "account": "Compromise leads to takeover of admin@LAB.LOCAL and other privileged directory accounts.",
            "claim": "We successfully exploited the host and dumped the database credentials during testing today.",
        }
        for label, sentence in cases.items():
            with self.subTest(case=label):
                ok, notes = self.check(impact=sentence)
                self.assertNotIn("impact", ok)
                self.assertTrue(notes)
        ok, notes = self.check(impact="High")
        self.assertEqual(ok, {})

    def test_cwe_is_kept_and_new_categories_appended(self):
        finding = dict(self.finding, cwe_or_owasp="CWE-78")
        ok, notes = validate_finding_enrichment(self.extracted, finding, {"cwe_owasp": "CWE-77, OWASP A03:2021"})
        self.assertEqual(ok["cwe_or_owasp"], "CWE-78 / A03:2021")
        self.assertTrue(any("differs" in n for n in notes))


if __name__ == "__main__":
    unittest.main(verbosity=2)
