#!/usr/bin/env python3
"""Offline tests for the Active Mode ingester (nuclei/sqlmap/httpx/ffuf/subfinder)."""
from __future__ import annotations

import json
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from ingest.active_to_context import (  # noqa: E402
    MAX_FINDINGS, analyze_active, detect_active_type)
from ingest.finding_common import cvss31  # noqa: E402

NUCLEI_JSONL = (
    '{"template-id": "CVE-2021-44228", "info": {"name": "Apache Log4j RCE", "severity": "critical", '
    '"description": "JNDI lookup in a logged field allows remote code execution.", '
    '"classification": {"cve-id": ["CVE-2021-44228"], "cwe-id": ["cwe-502"], '
    '"cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, '
    '"type": "http", "host": "https://app.example.com", '
    '"matched-at": "https://app.example.com/login", "matcher-name": "jndi"}\n'
    '{"template-id": "tech-detect", "info": {"name": "Technology Detection", "severity": "info", '
    '"tags": ["tech"]}, "type": "http", "host": "https://app.example.com", '
    '"matched-at": "https://app.example.com/"}\n'
    "{this is not valid json\n"
    '{"template-id": "exposed-admin-panel", "info": {"name": "Admin Panel Exposure", '
    '"severity": "medium", "description": "An administrative interface is reachable without '
    'network restrictions."}, "type": "http", "host": "https://app.example.com", '
    '"matched-at": "https://app.example.com/admin"}\n'
)

HTTPX_JSONL = (
    '{"timestamp": "2026-12-05T10:00:00Z", "port": "443", "url": "https://app.example.com/", '
    '"status_code": 200, "title": "App", "tech": ["nginx", "React"], "webserver": "nginx", '
    '"content_type": "text/html", "content_length": 1234, "host": "app.example.com", '
    '"scheme": "https"}\n'
    '{"url": "https://api.example.com/health", "status_code": 200, "tech": ["FastAPI"], '
    '"webserver": "uvicorn", "host": "api.example.com", "scheme": "https"}\n'
    '{"url": "https://app.example.com/admin", "status_code": 403, "title": "Forbidden", '
    '"webserver": "nginx", "host": "app.example.com"}\n'
    "{broken json line\n"
)

FFUF_JSON = """{
  "commandline": "ffuf -u https://shop.example.com/FUZZ -w words.txt -of json",
  "time": "2026-12-05T10:00:00Z",
  "results": [
    {
      "input": {"FUZZ": "admin"},
      "status": 301,
      "length": 0,
      "words": 1,
      "lines": 0,
      "content-type": "text/html",
      "redirectlocation": "/admin/",
      "url": "https://shop.example.com/admin",
      "duration": 1000000
    },
    {
      "input": {"FUZZ": "backup.zip"},
      "status": 200,
      "length": 2048,
      "words": 300,
      "lines": 40,
      "content-type": "application/zip",
      "url": "https://shop.example.com/backup.zip",
      "duration": 2000000
    }
  ]
}
"""

SUBFINDER_PLAIN = "www.example.com\n\napi.example.com\ndev.example.com\n"

SUBFINDER_JSONL = (
    '{"host": "a.example.com", "input": "example.com", "source": "crtsh"}\n'
    '{"host": "b.example.com", "input": "example.com", "source": "virustotal"}\n'
)

SQLMAP_VULN = """\
[INFO] sqlmap 1.8.2#stable started
[INFO] target URL: https://shop.example.com/product?id=1
[INFO] testing connection to the target URL
[INFO] testing if GET parameter 'id' is dynamic
[INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable (possible DBMS: 'MySQL')
sqlmap identified the following injection point(s) with a total of 42 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1=1
    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Payload: id=1 AND (SELECT 1 FROM (SELECT SLEEP(5))x)
---
back-end DBMS: MySQL
[INFO] fetched data logged to text files
"""

SQLMAP_SAFE = """\
[INFO] sqlmap 1.8.2#stable started
[INFO] testing connection to the target URL
[INFO] testing 'AND boolean-based blind - WHERE or HAVING clause'
[INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable (possible DBMS: 'MySQL')
[INFO] testing for SQL injection on GET parameter 'id'
[INFO] GET parameter 'id' does not appear to be injectable
[CRITICAL] all tested parameters do not appear to be injectable
"""

SQLMAP_EXPLICIT = """\
[INFO] sqlmap 1.8.2#stable started
[INFO] testing connection to the target URL
[INFO] GET parameter 'search' appears to be 'MySQL >= 5.0 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (FLOOR)' injectable
"""


def text_of(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def line_of(raw: str, needle: str) -> int:
    for index, line in enumerate(raw.splitlines(), 1):
        if needle in line:
            return index
    raise AssertionError(f"needle not found: {needle!r}")


class Invariants:
    """Assertions every Active Mode result must satisfy."""

    def assert_grounded(self, raw: str, filename: str, result: dict) -> None:
        self.assertEqual(set(result), {"facts", "warnings", "findings"})
        self.assertIsInstance(result["warnings"], list)
        lines = raw.splitlines()
        json.dumps(result["facts"])  # facts stay JSON-serialisable
        for finding in result["findings"]:
            self.assertIn(finding["severity"], {"Critical", "High", "Medium", "Low", "Info"})
            self.assertEqual(finding["source_type"], "Active")
            self.assertIn(finding["confidence"], ("Confirmed", "Firm", "Review Candidate"))
            self.assertTrue(finding["rule_id"])
            self.assertTrue(finding["cwe_or_owasp"])
            self.assertTrue(finding["impact"])
            self.assertTrue(finding["remediation"])
            self.assertTrue(finding["evidence"], finding["title"])
            if finding["cvss_vector"]:
                score, severity = cvss31(finding["cvss_vector"])
                self.assertEqual((score, severity), (finding["cvss_score"], finding["severity"]))
            for span in finding["evidence"]:
                self.assertEqual(span["file"], filename)
                self.assertGreaterEqual(span["line"], 1)
                self.assertLessEqual(span["line"], len(lines))
                end = span.get("line_end") or span["line"]
                self.assertLessEqual(end, len(lines))
                block = "\n".join(line.rstrip() for line in lines[span["line"] - 1:end])
                self.assertIn(span["snippet"].strip(), block)
                self.assertTrue(span["snippet"].strip())


class DetectionTests(unittest.TestCase):
    def test_nuclei_json_lines(self):
        self.assertEqual(detect_active_type(NUCLEI_JSONL), "nuclei")
        self.assertEqual(detect_active_type(NUCLEI_JSONL, "pasted.txt"), "nuclei")

    def test_httpx_json_lines_is_not_nuclei_or_subfinder(self):
        self.assertEqual(detect_active_type(HTTPX_JSONL), "httpx")
        self.assertEqual(detect_active_type(HTTPX_JSONL, "input.txt"), "httpx")

    def test_ffuf_json_document(self):
        self.assertEqual(detect_active_type(FFUF_JSON), "ffuf")

    def test_subfinder_json_lines_and_plain_hosts(self):
        self.assertEqual(detect_active_type(SUBFINDER_JSONL), "subfinder")
        self.assertEqual(detect_active_type(SUBFINDER_PLAIN), "subfinder")

    def test_sqlmap_log(self):
        for sample in (SQLMAP_VULN, SQLMAP_SAFE, SQLMAP_EXPLICIT):
            self.assertEqual(detect_active_type(sample), "sqlmap")

    def test_bom_and_crlf_are_tolerated(self):
        raw = "\ufeff" + NUCLEI_JSONL.replace("\n", "\r\n")
        self.assertEqual(detect_active_type(raw), "nuclei")
        result = analyze_active(raw, "windows.txt", "nuclei")
        self.assertTrue(result["findings"])

    def test_filename_hint_for_malformed_content(self):
        self.assertEqual(detect_active_type("truncated output that is not json", "acme-nuclei.jsonl"), "nuclei")
        self.assertEqual(detect_active_type("not a host line", "subdomains.txt"), "subfinder")

    def test_unknown_input_returns_none(self):
        self.assertIsNone(detect_active_type("Just a prose paragraph.\nSecond sentence."))
        self.assertIsNone(detect_active_type('{"foo": "bar"}'))
        self.assertIsNone(detect_active_type("   \n\t\n"))


class NucleiTests(unittest.TestCase, Invariants):
    def test_results_severity_and_citations(self):
        result = analyze_active(NUCLEI_JSONL, "nuclei.jsonl")
        self.assert_grounded(NUCLEI_JSONL, "nuclei.jsonl", result)
        self.assertEqual(result["facts"]["scanner"], "nuclei")
        self.assertEqual(result["facts"]["summary"]["results"], 3)

        by_rule = {finding["rule_id"]: finding for finding in result["findings"]}
        log4j = by_rule["NUCLEI-CVE-2021-44228"]
        self.assertEqual(log4j["severity"], "Critical")
        self.assertEqual(log4j["confidence"], "Confirmed")
        self.assertIn("CVE-2021-44228", log4j["cwe_or_owasp"])
        self.assertIn("CWE-502", log4j["cwe_or_owasp"])
        self.assertEqual(log4j["asset"], "https://app.example.com/login")
        self.assertEqual(log4j["evidence"][0]["line"], 1)

        tech = by_rule["NUCLEI-TECH-DETECT"]
        self.assertEqual(tech["severity"], "Info")
        self.assertEqual(tech["cwe_or_owasp"], "Unmapped")
        self.assertEqual(tech["evidence"][0]["line"], 2)

        admin = by_rule["NUCLEI-EXPOSED-ADMIN-PANEL"]
        self.assertEqual(admin["severity"], "Medium")
        self.assertEqual(admin["evidence"][0]["line"], 4)
        self.assertNotIn("CVE-", json.dumps(admin))
        self.assertNotIn("CVE-", json.dumps(tech["title"]))

        self.assertTrue(any("malformed" in warning and "3" in warning for warning in result["warnings"]))

    def test_unknown_severity_and_invalid_cvss_fall_back_safely(self):
        raw = "\n".join([
            json.dumps({"template-id": "nuclei-high", "info": {"name": "High thing", "severity": "high"},
                        "host": "https://h.example.com", "matched-at": "https://h.example.com/1"}),
            json.dumps({"template-id": "nuclei-low", "info": {"name": "Low thing", "severity": "low"},
                        "host": "https://h.example.com", "matched-at": "https://h.example.com/2"}),
            json.dumps({"template-id": "nuclei-weird", "info": {"name": "Weird thing", "severity": "weird"},
                        "host": "https://h.example.com", "matched-at": "https://h.example.com/3"}),
            json.dumps({"template-id": "nuclei-badcvss",
                        "info": {"name": "Bad vector", "severity": "high",
                                 "classification": {"cvss-metrics": "not-a-vector"}},
                        "host": "https://h.example.com", "matched-at": "https://h.example.com/4"}),
        ]) + "\n"
        result = analyze_active(raw, "nuclei.jsonl")
        self.assert_grounded(raw, "nuclei.jsonl", result)
        severities = {finding["rule_id"]: finding["severity"] for finding in result["findings"]}
        self.assertEqual(severities["NUCLEI-NUCLEI-HIGH"], "High")
        self.assertEqual(severities["NUCLEI-NUCLEI-LOW"], "Low")
        self.assertEqual(severities["NUCLEI-NUCLEI-WEIRD"], "Info")
        self.assertEqual(severities["NUCLEI-NUCLEI-BADCVSS"], "High")
        bad = next(f for f in result["findings"] if f["rule_id"] == "NUCLEI-NUCLEI-BADCVSS")
        self.assertIsNone(bad["cvss_vector"])
        self.assertTrue(any("unrecognised severity" in warning for warning in result["warnings"]))

    def test_duplicate_matches_are_deduplicated_but_kept_as_facts(self):
        line = json.dumps({"template-id": "same", "info": {"name": "Same", "severity": "low"},
                           "host": "https://h.example.com", "matched-at": "https://h.example.com/x"})
        raw = line + "\n" + line + "\n"
        result = analyze_active(raw, "nuclei.jsonl")
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["facts"]["summary"]["results"], 2)

    def test_finding_cap_is_bounded(self):
        raw = "\n".join(
            json.dumps({"template-id": f"t{i}", "info": {"name": f"Thing {i}", "severity": "info"},
                        "host": "https://h.example.com", "matched-at": f"https://h.example.com/{i}"})
            for i in range(MAX_FINDINGS + 20)) + "\n"
        result = analyze_active(raw, "nuclei.jsonl")
        self.assertEqual(len(result["findings"]), MAX_FINDINGS)
        self.assertTrue(any("Finding cap" in warning for warning in result["warnings"]))
        self.assert_grounded(raw, "nuclei.jsonl", result)

    def test_malformed_only_and_explicit_type(self):
        result = analyze_active("{oops\n", "manual.log", "nuclei")
        self.assertEqual(result["findings"], [])
        self.assertTrue(any("malformed" in warning for warning in result["warnings"]))


class SqlmapTests(unittest.TestCase, Invariants):
    def test_confirmed_injection(self):
        result = analyze_active(SQLMAP_VULN, "sqlmap.log")
        self.assert_grounded(SQLMAP_VULN, "sqlmap.log", result)
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["rule_id"], "SQLMAP-SQLI")
        self.assertEqual(finding["confidence"], "Confirmed")
        self.assertEqual(finding["severity"], "Critical")
        self.assertIn("CWE-89", finding["cwe_or_owasp"])
        self.assertIn("id", finding["title"])
        lines = [span["line"] for span in finding["evidence"]]
        self.assertIn(line_of(SQLMAP_VULN, "Parameter: id (GET)"), lines)
        self.assertIn(line_of(SQLMAP_VULN, "Type: boolean-based blind"), lines)
        self.assertTrue(any(span["snippet"].strip() == "Parameter: id (GET)" for span in finding["evidence"]))
        self.assertNotIn("dumped", finding["impact"].lower())
        self.assertNotIn("exfiltrated", finding["impact"].lower())
        self.assertEqual(result["facts"]["dbms"], "MySQL")
        self.assertEqual(result["facts"]["target"], "https://shop.example.com/product?id=1")
        self.assertEqual(result["facts"]["summary"]["confirmed"], 1)

    def test_testing_and_negative_messages_are_not_findings(self):
        for sample in (SQLMAP_SAFE,):
            result = analyze_active(sample, "sqlmap.log")
            self.assert_grounded(sample, "sqlmap.log", result)
            self.assertEqual(result["findings"], [])
            self.assertEqual(result["facts"]["vulnerabilities"], [])
            self.assertTrue(any("no explicit injection confirmation" in warning
                                for warning in result["warnings"]))

    def test_heuristic_only_log_has_no_finding(self):
        raw = ("[INFO] testing connection to the target URL\n"
               "[INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable\n"
               "[INFO] testing 'Boolean-based blind - Parameter replace (original value)'\n")
        result = analyze_active(raw, "sqlmap.log")
        self.assertEqual(result["findings"], [])
        self.assert_grounded(raw, "sqlmap.log", result)

    def test_explicit_injectable_sentence(self):
        result = analyze_active(SQLMAP_EXPLICIT, "sqlmap.log")
        self.assert_grounded(SQLMAP_EXPLICIT, "sqlmap.log", result)
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertIn("search", finding["title"])
        self.assertEqual(finding["evidence"][0]["line"],
                         line_of(SQLMAP_EXPLICIT, "appears to be"))
        self.assertEqual(result["facts"]["parameters"], 0)


class HttpxTests(unittest.TestCase, Invariants):
    def test_surface_is_bounded_info_not_vulnerabilities(self):
        result = analyze_active(HTTPX_JSONL, "httpx.jsonl")
        self.assert_grounded(HTTPX_JSONL, "httpx.jsonl", result)
        self.assertEqual(result["facts"]["summary"]["services"], 3)
        self.assertEqual(result["facts"]["summary"]["statuses"], {"200": 2, "403": 1})
        self.assertIn("React", result["facts"]["summary"]["technologies"])
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["severity"], "Info")
        self.assertEqual(finding["confidence"], "Firm")
        self.assertEqual(finding["rule_id"], "ACTIVE-HTTPX-SURFACE")
        self.assertLessEqual(len(finding["evidence"]), 3)
        self.assertTrue(any("malformed" in warning for warning in result["warnings"]))

    def test_no_results_has_no_finding(self):
        raw = '{"url": "https://x.example.com", "status_code": 200}\n'
        result = analyze_active(raw, "httpx.jsonl")
        self.assertEqual(len(result["findings"]), 1)
        empty = analyze_active("", "httpx.jsonl", "httpx")
        self.assertEqual(empty["findings"], [])
        self.assert_grounded(raw, "httpx.jsonl", result)


class FfufTests(unittest.TestCase, Invariants):
    def test_results_and_line_mapping(self):
        result = analyze_active(FFUF_JSON, "ffuf.json")
        self.assert_grounded(FFUF_JSON, "ffuf.json", result)
        self.assertEqual(result["facts"]["scanner"], "ffuf")
        self.assertEqual(result["facts"]["summary"]["results"], 2)
        self.assertEqual(result["facts"]["target"], "https://shop.example.com")
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["severity"], "Info")
        self.assertEqual(finding["confidence"], "Firm")
        lines = FFUF_JSON.splitlines()
        for entry in result["facts"]["results"]:
            self.assertIn(entry["url"], lines[entry["line"] - 1])
        cited = {span["line"] for span in finding["evidence"]}
        self.assertIn(line_of(FFUF_JSON, '"url": "https://shop.example.com/admin"'), cited)

    def test_empty_results_document(self):
        raw = '{"config": {"commandline": "ffuf -u https://x/FUZZ -w w.txt"}, "results": []}\n'
        self.assertEqual(detect_active_type(raw), "ffuf")
        result = analyze_active(raw, "ffuf.json")
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["warnings"])

    def test_malformed_document_does_not_raise(self):
        result = analyze_active("not json at all {", "ffuf.json", "ffuf")
        self.assertEqual(result["findings"], [])
        self.assertTrue(result["warnings"])


class SubfinderTests(unittest.TestCase, Invariants):
    def test_plain_host_lines_cite_exact_lines(self):
        result = analyze_active(SUBFINDER_PLAIN, "subs.txt")
        self.assert_grounded(SUBFINDER_PLAIN, "subs.txt", result)
        self.assertEqual(result["facts"]["summary"]["hosts"], 3)
        self.assertEqual([entry["line"] for entry in result["facts"]["subdomains"]], [1, 3, 4])
        self.assertEqual(len(result["findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["severity"], "Info")
        self.assertEqual(finding["confidence"], "Firm")
        self.assertEqual(len(finding["evidence"]), 3)

    def test_json_lines_with_sources(self):
        result = analyze_active(SUBFINDER_JSONL, "subfinder.jsonl")
        self.assert_grounded(SUBFINDER_JSONL, "subfinder.jsonl", result)
        self.assertEqual(result["facts"]["summary"]["sources"], ["crtsh", "virustotal"])
        self.assertEqual(result["facts"]["subdomains"][0]["host"], "a.example.com")

    def test_invalid_lines_warn_but_do_not_abort(self):
        raw = "www.example.com\nnot a host!!\napi.example.com\n"
        result = analyze_active(raw, "messy.txt", "subfinder")
        self.assert_grounded(raw, "messy.txt", result)
        self.assertEqual(result["facts"]["summary"]["hosts"], 2)
        self.assertTrue(any("malformed" in warning and "2" in warning for warning in result["warnings"]))


class ContractTests(unittest.TestCase, Invariants):
    def test_unknown_type_and_prose_raise(self):
        with self.assertRaises(ValueError):
            analyze_active("prose only", "notes.txt")
        with self.assertRaises(ValueError):
            analyze_active("prose only", "notes.txt", "nessus")

    def test_all_samples_are_fast_and_grounded(self):
        samples = [
            (NUCLEI_JSONL, "nuclei.jsonl"),
            (SQLMAP_VULN, "sqlmap.log"),
            (HTTPX_JSONL, "httpx.jsonl"),
            (FFUF_JSON, "ffuf.json"),
            (SUBFINDER_PLAIN, "subs.txt"),
        ]
        invariants = self
        for raw, filename in samples:
            started = time.perf_counter()
            result = analyze_active(raw, filename)
            elapsed = time.perf_counter() - started
            self.assertLess(elapsed, 1.0, filename)
            invariants.assert_grounded(raw, filename, result)
            self.assertEqual(result["facts"]["scanner"], detect_active_type(raw, filename))


if __name__ == "__main__":
    unittest.main(verbosity=2)
