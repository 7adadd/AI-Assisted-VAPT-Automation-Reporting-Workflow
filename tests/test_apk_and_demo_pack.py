#!/usr/bin/env python3
"""Compiled-APK review (pure-Python AXML + DEX reader) and the instructor demo pack answer key."""
from __future__ import annotations

import io
import os
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "ingest"))
os.environ.setdefault("VAPT_STUDIO_SESSION_TOKEN", "unit-test-token")

from analysis_pipeline import extract  # noqa: E402
from apk_static import apk_to_files, decode_axml  # noqa: E402

PACK = ROOT / "demo-pack"
DIVA = ROOT / "lab" / "mobile" / "diva-beta.apk"
HEADERS = {"Origin": "http://127.0.0.1:8000", "X-VAPT-Session": "unit-test-token"}

SHOPLITE_RULES = {
    "MOB-DEBUGGABLE", "MOB-BACKUP", "MOB-CLEARTEXT", "MOB-EXPORTED-PROVIDER", "MOB-EXPORTED-COMPONENT",
    "MOB-SQLI", "MOB-SQLITE-PLAINTEXT", "MOB-PREFS-PLAINTEXT", "MOB-LOG-SENSITIVE", "MOB-LOG-DEBUG",
    "MOB-WEAK-CIPHER", "MOB-WEAK-HASH", "MOB-WEBVIEW-UNTRUSTED", "MOB-HARDCODED-SECRET", "MOB-EXTERNAL-STORAGE",
    "MOB-HTTP-URL", "MOB-INTENT-AUTHZ",
}
DIVA_RULES = {
    "MOB-DEBUGGABLE", "MOB-BACKUP", "MOB-EXPORTED-PROVIDER", "MOB-EXPORTED-COMPONENT", "MOB-HARDCODED-SECRET",
    "MOB-PREFS-PLAINTEXT", "MOB-SQLITE-PLAINTEXT", "MOB-FILE-PLAINTEXT", "MOB-EXTERNAL-STORAGE", "MOB-LOG-SENSITIVE",
    "MOB-SQLI", "MOB-WEBVIEW-UNTRUSTED", "MOB-INTENT-AUTHZ", "MOB-MINSDK",
}


def review_apk(path: Path) -> dict:
    files, facts = apk_to_files(path.read_bytes(), path.name)
    t0 = time.perf_counter()
    result = extract("\n".join(files.values()), path.name, "mobile", files=files)
    result["elapsed_ms"] = (time.perf_counter() - t0) * 1000
    result["apk_facts"] = facts
    result["files"] = files
    return result


def grounded(result: dict) -> None:
    for f in result["findings"]:
        for e in f["evidence"]:
            lines = result["files"][e["file"]].splitlines()
            assert 1 <= e["line"] <= len(lines), (f["title"], e)
            assert e["snippet"] in lines[e["line"] - 1] or "[REDACTED" in e["snippet"], (f["title"], e)


class ApkReader(unittest.TestCase):
    def test_axml_roundtrip_has_security_attributes(self):
        manifest = zipfile.ZipFile(DIVA).read("AndroidManifest.xml")
        xml = decode_axml(manifest)
        self.assertIn('package="jakhar.aseem.diva"', xml)
        self.assertIn('android:debuggable="true"', xml)
        self.assertIn('android:allowBackup="true"', xml)
        self.assertIn('android:minSdkVersion="15"', xml)

    def test_rejects_non_apk(self):
        with self.assertRaises(ValueError):
            apk_to_files(b"not a zip", "x.apk")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("README.txt", "hello")
        with self.assertRaises(ValueError):
            apk_to_files(buf.getvalue(), "empty.apk")

    def test_library_code_is_skipped(self):
        files, facts = apk_to_files(DIVA.read_bytes(), DIVA.name)
        self.assertGreater(facts["classes_skipped_library"], 1000)
        self.assertTrue(all(p.startswith("dex/jakhar/") for p in files if p.startswith("dex/")))
        self.assertEqual(facts["native_libraries"], ["libdivajni.so"])


class ApkFindings(unittest.TestCase):
    def test_diva_known_vulnerabilities(self):
        r = review_apk(DIVA)
        rules = {f["rule_id"] for f in r["findings"]}
        self.assertTrue(DIVA_RULES <= rules, DIVA_RULES - rules)
        self.assertLess(r["elapsed_ms"], 500)
        grounded(r)
        secrets = [f for f in r["findings"] if f["rule_id"] == "MOB-HARDCODED-SECRET"]
        self.assertTrue(all("vendorsecretkey" not in e["snippet"] for f in secrets for e in f["evidence"]))

    def test_shoplite_answer_key(self):
        r = review_apk(PACK / "apks" / "ShopLite-insecure.apk")
        rules = {f["rule_id"] for f in r["findings"]}
        self.assertEqual(rules, SHOPLITE_RULES)
        self.assertEqual(len(r["findings"]), 19)
        grounded(r)
        sqli = next(f for f in r["findings"] if f["rule_id"] == "MOB-SQLI")
        self.assertIn("SearchActivity", sqli["evidence"][0]["file"])
        self.assertIn("rawQuery", sqli["evidence"][0]["snippet"])

    def test_hardened_apk_is_clean(self):
        r = review_apk(PACK / "apks" / "NotesSecure-hardened.apk")
        self.assertEqual(r["findings"], [], [f["title"] for f in r["findings"]])


class DemoPackAnswerKey(unittest.TestCase):
    def run_file(self, rel: str) -> dict:
        path = PACK / rel
        return extract(path.read_text(encoding="utf-8"), path.name)

    def test_network(self):
        r = self.run_file("network/acme-dmz-scan.xml")
        titles = " | ".join(f["title"] for f in r["findings"])
        self.assertEqual(len(r["findings"]), 16, titles)
        for needle in ("vsFTPd 2.3.4", "Unauthenticated redis", "SMB signing", "SMBv1", "Anonymous FTP", "TLSv1.0"):
            self.assertIn(needle, titles)
        self.assertFalse(any(f["severity"] in ("High", "Critical") and ":443/tcp" in f["title"] and "Outdated" not in f["title"]
                             for f in r["findings"]), "port 443 alone must not be High/Critical")
        self.assertEqual(self.run_file("network/hardened-web.nmap")["findings"], [])

    def test_active_directory(self):
        r = self.run_file("active-directory/acme-corp-bloodhound.json")
        rules = [f["rule_id"] for f in r["findings"]]
        titles = " | ".join(f["title"] for f in r["findings"])
        self.assertEqual(len(r["findings"]), 12, titles)
        self.assertIn("svc-adsync@ACME.CORP", titles)       # GetChanges + GetChangesAll => DCSync
        self.assertNotIn("DCSync rights: SUPPORT-TIER1", titles)  # GetChanges alone is not DCSync
        self.assertNotIn("old.admin", titles)                # disabled account is not Kerberoastable
        self.assertNotIn("DC01", titles)                     # DCs are expected to have unconstrained delegation
        self.assertEqual(rules.count("AD-KERBEROAST"), 2)

    def test_web(self):
        expect = {"01-search-reflected-xss.http": "HTTP-XSS", "02-product-sql-error.http": "HTTP-SQLI",
                  "03-api-orders-jwt-none.http": "HTTP-JWT-NONE", "05-fetch-preview-ssrf.http": "HTTP-SSRF"}
        for name, rule in expect.items():
            rules = {f["rule_id"] for f in self.run_file(f"web/{name}")["findings"]}
            self.assertIn(rule, rules, name)
        self.assertEqual(self.run_file("web/06-hardened-response.http")["findings"], [])


class ApkUploadApi(unittest.TestCase):
    def test_upload_apk_to_engagement(self):
        from fastapi.testclient import TestClient
        from app import db as store
        from app.main import app
        tmp = tempfile.mkdtemp(prefix="aegis-apk-")
        store.configure(Path(tmp) / "t.db")
        try:
            c = TestClient(app, base_url="http://127.0.0.1:8000")
            eid = c.post("/api/engagements", json={"name": "apk"}, headers=HEADERS).json()["id"]
            apk = PACK / "apks" / "ShopLite-insecure.apk"
            r = c.post(f"/api/engagements/{eid}/analyze", files={"file": (apk.name, apk.read_bytes())}, headers=HEADERS)
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertEqual(body["artifact_type"], "mobile")
            self.assertEqual(len(body["findings"]), 19)
            f = body["findings"][0]
            ev = f["evidence"][0] if isinstance(f.get("evidence"), list) and f["evidence"] else {"file": f["evidence_file"], "line": f["evidence_line_start"]}
            src = c.post(f"/api/artifacts/{body['artifact']['id']}/source", json={"file": ev["file"], "line": ev["line"]}, headers=HEADERS)
            self.assertEqual(src.status_code, 200, src.text)
            self.assertTrue(any(l["n"] == ev["line"] for l in src.json()["lines"]))
            bad = c.post(f"/api/engagements/{eid}/analyze", files={"file": ("broken.apk", b"PK\x03\x04garbage")}, headers=HEADERS)
            self.assertEqual(bad.status_code, 400)
        finally:
            store.configure(None)


if __name__ == "__main__":
    unittest.main(verbosity=1)
