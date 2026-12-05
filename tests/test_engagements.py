#!/usr/bin/env python3
"""SQLite engagement flow through the FastAPI app (temporary DB, no network, mocked model).

The live PDF/DOCX export test runs the real build_vapt_report.py (Playwright Chromium +
python-docx) and is skipped only when Chromium is not installed.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["VAPT_STUDIO_SESSION_TOKEN"] = "unit-test-token"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app, ENGAGEMENT_REPORTS_DIR  # noqa: E402
from app import db as store  # noqa: E402

HEADERS = {"Origin": "http://127.0.0.1:8000", "X-VAPT-Session": "unit-test-token"}


def sample(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def parse_sse(text: str) -> list[tuple[str, dict]]:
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


def chromium_available() -> bool:
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch().close()
        return True
    except Exception:
        return False


class EngagementFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="aegis-db-")
        store.configure(Path(cls.tmp) / "test.db")
        cls.client = TestClient(app, base_url="http://127.0.0.1:8000")

    @classmethod
    def tearDownClass(cls):
        store.configure(None)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ------------------------------------------------------------------ helpers
    def new_engagement(self, name="Lab engagement") -> int:
        r = self.client.post("/api/engagements", json={"name": name, "client_or_lab": "DEPI isolated lab",
                                                       "notes": "unit test"}, headers=HEADERS)
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["id"]

    def analyze(self, eid: int, path: str, **extra):
        body = {"raw_text": sample(path), "filename": Path(path).name, **extra}
        return self.client.post(f"/api/engagements/{eid}/analyze", json=body, headers=HEADERS)

    # ------------------------------------------------------------------ CRUD
    def test_crud_and_validation(self):
        eid = self.new_engagement("CRUD")
        self.assertTrue(any(e["id"] == eid for e in self.client.get("/api/engagements").json()["engagements"]))
        detail = self.client.get(f"/api/engagements/{eid}").json()
        self.assertEqual(detail["client_or_lab"], "DEPI isolated lab")
        self.assertEqual(detail["findings"], [])
        self.assertEqual(self.client.post("/api/engagements", json={"name": "  "}, headers=HEADERS).status_code, 400)
        self.assertEqual(self.client.post("/api/engagements", json={"name": "x"}).status_code, 403)  # no session token
        self.assertEqual(self.client.delete(f"/api/engagements/{eid}", headers=HEADERS).status_code, 200)
        self.assertEqual(self.client.get(f"/api/engagements/{eid}").status_code, 404)

    # ------------------------------------------------------------------ Stage 1 persistence
    def test_stage1_persists_grounded_findings_fast_and_dedupes(self):
        eid = self.new_engagement("Stage1")
        r = self.analyze(eid, "lab/challenge-samples/dvwa/dvwa-01-sqli-union.http")
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertLess(body["stage1_ms"], 200)
        self.assertFalse(body["duplicate"])
        sqli = next(f for f in body["findings"] if f["rule_id"] == "HTTP-SQLI")
        self.assertEqual(sqli["review_status"], "Pending")
        self.assertEqual(sqli["source_type"], "Deterministic")
        self.assertEqual(sqli["evidence_line_start"], 1)
        self.assertEqual(sqli["cvss_score"], 8.8)
        self.assertIn("CWE-89", sqli["cwe_owasp"])
        self.assertTrue(sqli["evidence"])
        again = self.analyze(eid, "lab/challenge-samples/dvwa/dvwa-01-sqli-union.http").json()
        self.assertTrue(again["duplicate"])
        self.assertEqual(again["artifact"]["id"], body["artifact"]["id"])
        detail = self.client.get(f"/api/engagements/{eid}").json()
        self.assertEqual(detail["counts"]["artifacts"], 1)
        self.assertEqual(len(detail["findings"]), len(body["findings"]))

    def test_directory_sample_and_all_tracks(self):
        eid = self.new_engagement("All tracks")
        for sample_id in ("lab-nmap", "lab-bh", "lab-enum", "dvwa-04", "lab-diva-source"):
            r = self.client.post(f"/api/engagements/{eid}/analyze", json={"sample_id": sample_id}, headers=HEADERS)
            self.assertEqual(r.status_code, 200, f"{sample_id}: {r.text[:300]}")
            self.assertTrue(r.json()["findings"], sample_id)
        types = {a["artifact_type"] for a in self.client.get(f"/api/engagements/{eid}").json()["artifacts"]}
        self.assertEqual(types, {"nmap", "bloodhound", "enum", "http", "mobile"})

    # ------------------------------------------------------------------ review workflow
    def test_patch_review_and_cvss_recompute(self):
        eid = self.new_engagement("Review")
        findings = self.analyze(eid, "lab/challenge-samples/portswigger/ps-04-idor-account-export.http").json()["findings"]
        fid = findings[0]["id"]
        r = self.client.patch(f"/api/findings/{fid}", json={
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "review_status": "Verified",
            "analyst_notes": "Confirmed with a second test account."}, headers=HEADERS)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((r.json()["cvss_score"], r.json()["severity"], r.json()["review_status"]), (8.1, "High", "Verified"))
        explicit = self.client.patch(f"/api/findings/{fid}", json={"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
                                                                    "severity": "Medium"}, headers=HEADERS).json()
        self.assertEqual((explicit["cvss_score"], explicit["severity"]), (6.5, "Medium"))
        for bad in ({"cvss_vector": "CVSS:3.1/AV:X"}, {"review_status": "Done"}, {"severity": "Severe"},
                    {"evidence_json": "[]"}, {"title": ""}):
            with self.subTest(bad=bad):
                self.assertEqual(self.client.patch(f"/api/findings/{fid}", json=bad, headers=HEADERS).status_code, 400)
        self.assertEqual(self.client.patch("/api/findings/999999", json={"review_status": "Verified"}, headers=HEADERS).status_code, 404)
        # Re-analysis keeps analyst decisions.
        self.client.post(f"/api/engagements/{eid}/analyze", json={"raw_text": sample("lab/challenge-samples/portswigger/ps-04-idor-account-export.http"),
                                                               "filename": "ps-04-idor-account-export.http"}, headers=HEADERS)
        self.assertEqual(store.get_finding(fid)["review_status"], "Verified")

    # ------------------------------------------------------------------ Stage 2 over SSE
    def test_stage2_sse_persists_only_guard_validated_enrichment(self):
        eid = self.new_engagement("Stage2")
        good = json.dumps({"impact": "Any authenticated user can run operating-system commands as www-data, read "
                                     "application secrets and pivot inside the lab network.",
                           "remediation": "Call ping through subprocess with an argument list (no shell) and validate "
                                          "the ip parameter with the ipaddress module before use.",
                           "cwe_owasp": "CWE-78, OWASP A03:2021 Injection"})
        bad = json.dumps({"impact": "The attacker can also reach 10.9.9.9 on port 4444 and CVE-2021-44228 applies here.",
                          "remediation": "We successfully exploited the host and dumped credentials from it already.",
                          "cwe_owasp": "CWE-20"})
        replies = iter([good, bad])

        def fake_stream(model, prompt, system, **kw):
            text = next(replies, "{not json")
            yield {"token": text[:5]}
            yield {"done": True, "response": text, "eval_tok_s": 40.0, "first_token_s": 0.1}

        with patch("analysis_pipeline.stream_ollama", fake_stream):
            r = self.client.post(f"/api/engagements/{eid}/analyze?stream=true",
                                 json={"raw_text": sample("lab/challenge-samples/dvwa/dvwa-04-cmdi-ping.http"),
                                       "filename": "dvwa-04-cmdi-ping.http"}, headers=HEADERS)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.headers["content-type"].startswith("text/event-stream"))
        events = parse_sse(r.text)
        names = [e for e, _ in events]
        self.assertEqual(names[0], "stage1")
        self.assertIn("stage2_start", names)
        self.assertEqual(names[-1], "done")
        results = [d for e, d in events if e == "result"]
        self.assertEqual(len(results), 2)
        # OWASP A03:2021 was already in the deterministic mapping, so only prose is accepted.
        self.assertEqual(results[0]["accepted_fields"], ["impact", "remediation"])
        self.assertEqual(results[0]["finding"]["source_type"], "AI-Enriched")
        self.assertEqual(results[0]["finding"]["cwe_owasp"], "CWE-78 / OWASP A03:2021")
        self.assertEqual(results[1]["accepted_fields"], [])
        joined = " ".join(results[1]["rejections"])
        self.assertIn("unobserved", joined)
        findings = self.client.get(f"/api/engagements/{eid}").json()["findings"]
        dumped = json.dumps(findings)
        for forbidden in ("10.9.9.9", "CVE-2021-44228", "successfully exploited"):
            self.assertNotIn(forbidden, dumped)
        self.assertEqual(sum(f["source_type"] == "AI-Enriched" for f in findings), 1)

    def test_stage2_timeout_and_malformed_json_degrade_gracefully(self):
        eid = self.new_engagement("Degrade")

        def slow(*a, **k):
            raise TimeoutError("Local model exceeded the 75s generation budget")
            yield  # pragma: no cover

        body = {"raw_text": sample("lab/challenge-samples/portswigger/ps-03-ssti-greeting.http"),
                "filename": "ps-03-ssti-greeting.http", "stream": True}
        with patch("analysis_pipeline.stream_ollama", slow):
            events = parse_sse(self.client.post(f"/api/engagements/{eid}/analyze", json=body, headers=HEADERS).text)
        self.assertTrue(any(e == "error" and "budget" in d["reason"] for e, d in events))
        self.assertEqual(events[-1][1]["failed"], len([e for e, _ in events if e == "error"]))
        artifact_id = events[0][1]["artifact"]["id"]

        def garbage(*a, **k):
            yield {"done": True, "response": "```json\n{impact: oops\n```"}
        with patch("analysis_pipeline.stream_ollama", garbage):
            events = parse_sse(self.client.post(f"/api/artifacts/{artifact_id}/enrich", headers=HEADERS).text)
        results = [d for e, d in events if e == "result"]
        self.assertTrue(results and all("invalid JSON" in " ".join(d["rejections"]) for d in results))
        findings = self.client.get(f"/api/engagements/{eid}").json()["findings"]
        self.assertTrue(all(f["source_type"] == "Deterministic" for f in findings))

    # ------------------------------------------------------------------ AD graph scoping
    def test_ad_graph_is_scoped_to_engagement(self):
        empty = self.new_engagement("No AD")
        self.assertEqual(self.client.get(f"/api/engagements/{empty}/ad-graph").json()["graphs"], [])
        eid = self.new_engagement("AD")
        self.analyze(eid, "lab/ad-lab-dataset/bloodhound_lab.json")
        graph = self.client.get(f"/api/engagements/{eid}/ad-graph").json()["graphs"][0]
        self.assertEqual((len(graph["nodes"]), len(graph["edges"])), (11, 8))
        self.assertTrue(next(n for n in graph["nodes"] if n["id"] == "DOMAIN ADMINS@LAB.LOCAL")["tier0"])
        path = next(p for p in graph["paths"] if p["principal"] == "m.ali@LAB.LOCAL")
        self.assertEqual([h["id"] for h in path["hops"]], ["E01", "E02", "E03"])
        self.assertEqual(len(path["justification"]), 3)

    # ------------------------------------------------------------------ export
    def test_export_requires_verified_and_uses_only_verified(self):
        eid = self.new_engagement("Export gate")
        findings = self.analyze(eid, "lab/challenge-samples/dvwa/dvwa-06-csrf-password.http").json()["findings"]
        self.assertEqual(self.client.post(f"/api/engagements/{eid}/export", json={}, headers=HEADERS).status_code, 400)
        keep, drop = findings[0], findings[1]
        self.client.patch(f"/api/findings/{keep['id']}", json={"review_status": "Verified"}, headers=HEADERS)
        self.client.patch(f"/api/findings/{drop['id']}", json={"review_status": "Hallucination"}, headers=HEADERS)
        seen = {}

        def fake_run(cmd, **kw):  # the data file is removed after the build, so read it during the call
            seen["cmd"] = cmd
            seen["data"] = json.loads(Path(cmd[2]).read_text(encoding="utf-8"))

        with patch("app.main.subprocess.run", side_effect=fake_run):
            r = self.client.post(f"/api/engagements/{eid}/export", json={"analyst": "Unit Tester"}, headers=HEADERS)
        self.assertEqual(r.status_code, 200, r.text)
        cmd, data = seen["cmd"], seen["data"]
        self.assertEqual(data["analyst"], "Unit Tester")
        self.assertEqual([f["id"] for f in data["verified"]], [keep["id"]])
        self.assertTrue(str(ENGAGEMENT_REPORTS_DIR) in cmd[cmd.index("--pdf") + 1])
        md = Path(cmd[cmd.index("--md") + 1]).read_text(encoding="utf-8")
        self.assertIn(keep["title"].split("'")[0][:30], md)
        self.assertNotIn(drop["title"], md)
        self.assertIn("AEG-001", md)
        self.assertIn("Rejected as hallucination | 1", md)
        shutil.rmtree(ENGAGEMENT_REPORTS_DIR / str(eid), ignore_errors=True)

    @unittest.skipUnless(chromium_available(), "Playwright Chromium not installed")
    def test_live_pdf_and_docx_export_from_verified_findings(self):
        eid = self.new_engagement("Live export <script>")
        body = self.analyze(eid, "lab/challenge-samples/portswigger/ps-03-ssti-greeting.http").json()
        ssti = next(f for f in body["findings"] if f["rule_id"] == "HTTP-SSTI")
        self.client.patch(f"/api/findings/{ssti['id']}", json={"review_status": "Verified",
                                                                 "analyst_notes": "Reproduced in lab"}, headers=HEADERS)
        t0 = time.perf_counter()
        r = self.client.post(f"/api/engagements/{eid}/export", json={"analyst": "QA Analyst"}, headers=HEADERS)
        self.assertEqual(r.status_code, 200, r.text)
        files = {f["name"].rsplit(".", 1)[1]: f for f in r.json()["files"]}
        self.assertEqual(set(files), {"pdf", "docx", "md"})
        pdf = self.client.get(files["pdf"]["url"])
        self.assertEqual(pdf.status_code, 200)
        self.assertTrue(pdf.content.startswith(b"%PDF"))
        self.assertGreater(len(pdf.content), 20000)
        docx_bytes = self.client.get(files["docx"]["url"]).content
        with zipfile.ZipFile(io.BytesIO(docx_bytes)) as z:
            document = z.read("word/document.xml").decode("utf-8")
        self.assertIn("Server-side template injection", document)
        self.assertIn("QA Analyst", document)
        for probe in ("..%2F..%2Fapp.py", "..%5C..%5Capp.py", "AEG-0001-report-20260101-000000.exe"):
            self.assertIn(self.client.get(f"/api/engagements/{eid}/exports/{probe}").status_code, (400, 404))
        print(f"\n    live export built in {time.perf_counter() - t0:.1f}s "
              f"(pdf {files['pdf']['bytes']:,} B, docx {files['docx']['bytes']:,} B)")
        shutil.rmtree(ENGAGEMENT_REPORTS_DIR / str(eid), ignore_errors=True)

    def test_cascade_delete_removes_artifacts_and_findings(self):
        eid = self.new_engagement("Cascade")
        self.analyze(eid, "lab/ad-lab-dataset/enum4linux_lab.txt")
        self.client.delete(f"/api/engagements/{eid}", headers=HEADERS)
        with store.connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM artifacts WHERE engagement_id=?", (eid,)).fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM findings WHERE engagement_id=?", (eid,)).fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
