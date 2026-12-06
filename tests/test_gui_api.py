

#!/usr/bin/env python3
"""Offline FastAPI tests through TestClient; no server/Ollama/network writes."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["VAPT_STUDIO_SESSION_TOKEN"] = "unit-test-token"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402

HEADERS = {"Origin": "http://127.0.0.1:8000", "X-VAPT-Session": "unit-test-token"}


class LocalAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app, base_url="http://127.0.0.1:8000")

    def test_read_only_endpoints(self):
        for path in ("/api/health", "/api/benchmarks", "/api/prompts", "/api/samples", "/api/challenges", "/api/ad-graph", "/api/report/diff"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)
        health = self.client.get("/api/health").json()
        self.assertEqual(health["privacy_mode"], "local-ui-loopback-inference-scope-guarded-active")
        self.assertGreaterEqual(health["stats"]["total_prompts"], 24)
        self.assertEqual(health["stats"]["total_findings"], 9)
        self.assertEqual(health["stats"]["validation"]["total"], 24)
        self.assertEqual(health["stats"]["validation"]["verified"], 13)
        self.assertTrue(any(p["id"] == "PS1" for p in self.client.get("/api/prompts").json()["items"]))
        self.assertEqual(len(self.client.get("/api/challenges").json()["challenges"]), 12)

    def test_mutating_api_requires_session_token_and_origin(self):
        payload = {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
        self.assertEqual(self.client.post("/api/cvss", json=payload).status_code, 403)
        self.assertEqual(self.client.post("/api/cvss", json=payload, headers={**HEADERS, "Origin": "https://evil.example"}).status_code, 403)
        r = self.client.post("/api/cvss", json=payload, headers=HEADERS)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["base_score"], 9.8)

    def test_scope_guards_reject_external_urls_without_fetching(self):
        cases = [
            ("/api/lab/import", {"url": "http://169.254.169.254/latest/meta-data/"}),
            ("/api/lab/inspect", {"url": "https://portswigger.net/web-security/"}),
            ("/api/port-solver/solve", {"url": "https://evil.example/"}),
        ]
        with patch("requests.get", side_effect=AssertionError("must not perform network IO")):
            for path, payload in cases:
                with self.subTest(path=path):
                    r = self.client.post(path, json=payload, headers=HEADERS)
                    self.assertEqual(r.status_code, 403)

    def test_analyzer_input_size_limit(self):
        r = self.client.post("/api/analyze", json={"raw_text": "x" * (2 * 1024 * 1024 + 1)}, headers=HEADERS)
        self.assertEqual(r.status_code, 413)

    def test_export_alias_matches_report_button(self):
        with patch("app.main.subprocess.run") as run:
            r = self.client.post("/api/report/export", json={"target": "report"}, headers=HEADERS)
        self.assertEqual(r.status_code, 200)
        run.assert_called_once()

    def test_offline_routes_reject_before_network_io(self):
        with patch("requests.get", side_effect=AssertionError("network forbidden")):
            for route in ("/api/lab/import", "/api/lab/inspect", "/api/port-solver/solve"):
                with self.subTest(route=route):
                    r = self.client.post(route, json={"url": "https://abc.web-security-academy.net/"}, headers=HEADERS)
                    self.assertEqual(r.status_code, 403, r.text)

    def test_source_zip_guard_and_static_bundle(self):
        import io
        import zipfile
        from app.main import _read_source_zip
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("resources/AndroidManifest.xml", '<manifest package="local.example"/>')
            archive.writestr("sources/App.kt", 'package local.example\nclass App {}')
        files = _read_source_zip(buffer.getvalue())
        self.assertEqual(len(files), 2)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("../escape.java", "class Evil {}")
        with self.assertRaises(ValueError):
            _read_source_zip(buffer.getvalue())

    def test_bundled_android_directory_sample(self):
        with patch("analysis_pipeline.synthesize_facts", return_value={"response": '{"findings": []}', "model": "mock"}):
            r = self.client.post("/api/analyze", json={"sample_id": "lab-diva-source"}, headers=HEADERS)
        self.assertEqual(r.status_code, 200, r.text[:500])
        data = r.json()
        self.assertEqual(data["artifact_type"], "mobile")
        self.assertGreater(data["extracted_facts"]["file_count"], 20)
        self.assertTrue(any("credential" in f["title"].lower() for f in data["findings"]))

    def test_structured_analysis_and_sample_id(self):
        with patch("analysis_pipeline.synthesize_facts", return_value={"response": '{"findings": []}', "model": "mock"}):
            r = self.client.post("/api/analyze", json={"sample_id": "lab-nmap"}, headers=HEADERS)
        self.assertEqual(r.status_code, 200, r.text)
        data = r.json()
        self.assertEqual(data["artifact_type"], "nmap")
        self.assertEqual({int(p["port"]) for p in data["extracted_facts"]["ports_table"]}, {80, 3306, 8888})
        self.assertIsInstance(data["findings"], list)

    def test_local_mode_does_not_call_external_provider_even_with_consent_and_key(self):
        payload = {"sample_id": "lab-nmap", "cloud_consent": True}
        with patch("app.main.APP_MODE", "local"), patch.dict(os.environ, {"OPENROUTER_API_KEY": "unused-test-key"}):
            with patch("requests.get", side_effect=AssertionError("no network in local API test")), \
                 patch("requests.post", side_effect=AssertionError("no network in local API test")):
                health = self.client.get("/api/health")
                analysis = self.client.post("/api/analyze", json=payload, headers=HEADERS)
                comparison = self.client.post("/api/cross-check", json=payload, headers=HEADERS)
        self.assertEqual(health.status_code, 200, health.text)
        self.assertEqual(health.json()["mode"], "local")
        self.assertEqual(analysis.status_code, 403, analysis.text)
        self.assertEqual(comparison.status_code, 403, comparison.text)

    def test_demo_preview_has_no_outbound_effect_and_requires_session(self):
        payload = {"sample_id": "lab-nmap"}
        demo_headers = {"Origin": "http://127.0.0.1:8002", "X-VAPT-Session": "unit-test-token"}
        demo_client = TestClient(app, base_url="http://127.0.0.1:8002")
        with patch("app.main.APP_MODE", "openrouter-demo"), patch("app.main.APP_PORT", "8002"), \
             patch.dict(os.environ, {"OPENROUTER_API_KEY": "unused-test-key"}):
            with patch("requests.get", side_effect=AssertionError("preview must be offline")), \
                 patch("requests.post", side_effect=AssertionError("preview must be offline")):
                self.assertEqual(demo_client.post("/api/analysis-preview", json=payload).status_code, 403)
                response = demo_client.post("/api/analysis-preview", json=payload, headers=demo_headers)
        self.assertEqual(response.status_code, 200, response.text)
        preview = response.json()
        self.assertEqual(preview["mode"], "openrouter-demo")
        self.assertTrue(preview["provider"])
        self.assertTrue(preview["model"])
        self.assertEqual(set(preview["payload"]), {"track", "finding_candidates", "counts"})
        self.assertTrue(preview["disclosure"])
        self.assertNotIn("snippet", str(preview["payload"]).lower())
        serialized = str(preview).lower()
        self.assertNotIn("unused-test-key", serialized)

    def test_demo_preview_ticket_is_bound_and_single_use(self):
        demo_headers = {"Origin": "http://127.0.0.1:8002", "X-VAPT-Session": "unit-test-token"}
        demo_client = TestClient(app, base_url="http://127.0.0.1:8002")
        with patch("app.main.APP_MODE", "openrouter-demo"), patch("app.main.APP_PORT", "8002"), \
             patch.dict(os.environ, {"OPENROUTER_API_KEY": "fake-test-key"}), \
             patch("analysis_pipeline.call_openrouter", return_value={"response": '{"findings": []}', "model": "mock"}) as send:
            preview = demo_client.post("/api/analysis-preview", json={"sample_id": "lab-nmap"}, headers=demo_headers).json()
            ticket = preview["preview_ticket"]
            changed = demo_client.post("/api/analyze", json={"sample_id": "lab-bh", "cloud_consent": True, "preview_ticket": ticket}, headers=demo_headers)
            self.assertEqual(changed.status_code, 409, changed.text)
            self.assertEqual(demo_client.post("/api/analyze", json={"sample_id": "lab-nmap", "cloud_consent": True, "preview_ticket": ticket}, headers=demo_headers).status_code, 409)
            fresh = demo_client.post("/api/analysis-preview", json={"sample_id": "lab-nmap"}, headers=demo_headers).json()["preview_ticket"]
            same_categories_different_artifact = demo_client.post("/api/analyze", json={"raw_text": "GET /different HTTP/1.1\nHost: local.test\n\n", "artifact_type": "http", "cloud_consent": True, "preview_ticket": fresh}, headers=demo_headers)
            self.assertEqual(same_categories_different_artifact.status_code, 409)
            fresh = demo_client.post("/api/analysis-preview", json={"sample_id": "lab-nmap"}, headers=demo_headers).json()["preview_ticket"]
            same_category_raw = (ROOT / "evidence/week2/nmap-lab.xml").read_text(encoding="utf-8").replace('version="2.4.68"', 'version="2.4.69"')
            same_category_change = demo_client.post("/api/analyze", json={"raw_text": same_category_raw, "filename": "nmap-lab.xml", "cloud_consent": True, "preview_ticket": fresh}, headers=demo_headers)
            self.assertEqual(same_category_change.status_code, 409)
            fresh = demo_client.post("/api/analysis-preview", json={"sample_id": "lab-nmap"}, headers=demo_headers).json()["preview_ticket"]
            accepted = demo_client.post("/api/analyze", json={"sample_id": "lab-nmap", "cloud_consent": True, "preview_ticket": fresh}, headers=demo_headers)
            self.assertEqual(accepted.status_code, 200, accepted.text)
            self.assertEqual(demo_client.post("/api/analyze", json={"sample_id": "lab-nmap", "cloud_consent": True, "preview_ticket": fresh}, headers=demo_headers).status_code, 409)
            send.assert_called_once()

    def test_demo_missing_consent_or_key_stays_deterministic(self):
        demo_headers = {"Origin": "http://127.0.0.1:8002", "X-VAPT-Session": "unit-test-token"}
        demo_client = TestClient(app, base_url="http://127.0.0.1:8002")
        with patch("app.main.APP_MODE", "openrouter-demo"), patch("app.main.APP_PORT", "8002"), \
             patch.dict(os.environ, {"OPENROUTER_API_KEY": "unused-test-key"}):
            with patch("requests.get", side_effect=AssertionError("no network without consent")), \
                 patch("requests.post", side_effect=AssertionError("no network without consent")):
                no_consent = demo_client.post("/api/analyze", json={"sample_id": "lab-nmap"}, headers=demo_headers)
        with patch("app.main.APP_MODE", "openrouter-demo"), patch("app.main.APP_PORT", "8002"), \
             patch.dict(os.environ, {"OPENROUTER_API_KEY": ""}):
            with patch("requests.get", side_effect=AssertionError("no network without key")), \
                 patch("requests.post", side_effect=AssertionError("no network without key")):
                ticket = demo_client.post("/api/analysis-preview", json={"sample_id": "lab-nmap"}, headers=demo_headers).json()["preview_ticket"]
                no_key = demo_client.post("/api/analyze", json={"sample_id": "lab-nmap", "cloud_consent": True, "preview_ticket": ticket}, headers=demo_headers)
        for response in (no_consent, no_key):
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(response.json()["artifact_type"], "nmap")
            self.assertTrue(response.json()["findings"])
        self.assertEqual(no_key.json()["provider_status"], "unavailable")
        self.assertTrue(any("key missing" in note.lower() for note in no_key.json()["warnings"]))
if __name__ == "__main__":
    unittest.main(verbosity=2)
