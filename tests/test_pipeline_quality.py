"""Offline regression checks for artifact extraction and grounded synthesis."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from analysis_pipeline import _facts_prompt, analyze, detect_type, extract  # noqa: E402
from vapt_ai import OPENROUTER_DEMO_MODEL, OPENROUTER_ENDPOINT, call_openrouter  # noqa: E402


class PipelineQualityTests(unittest.TestCase):
    def sample(self, path: str) -> str:
        return (ROOT / path).read_text(encoding="utf-8", errors="replace")

    def test_nmap_xml_and_text_open_ports_agree(self):
        records = []
        for path in ("evidence/week2/nmap-lab.xml", "evidence/week2/nmap-lab.nmap"):
            raw = self.sample(path)
            filename = Path(path).name
            self.assertEqual(detect_type(raw, "pasted.txt"), "nmap")
            result = extract(raw, filename)
            self.assertEqual(result["artifact_type"], "nmap")
            ports = [p for p in result["facts"]["ports_table"] if p["state"] == "open"]
            self.assertEqual({int(p["port"]) for p in ports}, {80, 3306, 8888})
            self.assertTrue(all(p.get("host") or p.get("address") for p in ports))
            records.append(ports)
        self.assertEqual(len(records[0]), len(records[1]))

    def test_ad_fixture_paths_roastable_and_acl(self):
        filename = "bloodhound_lab.json"
        raw = self.sample("lab/ad-lab-dataset/" + filename)
        self.assertEqual(detect_type(raw, "pasted.txt"), "bloodhound")
        data = extract(raw, filename)
        facts = data["facts"]
        self.assertEqual(len(facts["nodes"]), 11)
        self.assertEqual(len(facts["edges"]), 8)
        paths = facts["paths_to_highvalue"]
        self.assertEqual([e["id"] for e in paths["m.ali@LAB.LOCAL"]], ["E01", "E02", "E03"])
        self.assertTrue(any("SPN" in json.dumps(f).upper() or "KERBEROAST" in f["title"].upper() for f in data["findings"]))
        self.assertTrue(any("GenericAll" in json.dumps(f) for f in data["findings"]))

    def test_diva_manifest_and_java(self):
        base = ROOT / "evidence/week3/diva-src"
        manifest = base / "resources/AndroidManifest.xml"
        hardcoded = base / "sources/jakhar/aseem/diva/HardcodeActivity.java"
        logging = base / "sources/jakhar/aseem/diva/LogActivity.java"
        files = {"resources/AndroidManifest.xml": manifest.read_text(encoding="utf-8"),
                 "sources/jakhar/aseem/diva/HardcodeActivity.java": hardcoded.read_text(encoding="utf-8"),
                 "sources/jakhar/aseem/diva/LogActivity.java": logging.read_text(encoding="utf-8")}
        result = extract("\n".join(files.values()), "diva-src.zip", "mobile", files)
        titles = " ".join(f["title"].lower() for f in result["findings"])
        self.assertIn("debug", titles)
        self.assertTrue("secret" in titles or "credential" in titles)
        self.assertIn("log", titles)
        self.assertTrue(result["facts"].get("manifest"))
        for finding in result["findings"]:
            for evidence in finding["evidence"]:
                self.assertIn(evidence["file"], files)
                self.assertGreater(evidence["line"], 0)

    def test_local_http_fixtures_parse_without_network(self):
        paths = sorted((ROOT / "lab/challenge-samples").rglob("*.http"))
        self.assertEqual(len(paths), 12)
        with patch("requests.post", side_effect=AssertionError("network forbidden")):
            for path in paths:
                with self.subTest(path=path.name):
                    data = extract(path.read_text(encoding="utf-8"), path.name)
                    self.assertEqual(data["artifact_type"], "http")
                    self.assertGreaterEqual(len(data["facts"]["transactions"]), 1)
                    self.assertIsInstance(data["facts"]["transactions"][0]["status"], int)
        xss = extract(self.sample("lab/challenge-samples/dvwa/dvwa-02-xss-reflected.http"), "dvwa-02-xss-reflected.http")
        self.assertTrue(any("Reflected" in f["title"] for f in xss["findings"]))
        self.assertFalse(any(f["title"].startswith("Confirmed XSS") for f in xss["findings"]))

    def test_model_cannot_enrich_with_unseen_port(self):
        text = self.sample("evidence/week2/nmap-lab.xml")
        baseline = extract(text, "nmap-lab.xml")
        candidate = baseline["findings"][0]
        fabricated = {"findings": [{"id": candidate["id"], "impact": "Port 9999 allows external access."}]}
        with patch("analysis_pipeline.synthesize_facts", return_value={"model": "mock", "response": json.dumps(fabricated)}):
            result = analyze(text, "nmap-lab.xml")
        self.assertNotIn("9999", json.dumps(result["findings"]))
        self.assertTrue(any("unobserved" in warning for warning in result["warnings"]))

    def test_model_cannot_add_new_port_or_evidence(self):
        text = self.sample("evidence/week2/nmap-lab.xml")
        fabricated = {"findings": [{"id": "invented", "title": "Open 9999/tcp"},
                                    {"id": "invented", "evidence": [{"file": "fake", "line": 9000, "snippet": "fake"}]}]}
        with patch("analysis_pipeline.synthesize_facts", return_value={"model": "mock", "response": json.dumps(fabricated)}):
            result = analyze(text, "nmap-lab.xml")
        self.assertNotIn("9999", json.dumps(result["extracted_facts"]))
        self.assertNotIn("9999", json.dumps(result["findings"]))
        self.assertTrue(any("discarded" in note for note in result["warnings"]))
        self.assertIn("# Nmap evidence assessment", result["markdown"])

    def test_burp_xml_and_cookie_response_only(self):
        import base64
        req = "GET /?q=hello HTTP/1.1\r\nHost: local.test\r\nCookie: session=private\r\n\r\n"
        resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: session=private; Path=/\r\n\r\nhello"
        xml = '<items><item><request base64="true">' + base64.b64encode(req.encode()).decode() + '</request>'
        xml += '<response base64="true">' + base64.b64encode(resp.encode()).decode() + '</response></item></items>'
        result = extract(xml, "burp.xml")
        self.assertEqual(result["artifact_type"], "http")
        self.assertEqual(result["facts"]["transactions"][0]["method"], "GET")
        self.assertTrue(any("Cookie session: missing httponly" in f["title"] for f in result["findings"]))
        self.assertTrue(all(f["grounding_status"] == "Grounded" for f in result["findings"]))
        self.assertNotIn("private", json.dumps(result["facts"]))
        with self.assertRaises(ValueError):
            extract('<!DOCTYPE items [<!ENTITY x "boom">]><items/>', "burp.xml", "http")

    def test_ad_requires_combined_replication_rights(self):
        raw = self.sample("lab/ad-lab-dataset/bloodhound_lab.json")
        source = json.loads(raw)
        source["edges"] = [e for e in source["edges"] if e["id"] != "E06"]
        result = extract(json.dumps(source, indent=2), "single-right.json")
        path = result["facts"]["paths_to_highvalue"].get("j.smith@LAB.LOCAL")
        self.assertIsNone(path)

    def test_bad_input_and_missing_response_do_not_claim_headers(self):
        with self.assertRaises(ValueError):
            extract("<nmaprun><host>", "broken.xml", "nmap")
        request = extract("GET /foo HTTP/1.1\nHost: localhost\n\n", "request.http")
        self.assertTrue(any("No response" in note for note in request["warnings"]))
        self.assertFalse(any("Missing CSP" in f["title"] for f in request["findings"]))

    def test_outbound_facts_are_bounded_and_do_not_contain_raw_cookie(self):
        raw = ("GET /?q=hello HTTP/1.1\nHost: local.test\n"
               "Cookie: session=do-not-export-me\nAuthorization: Bearer do-not-export-me\n\n"
               "HTTP/1.1 200 OK\nSet-Cookie: session=do-not-export-me; Path=/\n\n")
        extracted = extract(raw, "capture.http")
        payload = _facts_prompt(extracted)
        serialized = json.dumps(payload)
        self.assertNotIn("do-not-export-me", serialized)
        self.assertNotIn("Authorization: Bearer", serialized)
        self.assertLessEqual(len(serialized), 18000)
        self.assertEqual(payload["track"], "http")
        self.assertTrue(all({"id", "evidence"} <= set(f) for f in payload["finding_candidates"]))

    def test_demo_adapter_receives_exact_preview_and_rejects_fabrications(self):
        text = self.sample("evidence/week2/nmap-lab.xml")
        baseline = extract(text, "nmap-lab.xml")
        preview = __import__("analysis_pipeline").external_preview(baseline)
        invented = {"findings": [{"id": "made-up", "impact": "Port 9999 compromised."}]}
        with patch("analysis_pipeline.call_openrouter", return_value={"response": json.dumps(invented), "model": "mock"}) as transport, \
             patch("analysis_pipeline.synthesize_facts", side_effect=AssertionError("local model must not run")):
            result = analyze(text, "nmap-lab.xml", provider="openrouter", cloud_consent=True)
        transport.assert_called_once()
        self.assertEqual(transport.call_args.args[1], preview)
        self.assertEqual(result["provider_status"], "rejected-claims")
        self.assertEqual([f["id"] for f in result["findings"]], [f["id"] for f in baseline["findings"]])
        self.assertNotIn("9999", json.dumps(result["findings"]))
        self.assertNotIn("snippet", json.dumps(preview).lower())

    def test_openrouter_transport_fixed_origin_redirect_and_errors_are_mocked(self):
        import os
        import requests
        from unittest.mock import Mock

        facts = {"track": "nmap", "finding_candidates": [], "counts": {"findings": 0, "candidate_count": 0}}
        def response(status, body=None):
            result = Mock(status_code=status, content=json.dumps(body or {}).encode())
            result.json.return_value = body or {}
            if status >= 400:
                result.raise_for_status.side_effect = requests.HTTPError(f"HTTP {status}")
            return result

        with patch.dict(os.environ, {"OPENROUTER_API_KEY": "dummy-nonlive-key"}):
            with patch("vapt_ai.requests.post", return_value=response(200, {
                "choices": [{"message": {"content": '{"findings": []}'}}], "usage": {}})) as send:
                accepted = call_openrouter(OPENROUTER_DEMO_MODEL, facts)
                self.assertEqual(accepted["response"], '{"findings": []}')
                args, kwargs = send.call_args
                self.assertEqual(args[0], OPENROUTER_ENDPOINT)
                self.assertTrue(args[0].startswith("https://"))
                self.assertFalse(kwargs["allow_redirects"])
                self.assertEqual(kwargs["headers"]["Authorization"], "Bearer dummy-nonlive-key")
                self.assertEqual(json.loads(kwargs["json"]["messages"][1]["content"]), facts)
            for status in (301, 302, 307, 308, 401, 429, 500):
                with self.subTest(status=status), patch("vapt_ai.requests.post", return_value=response(status)) as send:
                    with self.assertRaises((ValueError, requests.HTTPError)):
                        call_openrouter(OPENROUTER_DEMO_MODEL, facts)
                    self.assertFalse(send.call_args.kwargs["allow_redirects"])
        with patch.dict(os.environ, {"OPENROUTER_API_KEY": ""}), patch("vapt_ai.requests.post") as send:
            with self.assertRaises(ValueError):
                call_openrouter(OPENROUTER_DEMO_MODEL, facts)
            send.assert_not_called()

    def test_demo_without_consent_does_not_invoke_any_model(self):
        text = self.sample("evidence/week2/nmap-lab.xml")
        with patch("analysis_pipeline.call_openrouter", side_effect=AssertionError("unexpected outbound")) as cloud, \
             patch("analysis_pipeline.synthesize_facts", side_effect=AssertionError("unexpected local model")) as local:
            result = analyze(text, "nmap-lab.xml", provider="openrouter", cloud_consent=False)
        cloud.assert_not_called()
        local.assert_not_called()
        self.assertEqual(result["provider_status"], "deterministic-only")

    def test_model_errors_keep_same_grounded_finding_ids_and_citations(self):
        text = self.sample("evidence/week2/nmap-lab.xml")
        baseline = extract(text, "nmap-lab.xml")
        with patch("analysis_pipeline.synthesize_facts", side_effect=TimeoutError("mock timeout")):
            result = analyze(text, "nmap-lab.xml")
        self.assertEqual({f["id"] for f in result["findings"]}, {f["id"] for f in baseline["findings"]})
        self.assertEqual({f["id"]: f["evidence"] for f in result["findings"]},
                         {f["id"]: f["evidence"] for f in baseline["findings"]})
        self.assertTrue(any("unavailable" in warning.lower() for warning in result["warnings"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
