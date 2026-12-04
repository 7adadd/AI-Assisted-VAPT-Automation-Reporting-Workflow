#!/usr/bin/env python3
"""Playwright responsive smoke test; external browser requests are blocked, screenshots opt-in."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "tests" / "screenshots"
BASE = os.environ.get("VAPT_TEST_BASE", "http://127.0.0.1:8000").rstrip("/")
SAVE_SHOTS = os.environ.get("VAPT_TEST_SCREENSHOTS") == "1"


def main() -> int:
    if SAVE_SHOTS:
        ASSETS.mkdir(parents=True, exist_ok=True)
    console_errors, page_errors, external_requests, bad_responses = [], [], [], []
    with sync_playwright() as p:
        browser = p.chromium.launch()
        context = browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce")
        context.route("**/*", lambda route: route.continue_() if route.request.url.startswith(BASE + "/") or
                      route.request.url.startswith("data:") else (external_requests.append(route.request.url), route.abort())[1])
        page = context.new_page()
        page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
        page.on("pageerror", lambda e: page_errors.append(str(e)))
        page.on("response", lambda r: bad_responses.append((r.status, r.url)) if r.status >= 400 else None)

        page.goto(BASE, wait_until="networkidle")
        page.wait_for_timeout(450)
        assert "AegisVAPT" in page.title(), page.title()
        expected = ["analyzer", "engagements", "dashboard", "graph", "reports"]
        assert page.locator('#btn-import, #in-url, #btn-solve, #solve-url, #view-solver').count() == 0
        assert page.locator('#src-seg [data-src="sample"]').count() == 1
        assert page.locator(".nav-btn").count() == len(expected)

        for view in expected:
            page.click(f'.nav-btn[data-view="{view}"]')
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(450)
            assert page.locator(".nav-btn.active").count() == 1, f"Expected 1 active nav button on {view}"
            assert page.locator(f"#view-{view}.active").count() == 1

            if view == "dashboard":
                tps_box = page.locator("#chart-tps").bounding_box()
                score_box = page.locator("#chart-score").bounding_box()
                assert tps_box and tps_box["width"] > 100 and tps_box["height"] > 100, tps_box
                assert score_box and score_box["width"] > 100 and score_box["height"] > 100, score_box
                page.locator("#challenges-tbody [data-load]").first.wait_for(timeout=15000)
                ok_badges = page.locator("#challenges-tbody .tag.ok").count()
                assert ok_badges == 12, f"Expected 12 passed badges, got {ok_badges}"
            elif view == "reports":
                assert page.locator("#diff-out img").count() == 0, "PoC images must not duplicate inside #diff-out"
                poc_imgs = page.locator("#poc-gallery img")
                assert poc_imgs.count() == 5, f"Expected 5 PoC images, got {poc_imgs.count()}"
                loaded = page.evaluate(
                    "() => Array.from(document.querySelectorAll('#poc-gallery img')).every(i => i.complete && i.naturalWidth > 0 && i.getBoundingClientRect().height >= 100)"
                )
                assert loaded, "PoC images did not load cleanly or collapsed"

            if SAVE_SHOTS:
                page.screenshot(path=str(ASSETS / f"gui-smoke-{view}.png"))

        # Validate each viewport with reduced motion and no page-wide horizontal overflow.
        for width in (375, 760, 1440):
            page.set_viewport_size({"width": width, "height": 900})
            for view in expected:
                page.locator(f'.nav-btn[data-view="{view}"]').click()
                page.locator(f'#view-{view}.active').wait_for()
                page.wait_for_timeout(100)
                overflow = page.evaluate("() => document.documentElement.scrollWidth - innerWidth")
                assert overflow <= 2, (view, width, overflow)
                if SAVE_SHOTS:
                    page.screenshot(path=str(ASSETS / f"gui-{width}-{view}.png"))

        # Validate inline empty-input feedback and that no stale verdict can be logged.
        page.click('.nav-btn[data-view="analyzer"]')
        page.wait_for_timeout(200)
        page.click("#btn-run")
        assert page.locator("#verdict-row").is_hidden()
        assert "Add evidence" in page.locator("#run-status").inner_text()
        # Mock the cloud path in the browser: preview/cancel must never submit;
        # approval sends an explicit per-request flag without contacting a provider.
        cloud_posts = []
        def mock_cloud(route):
            request = route.request
            if request.method == "POST":
                cloud_posts.append((request.url, request.post_data or ""))
            path = request.url.rsplit("/", 1)[-1]
            if path == "health":
                body = {"mode": "openrouter-demo", "provider_ready": True,
                        "provider_model": "baidu/ernie-5.5-flash-preview:free", "stats": {"total_prompts": 24, "total_challenges": 12,
                        "validation": {"accuracy_pct": 0, "usable_pct": 0, "hallucination_pct": 0, "total": 0}},
                        "core_models_ready": {}}
            elif path == "analysis-preview":
                body = {"mode": "openrouter-demo", "provider": "openrouter", "model": "baidu/ernie-5.5-flash-preview:free",
                        "payload": {"track": "nmap", "finding_candidates": [], "counts": {"findings": 0}},
                        "preview_ticket": "mock-one-run-ticket", "disclosure": "Sanitized facts would leave this machine."}
            else:
                body = {"summary": "Mock deterministic result", "artifact_type": "nmap", "model": "baidu/ernie-5.5-flash-preview:free",
                        "findings": [], "extracted_facts": {}, "warnings": [], "markdown": "# Mock analysis"}
            route.fulfill(status=200, content_type="application/json", body=json.dumps(body))
        page.route("**/api/health", mock_cloud)
        page.route("**/api/analysis-preview", mock_cloud)
        page.route("**/api/analyze", mock_cloud)
        page.locator('#src-seg [data-src="sample"]').click()
        page.locator('#in-sample').select_option('lab-nmap')
        page.locator('#btn-run').click()
        page.locator('#consent-backdrop').wait_for(state="visible")
        assert "Sanitized facts" in page.locator('#consent-disclosure').inner_text()
        page.locator('#consent-cancel').click()
        assert not any(url.endswith('/api/analyze') for url, _ in cloud_posts), cloud_posts
        page.locator('#btn-run').click()
        page.locator('#consent-backdrop').wait_for(state="visible")
        page.locator('#consent-approve').click()
        page.locator('#result-hint').get_by_text('Analysis complete').wait_for()
        assert any(url.endswith('/api/analyze') and '"cloud_consent":true' in body for url, body in cloud_posts), cloud_posts

        # The challenge Load action must select the server-side sample, not copy absent sample_text.
        page.click('.nav-btn[data-view="dashboard"]')
        page.locator('#challenges-tbody [data-load]').first.click()
        assert page.locator('#view-analyzer.active').count() == 1
        assert page.locator('#src-sample').is_visible()
        assert page.locator('#in-sample').input_value()
        browser.close()

    assert not console_errors, console_errors
    assert not page_errors, page_errors
    assert not external_requests, external_requests
    assert not bad_responses, bad_responses
    print("PASS GUI views; no JS/console/HTTP/external-request errors")
    return 0


if __name__ == "__main__":
    sys.exit(main())
