#!/usr/bin/env python3
"""Exercise offline result views responsively; screenshots opt-in, network locally confined."""
from __future__ import annotations

import os
import sys
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
BASE = os.environ.get("VAPT_TEST_BASE", "http://127.0.0.1:8001").rstrip("/")
OUTPUT = ROOT / "tests" / "screenshots"
SAVE_SHOTS = os.environ.get("VAPT_TEST_SCREENSHOTS") == "1"
CASES = (
    ("ports", "lab-nmap", "nmap", "#result-facts table tbody tr", 3),
    ("ad", "lab-bh", "bloodhound", "#result-graph #result-cy", 1),
    ("android", "lab-diva-manifest", "mobile", "#result-findings .finding-card", 1),
    ("http", "dvwa-02", "http", "#result-facts table tbody tr", 1),
)


def main() -> int:
    if SAVE_SHOTS:
        OUTPUT.mkdir(parents=True, exist_ok=True)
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
        for label, sample_id, track, selector, minimum in CASES:
            page.locator('#src-seg [data-src="sample"]').click()
            page.locator('#in-sample').select_option(sample_id)
            page.locator('#btn-run').click()
            page.locator('#result-hint').get_by_text('Analysis complete').wait_for(timeout=120000)
            assert page.locator('#result-meta').get_by_text(track, exact=False).count() >= 1, label
            assert page.locator(selector).count() >= minimum, (label, page.locator('#result-a').inner_text())
            assert page.locator('#result-overview .summary-counts').count() == 1, label
            assert page.locator('#result-findings .finding-card').count() >= 1, label
            result = page.locator('#result-card')
            result.scroll_into_view_if_needed()
            for width in (375, 760, 1440):
                page.set_viewport_size({"width": width, "height": 900})
                overflow = page.evaluate("() => document.documentElement.scrollWidth - innerWidth")
                assert overflow <= 2, (label, width, overflow)
                assert page.locator('#result-findings .finding-card').count() >= 1, (label, width)
                if SAVE_SHOTS:
                    result.screenshot(path=str(OUTPUT / f"analysis-{label}-{width}.png"))
        browser.close()
    assert not console_errors, console_errors
    assert not page_errors, page_errors
    assert not external_requests, external_requests
    assert not bad_responses, bad_responses
    print("PASS four offline analysis views; no console errors or external requests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
