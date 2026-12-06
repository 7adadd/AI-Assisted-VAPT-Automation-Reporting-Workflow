#!/usr/bin/env python3
"""End-to-end browser check of the v1.5 engagement workspace against a running server.

    python run_gui.py --demo --port 8001          # in another terminal (fresh DB)
    set VAPT_TEST_BASE=http://127.0.0.1:8001
    python tests/verify_engagement_ui_playwright.py [--ai]

Creates an engagement through the UI, drops the demo-pack files in one batch, and
checks: queue statuses, tab counts, overview, evidence viewer, keyboard review,
graph tab and report readiness. ``--ai`` additionally streams Stage 2 for one HTTP
capture through the local Ollama model. The engagement is deleted at the end.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
BASE = os.environ.get("VAPT_TEST_BASE", "http://127.0.0.1:8000").rstrip("/")
PACK = ROOT / "demo-pack"
BATCH = [PACK / "apks" / "ShopLite-insecure.apk", PACK / "apks" / "NotesSecure-hardened.apk",
         PACK / "network" / "acme-dmz-scan.xml", PACK / "active-directory" / "acme-corp-bloodhound.json",
         PACK / "web" / "02-product-sql-error.http", PACK / "web" / "06-hardened-response.http"]


def main() -> int:
    use_ai = "--ai" in sys.argv
    errors: list[str] = []
    name = f"UI check {int(time.time())}"
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
        page.on("dialog", lambda d: d.accept())
        page.goto(BASE + "/#engagements", wait_until="networkidle")

        # create
        if page.locator("#eng-create.collapsed").count():
            page.click("#eng-new-toggle")
            page.wait_for_timeout(150)  # the form focuses its first field after opening
        page.fill("#eng-name", name)
        page.fill("#eng-client", "Instructor demo")
        page.click("#eng-create-btn")
        expect(page.locator("#eng-title")).to_have_text(name, timeout=10000)
        expect(page.locator("#panel-evidence")).to_be_visible()  # empty engagement opens on Add evidence

        # batch upload, Stage 1 only
        page.select_option("#eng-maxai", "0")
        page.set_input_files("#eng-file", [str(f) for f in BATCH])
        expect(page.locator("#eng-queue .q-item")).to_have_count(len(BATCH))
        expect(page.locator("#eng-analyze .btn-label")).to_have_text(f"Analyze {len(BATCH)} files")
        t0 = time.perf_counter()
        page.click("#eng-analyze")
        expect(page.locator('#eng-queue .q-item[data-state="done"]')).to_have_count(len(BATCH), timeout=60000)
        batch_s = time.perf_counter() - t0
        notes = page.locator("#eng-queue .q-item small").all_inner_texts()
        print(f"Batch of {len(BATCH)} artifacts analysed in {batch_s:.1f}s")
        for n in notes:
            print("   ", n)
        assert any("Android" in n and "19 finding" in n for n in notes), notes
        assert any("Android" in n and "0 finding" in n for n in notes), "hardened APK should yield 0 findings"
        assert page.locator('#eng-pipeline [data-step="stage1"][data-state="done"]').count() == 1

        # overview
        page.wait_for_timeout(1700)
        page.click("#tab-overview")
        expect(page.locator("#ov-grid")).to_be_visible()
        score = int(page.locator("#ov-gauge-num").inner_text())
        assert 0 < score <= 100, score
        assert page.locator("#ov-top .ov-top-item").count() >= 5
        total = int(page.locator("#eng-tab-find").inner_text())
        assert total >= 45, total
        assert page.locator("#eng-tab-art").inner_text() == str(len(BATCH))

        # top risk -> findings tab with evidence viewer open
        page.locator("#ov-top .ov-top-item").first.click()
        expect(page.locator("#panel-findings")).to_be_visible()
        viewer = page.locator("#eng-findings .rv-card").first.locator(".src-view").first
        expect(viewer.locator(".src-line.hl").first).to_be_visible(timeout=5000)

        # keyboard review: V on the focused card
        card = page.locator("#eng-findings .rv-card").first
        card.focus()
        page.keyboard.press("v")
        expect(page.locator("#eng-findings .rv-card").first).to_have_attribute("data-review", "Verified", timeout=5000)

        # artifact filter
        page.select_option("#eng-f-art", label="acme-dmz-scan.xml")
        shown = page.locator("#eng-findings .rv-card").count()
        assert 10 <= shown <= 20, shown
        page.select_option("#eng-f-art", "")

        # graph tab appears because a BloodHound artifact exists
        expect(page.locator("#tab-graph")).to_be_visible()
        page.click("#tab-graph")
        expect(page.locator("#eng-paths .path-item").first).to_be_visible()

        # report readiness reflects the verified finding
        page.click("#tab-report")
        expect(page.locator("#eng-readiness .ready-item.ok").first).to_contain_text("1 Verified")
        assert page.locator("#eng-export").is_enabled()

        if use_ai:
            page.click("#tab-evidence")
            page.select_option("#eng-maxai", "3")
            page.set_input_files("#eng-file", [str(PACK / "web" / "05-fetch-preview-ssrf.http")])
            page.click("#eng-analyze")
            expect(page.locator('#eng-queue .q-item[data-state="done"]').last).to_contain_text("AI", timeout=240000)
            print("Stage 2:", page.locator("#eng-queue .q-item small").last.inner_text())
            assert page.locator('#eng-pipeline [data-step="guard"][data-state="done"]').count() == 1

        # cleanup
        page.click("#eng-delete")
        expect(page.locator("#eng-list")).not_to_contain_text(name, timeout=10000)
        browser.close()
    assert not errors, errors
    print("PASS engagement workspace v1.5 (batch upload, overview, viewer, review, graph, report)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
