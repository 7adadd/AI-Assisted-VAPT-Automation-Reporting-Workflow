#!/usr/bin/env python3
"""Browser check for Active Mode without contacting any target.

Start ``python run_gui.py --demo --port 8001`` and run with VAPT_TEST_BASE set.
The scan response is mocked at the browser boundary; Hexstrike import uses the real
local API and deterministic parser. The temporary engagement is deleted at the end.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import time

from playwright.sync_api import expect, sync_playwright

BASE = os.environ.get("VAPT_TEST_BASE", "http://127.0.0.1:8000").rstrip("/")


def sse(event: str, data: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(data)}\n\n"


def main() -> int:
    errors: list[str] = []
    name = f"Active UI check {int(time.time())}"
    nuclei = json.dumps({"template-id": "lab-config", "info": {"name": "Lab config exposure", "severity": "high"},
                         "host": "http://10.10.1.5", "matched-at": "http://10.10.1.5/config"}) + "\n"
    with tempfile.TemporaryDirectory(prefix="aegis-active-ui-") as td:
        evidence = Path(td) / "hexstrike-nuclei.jsonl"
        evidence.write_text(nuclei, encoding="utf-8")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 960})
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.on("dialog", lambda d: d.accept())
            page.goto(BASE + "/#engagements", wait_until="networkidle")
            if page.locator("#eng-create.collapsed").count():
                page.click("#eng-new-toggle")
            page.fill("#eng-name", name)
            page.fill("#eng-client", "Local mocked Active Mode check")
            page.click("#eng-create-btn")
            expect(page.locator("#eng-title")).to_have_text(name, timeout=10000)
            page.click("#tab-active")
            expect(page.locator("#panel-active")).to_be_visible()
            expect(page.locator('[data-tool-status="subfinder"]')).to_have_text("WSL ready", timeout=20000)

            page.select_option("#active-platform", "Private lab")
            page.fill("#active-scope-text", "10.10.1.5\n*.lab.local")
            page.check("#active-authorized")
            page.click("#active-save-scope")
            expect(page.locator("#active-auth-badge")).to_have_text("Scope authorized", timeout=10000)
            expect(page.locator("#active-run")).to_be_enabled()

            fake_stream = (
                sse("scan_start", {"run_id": "browser-mock", "target": "10.10.1.5", "tools": ["nmap"], "scope": "10.10.1.5"})
                + sse("command", {"tool": "nmap", "command": "wsl.exe --exec nmap -sV -sC 10.10.1.5", "timeout": 600})
                + sse("output", {"tool": "nmap", "line": "Mock Nmap output: no network request was made"})
                + sse("command_done", {"tool": "nmap", "status": "Completed", "exit_code": 0})
                + sse("done", {"run_id": "browser-mock", "artifacts": 0, "findings": 0, "failed": 0})
            )
            page.route("**/api/engagements/*/active/scan", lambda route: route.fulfill(
                status=200, content_type="text/event-stream", body=fake_stream))
            page.click('[data-tool-profile="web"]')
            expect(page.locator('[data-active-tool][value="dalfox"]')).to_be_checked()
            expect(page.locator('[data-active-tool][value="arjun"]')).to_be_checked()
            page.click('[data-tool-profile="ad"]')
            expect(page.locator('[data-active-tool][value="bloodhound"]')).to_be_checked()
            expect(page.locator('[data-active-tool][value="certipy"]')).to_be_checked()
            page.fill("#active-ad-domain", "lab.local")
            page.fill("#active-ad-username", "analyst")
            page.fill("#active-ad-password", "not-logged")
            page.click('[data-tool-profile="network"]')
            page.fill("#active-target", "10.10.1.5")
            for tool in ("subfinder", "httpx", "enum4linux", "ffuf"):
                page.uncheck(f'[data-active-tool][value="{tool}"]')
            page.click("#active-run")
            expect(page.locator("#active-output")).to_contain_text("no network request", timeout=10000)
            expect(page.locator("#active-stream-log")).to_contain_text("Scan complete", timeout=10000)
            expect(page.locator('#active-pipeline [data-step="scope"]')).to_have_attribute("data-state", "done")
            expect(page.locator("#active-ad-password")).to_have_value("")

            page.set_input_files("#active-import-file", str(evidence))
            page.click("#active-import")
            expect(page.locator("#active-command-body")).to_contain_text("hexstrike-import", timeout=10000)
            page.click("#tab-findings")
            page.select_option("#eng-f-source", "Active")
            expect(page.locator("#eng-findings .rv-card")).to_have_count(1)
            expect(page.locator("#eng-findings .rv-card .tag.active")).to_have_text("Active")
            expect(page.locator("#eng-findings .rv-card")).to_contain_text("Lab config exposure")
            page.click("#tab-report")
            expect(page.locator("#eng-export")).to_be_disabled()  # Pending findings never unlock export

            page.click("#tab-active")
            for width in (375, 760, 1440):
                page.set_viewport_size({"width": width, "height": 900})
                page.wait_for_timeout(100)
                overflow = page.evaluate("() => document.documentElement.scrollWidth - innerWidth")
                assert overflow <= 2, (width, overflow)

            page.click("#eng-delete")
            expect(page.locator("#eng-list")).not_to_contain_text(name, timeout=10000)
            browser.close()
    assert not errors, errors
    print("PASS Active Mode UI (authorization, tool inventory, mocked live scan, Hexstrike import, Active badge, audit)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
