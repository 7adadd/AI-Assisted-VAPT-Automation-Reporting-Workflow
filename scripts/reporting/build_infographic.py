#!/usr/bin/env python3
"""One-slide 16:9 project infographic (PNG 2560x1440 + single-slide PPTX).

    python scripts/reporting/build_infographic.py
"""
from __future__ import annotations

import sys
from pathlib import Path

from playwright.sync_api import sync_playwright
from pptx import Presentation
from pptx.util import Inches

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "docs" / "assets"
OUT = ROOT / "deliverables" / "infographic"

ICON = {  # simple outline icons (24x24 viewBox)
    "alert": '<path d="M12 3 2 20h20L12 3z"/><path d="M12 10v4M12 17h.01"/>',
    "shield": '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6l-8-3z"/><path d="m9 12 2 2 4-4"/>',
    "list": '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
    "flow": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><path d="M10 6.5h4a3 3 0 0 1 3 3V14"/>',
    "brain": '<path d="M9 4a3 3 0 0 0-3 3 3 3 0 0 0-2 5 3 3 0 0 0 3 5 3 3 0 0 0 5 1V5a3 3 0 0 0-3-1z"/><path d="M15 4a3 3 0 0 1 3 3 3 3 0 0 1 2 5 3 3 0 0 1-3 5 3 3 0 0 1-5 1"/>',
    "stack": '<path d="m12 3 9 5-9 5-9-5 9-5z"/><path d="m3 13 9 5 9-5"/>',
    "calendar": '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
    "check": '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
}


def icon(name: str, color: str) -> str:
    return (f'<svg viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" '
            f'stroke-linejoin="round">{ICON[name]}</svg>')


def card(title, items, ic, color, extra=""):
    lis = "".join(f"<li>{i}</li>" for i in items)
    return (f'<div class="card {extra}" style="--c:{color}"><div class="ch"><div class="ic">{icon(ic, color)}</div>'
            f'<h3>{title}</h3></div><ul>{lis}</ul></div>')


def html() -> str:
    a = ASSETS.as_uri()
    road = [
        card("Problem", ["Hours lost parsing scan output", "Cloud AI leaks client data", "LLMs invent CVEs & paths"], "alert", "#e8590c"),
        card("Solution", ["100% local AI (Ollama)", "Rules find facts, AI explains", "Human verifies every finding"], "shield", "#1d4ed8"),
        card("Core features", ["Nmap · enum · BloodHound", "Burp/HTTP · Android APK", "CVSS 3.1 · PDF/DOCX report"], "list", "#7c3aed"),
        card("AI components", ["Local LLMs: qwen2.5:3b, llama3.2:3b", "24 grounded prompt templates", "Grounding guard vs hallucination"], "brain", "#0891b2"),
    ]
    arch = ["Evidence files", "Parsers", "Stage 1 rules", "SQLite", "Local LLM", "Grounding guard", "Analyst review", "Verified report"]
    arch_html = '<span class="ar">→</span>'.join(
        f'<span class="node{" ai" if n in ("Local LLM", "Grounding guard") else ""}">{n}</span>' for n in arch)
    tech = ["Python", "FastAPI", "Ollama", "Llama 3.2", "Qwen 2.5", "SQLite", "Chart.js", "Cytoscape.js", "Playwright",
            "python-docx", "Nmap", "BloodHound", "Burp Suite", "jadx", "Frida", "DVWA", "Kali WSL2", "GitHub"]
    weeks = [("Week 1", "AI lab & prompts", "Ollama setup · benchmarks · prompt library · ethics"),
             ("Week 2", "Recon & AD", "Nmap/enum/BloodHound · BFS attack paths · audit scripts"),
             ("Week 3", "Web & Mobile", "Burp explain · safe payloads · DVWA PoCs · DIVA · Frida"),
             ("Week 4", "Reporting & QA", "AI draft vs human · CVSS · hallucination check · SOP")]
    wk = "".join(f'<div class="wk"><div class="dot"></div><b>{w}</b><i>{t}</i><span>{d}</span></div>' for w, t, d in weeks)
    outcomes = ["AegisVAPT workbench", "Verified VAPT report", "AI draft vs human-edited diff", "Hallucination audit",
                "Reusable SOP", "Validated PoCs", "Prompt library", "Automated tests"]
    oc = "".join(f'<span class="oc">{icon("check", "#15803d")}{o}</span>' for o in outcomes)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ width: 2560px; height: 1440px; font-family: "Segoe UI", Arial, sans-serif; color: #0f172a;
  background: radial-gradient(circle at 85% 10%, #ede9fe 0, transparent 38%), radial-gradient(circle at 5% 95%, #cffafe 0, transparent 35%), #f8fafc;
  padding: 56px 80px; display: flex; flex-direction: column; gap: 34px; }}
header {{ display: flex; align-items: center; justify-content: space-between; height: 116px; }}
.brand {{ display: flex; align-items: center; gap: 26px; }}
.brand img {{ height: 110px; }}
.brand .t b {{ display: block; font-size: 40px; color: #1e3a8a; letter-spacing: 1px; }}
.brand .t span {{ font-size: 24px; color: #475569; }}
.track {{ text-align: right; }} .track small {{ font-size: 20px; color: #64748b; text-transform: uppercase; letter-spacing: 2px; }}
.track b {{ display: block; font-size: 32px; color: #6d28d9; }} .track span {{ font-size: 22px; color: #475569; }}
.mcit {{ height: 96px; margin-left: 34px; }}
.hero {{ display: flex; align-items: center; gap: 36px; }}
.hero img {{ height: 128px; }}
.hero h1 {{ font-size: 68px; color: #1e3a8a; line-height: 1.05; }}
.hero h1 em {{ font-style: normal; background: linear-gradient(90deg, #1d4ed8, #7c3aed); -webkit-background-clip: text; color: transparent; }}
.hero p {{ font-size: 28px; color: #334155; margin-top: 10px; }}
.row {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 30px; position: relative; }}
.card {{ position: relative; background: rgba(255,255,255,.85); border: 1.5px solid #e2e8f0; border-top: 7px solid var(--c); border-radius: 22px;
  padding: 26px 30px; box-shadow: 0 14px 34px rgba(30,58,138,.08); }}
.ch {{ display: flex; align-items: center; gap: 16px; margin-bottom: 14px; }}
.ic {{ width: 58px; height: 58px; border-radius: 16px; background: color-mix(in srgb, var(--c) 12%, white); display: grid; place-items: center; }}
.ic svg {{ width: 34px; height: 34px; }}
.card h3 {{ font-size: 30px; color: #0f172a; }}
.card ul {{ list-style: none; }} .card li {{ font-size: 23px; color: #334155; padding: 5px 0 5px 22px; position: relative; }}
.card li:before {{ content: ""; position: absolute; left: 0; top: 17px; width: 9px; height: 9px; border-radius: 50%; background: var(--c); }}
.row .card:not(:last-child):after {{ content: "→"; position: absolute; right: -27px; top: 50%; font-size: 30px; color: #94a3b8; }}
.panel {{ background: rgba(255,255,255,.85); border: 1.5px solid #e2e8f0; border-radius: 22px; padding: 24px 30px; box-shadow: 0 14px 34px rgba(30,58,138,.07); }}
.panel h4 {{ font-size: 24px; text-transform: uppercase; letter-spacing: 2px; color: #64748b; margin-bottom: 16px; display: flex; align-items: center; gap: 12px; }}
.panel h4 svg {{ width: 30px; height: 30px; }}
.arch {{ display: flex; align-items: center; flex-wrap: nowrap; gap: 10px; }}
.node {{ font-size: 23px; font-weight: 600; padding: 14px 20px; border-radius: 14px; background: #eff6ff; color: #1e3a8a; border: 1.5px solid #bfdbfe; white-space: nowrap; }}
.node.ai {{ background: #f5f3ff; color: #5b21b6; border-color: #ddd6fe; }}
.ar {{ color: #06b6d4; font-size: 28px; font-weight: 700; }}
.split {{ display: grid; grid-template-columns: 1.15fr 1fr; gap: 30px; }}
.weeks {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 18px; position: relative; padding-top: 10px; }}
.weeks:before {{ content: ""; position: absolute; left: 20px; right: 20px; top: 21px; height: 4px; background: linear-gradient(90deg, #1d4ed8, #7c3aed, #06b6d4, #e8590c); border-radius: 4px; }}
.wk {{ position: relative; padding-top: 34px; }}
.wk .dot {{ position: absolute; top: 0; left: 8px; width: 26px; height: 26px; border-radius: 50%; background: #fff; border: 6px solid #1d4ed8; }}
.wk b {{ display: block; font-size: 26px; color: #1e3a8a; }} .wk i {{ display: block; font-style: normal; font-size: 23px; font-weight: 600; color: #7c3aed; }}
.wk span {{ display: block; font-size: 20px; color: #475569; margin-top: 6px; line-height: 1.35; }}
.badges {{ display: flex; flex-wrap: wrap; gap: 12px; }}
.badge {{ font-size: 21px; font-weight: 600; padding: 9px 18px; border-radius: 999px; background: #ecfeff; color: #0e7490; border: 1.5px solid #a5f3fc; }}
.badge.p {{ background: #f5f3ff; color: #6d28d9; border-color: #ddd6fe; }}
.outcomes {{ display: flex; flex-wrap: wrap; gap: 14px 30px; }}
.oc {{ display: flex; align-items: center; gap: 10px; font-size: 24px; font-weight: 600; color: #14532d; }}
.oc svg {{ width: 30px; height: 30px; }}
.stats {{ display: flex; gap: 22px; margin-left: auto; }}
.st {{ text-align: center; padding: 6px 22px; border-left: 2px solid #e2e8f0; }}
.st b {{ display: block; font-size: 40px; color: #e8590c; }} .st span {{ font-size: 19px; color: #64748b; }}
</style></head><body>
<header>
  <div class="brand"><img src="{a}/logo-depi.png"><div class="t"><b>DEPI</b><span>Digital Egypt Pioneers Initiative</span></div></div>
  <div style="display:flex;align-items:center"><div class="track"><small>Track</small><b>Vulnerability Analyst / Penetration Tester</b>
    <span>Team 2 &nbsp;|&nbsp; CAI5_ISS3_S3 &nbsp;·&nbsp; Project 5</span></div><img class="mcit" src="{a}/logo-mcit-official.png"></div>
</header>
<div class="hero"><img src="{a}/logo-aegisvapt.png"><div>
  <h1>AegisVAPT — <em>AI-Assisted VAPT Automation &amp; Reporting Workflow</em></h1>
  <p>Offline evidence review: rules find the facts with file:line proof, a local LLM explains them, a human signs off.</p></div>
  <div class="stats"><div class="st"><b>4</b><span>weeks</span></div><div class="st"><b>24</b><span>prompts</span></div>
  <div class="st"><b>2</b><span>local LLMs</span></div><div class="st"><b>0</b><span>cloud calls</span></div></div></div>
<div class="row">{''.join(road)}</div>
<div class="panel"><h4>{icon("flow", "#1d4ed8")}System architecture</h4><div class="arch">{arch_html}</div></div>
<div class="split">
  <div class="panel"><h4>{icon("calendar", "#7c3aed")}Development timeline</h4><div class="weeks">{wk}</div></div>
  <div class="panel"><h4>{icon("stack", "#0891b2")}Technology stack</h4><div class="badges">
    {''.join(f'<span class="badge{" p" if i % 3 == 0 else ""}">{t}</span>' for i, t in enumerate(tech))}</div></div>
</div>
<div class="panel"><h4>{icon("check", "#15803d")}Project outcomes</h4><div class="outcomes">{oc}</div></div>
</body></html>"""


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    page_html = OUT / "_infographic.html"
    page_html.write_text(html(), encoding="utf-8")
    png = OUT / "AegisVAPT-Infographic.png"
    with sync_playwright() as p:
        b = p.chromium.launch()
        pg = b.new_page(viewport={"width": 2560, "height": 1440})
        pg.goto(page_html.as_uri(), wait_until="networkidle")
        overflow = pg.evaluate("document.body.scrollHeight")
        pg.screenshot(path=str(png))
        b.close()
    page_html.unlink(missing_ok=True)
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
    prs.slides.add_slide(prs.slide_layouts[6]).shapes.add_picture(str(png), 0, 0, prs.slide_width, prs.slide_height)
    prs.save(str(OUT / "AegisVAPT-Infographic.pptx"))
    print(f"OK {png} (content height {overflow}px of 1440)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
