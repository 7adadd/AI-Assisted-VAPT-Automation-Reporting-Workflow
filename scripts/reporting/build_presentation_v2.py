#!/usr/bin/env python3
"""Build the updated (v1.3) DEPI Project 5 defense deck.

The original deck (deliverables/DEPI-Project5-Presentation.pptx, built by build_presentation.py) is kept
as a historical deliverable. This deck covers the current workbench: engagements, the two-stage pipeline with
the grounding guard, the native APK reader, the demo pack answer key and the v1.3 UI.

    python scripts/reporting/build_presentation_v2.py [--out deliverables/DEPI-Project5-Presentation-v2.pptx]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from PIL import Image
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

ROOT = Path(__file__).resolve().parents[2]
ASSETS = ROOT / "docs" / "assets"
SHOTS = ASSETS / "deck-v2"
BUILD = ROOT / "reports" / "_build" / "deck-v2"

NAVY = RGBColor(0x0C, 0x1A, 0x2C)
TEAL = RGBColor(0x0D, 0x94, 0x88)
TEAL_SOFT = RGBColor(0xE6, 0xF6, 0xF4)
INK = RGBColor(0x17, 0x25, 0x36)
MUTED = RGBColor(0x5B, 0x67, 0x79)
LINE = RGBColor(0xD5, 0xDB, 0xE3)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
LIGHT_BG = RGBColor(0xF4, 0xF7, 0xFA)
RED = RGBColor(0xA3, 0x12, 0x3A)
AMBER = RGBColor(0xA1, 0x62, 0x07)
FONT = "Segoe UI"

SLIDE_W, SLIDE_H = 13.333, 7.5


# ---------------------------------------------------------------- helpers
def _run(p, text, size, color=INK, bold=False, font=FONT):
    r = p.add_run()
    r.text = text
    r.font.size = Pt(size)
    r.font.bold = bold
    r.font.color.rgb = color
    r.font.name = font
    return r


def text_box(slide, x, y, w, h, text="", size=14, color=INK, bold=False, align=PP_ALIGN.LEFT,
             anchor=MSO_ANCHOR.TOP, font=FONT):
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Inches(0.02)
    tf.margin_top = tf.margin_bottom = Inches(0.02)
    p = tf.paragraphs[0]
    p.alignment = align
    if text:
        _run(p, text, size, color, bold, font)
    return tb


def rect(slide, x, y, w, h, fill=WHITE, line=None, shape=MSO_SHAPE.RECTANGLE, radius=None):
    s = slide.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    s.fill.solid()
    s.fill.fore_color.rgb = fill
    if line is None:
        s.line.fill.background()
    else:
        s.line.color.rgb = line
        s.line.width = Pt(1)
    if radius is not None and shape == MSO_SHAPE.ROUNDED_RECTANGLE:
        s.adjustments[0] = radius
    s.shadow.inherit = False
    s.text_frame.margin_left = s.text_frame.margin_right = Inches(0.1)
    return s


def bullets(slide, items, x, y, w, h, size=14, gap=7):
    """items: str or (lead, rest). The lead is bold."""
    tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = Inches(0.02)
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap)
        _run(p, "▪  ", size - 2, TEAL, True)
        if isinstance(item, tuple):
            _run(p, item[0], size, NAVY, True)
            _run(p, " " + item[1], size, INK)
        else:
            _run(p, item, size, INK)
    return tb


def picture(slide, path: Path, x, y, w, h, border=True):
    """Fit an image inside the box, keeping its aspect ratio, centred."""
    with Image.open(path) as im:
        iw, ih = im.size
    scale = min(w / iw, h / ih)
    pw, ph = iw * scale, ih * scale
    px, py = x + (w - pw) / 2, y + (h - ph) / 2
    pic = slide.shapes.add_picture(str(path), Inches(px), Inches(py), Inches(pw), Inches(ph))
    if border:
        pic.line.color.rgb = LINE
        pic.line.width = Pt(1)
    return pic


def crop(src: Path, box_frac, name: str) -> Path:
    """Crop by fractions (l, t, r, b) of the image size; saved under reports/_build/deck-v2."""
    BUILD.mkdir(parents=True, exist_ok=True)
    with Image.open(src) as im:
        w, h = im.size
        l, t, r, b = box_frac
        out = BUILD / name
        im.crop((int(l * w), int(t * h), int(r * w), int(b * h))).save(out)
    return out


def stat(slide, x, y, w, h, value, label, color=TEAL):
    rect(slide, x, y, w, h, fill=WHITE, line=LINE, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.08)
    text_box(slide, x + 0.15, y + 0.08, w - 0.3, h * 0.55, value, 26, color, True, anchor=MSO_ANCHOR.MIDDLE)
    text_box(slide, x + 0.15, y + h * 0.58, w - 0.3, h * 0.4, label, 11, MUTED)


def table(slide, headers, rows, x, y, w, col_w=None, size=11, row_h=0.36, head_size=None):
    shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(x), Inches(y), Inches(w),
                                   Inches(row_h * (len(rows) + 1)))
    tbl = shape.table
    if col_w:
        for i, cw in enumerate(col_w):
            tbl.columns[i].width = Inches(cw)
    for r in range(len(rows) + 1):
        tbl.rows[r].height = Inches(row_h)
    for c, head in enumerate(headers):
        cell = tbl.cell(0, c)
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        p = cell.text_frame.paragraphs[0]
        _run(p, head, head_size or size, WHITE, True)
    for r, row in enumerate(rows, start=1):
        for c, val in enumerate(row):
            cell = tbl.cell(r, c)
            cell.fill.solid()
            cell.fill.fore_color.rgb = LIGHT_BG if r % 2 == 0 else WHITE
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            bold = isinstance(val, tuple)
            _run(p, val[0] if bold else str(val), size, NAVY if bold else INK, bold)
    return tbl


def arrow(slide, x1, y1, x2, y2, color=TEAL):
    c = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1), Inches(x2), Inches(y2))
    c.line.color.rgb = color
    c.line.width = Pt(2)
    ln = c.line._get_or_add_ln()
    tail = ln.makeelement(qn("a:tailEnd"), {"type": "triangle", "w": "med", "len": "med"})
    ln.append(tail)
    return c


class Deck:
    def __init__(self):
        self.prs = Presentation()
        self.prs.slide_width = Inches(SLIDE_W)
        self.prs.slide_height = Inches(SLIDE_H)
        self.blank = self.prs.slide_layouts[6]
        self.n = 0

    def slide(self, title: str | None = None, eyebrow: str = ""):
        s = self.prs.slides.add_slide(self.blank)
        self.n += 1
        if title is None:
            return s
        rect(s, 0, 0, SLIDE_W, 0.1, fill=TEAL)
        logo = ASSETS / "logo-aegisvapt.png"
        if logo.exists():
            s.shapes.add_picture(str(logo), Inches(12.32), Inches(0.28), height=Inches(0.62))
        if eyebrow:
            text_box(s, 0.6, 0.3, 11, 0.3, eyebrow.upper(), 10.5, TEAL, True)
        text_box(s, 0.6, 0.55, 11.5, 0.6, title, 26, NAVY, True)
        # footer
        s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(0.6), Inches(7.02), Inches(12.73), Inches(7.02)).line.color.rgb = LINE
        text_box(s, 0.6, 7.07, 8, 0.3, "AegisVAPT  ·  DEPI Graduation Project 5  ·  Offline evidence review workbench", 9.5, MUTED)
        text_box(s, 11.73, 7.07, 1.0, 0.3, str(self.n), 9.5, MUTED, align=PP_ALIGN.RIGHT)
        return s


# ---------------------------------------------------------------- slides
def build(out: Path) -> None:
    stats = json.loads((ROOT / "evidence" / "week4" / "presentation-stats.json").read_text(encoding="utf-8"))
    d = Deck()

    # 1 — Title
    s = d.slide()
    rect(s, 0, 0, SLIDE_W, SLIDE_H, fill=WHITE)
    rect(s, 0, 0, 0.32, SLIDE_H, fill=NAVY)
    rect(s, 0.32, 0, 0.08, SLIDE_H, fill=TEAL)
    picture(s, ASSETS / "logo-depi.png", 0.95, 0.5, 1.6, 1.4, border=False)
    picture(s, ASSETS / "logo-mcit-official.png", 9.6, 0.62, 3.2, 1.15, border=False)
    picture(s, ASSETS / "logo-aegisvapt.png", 0.95, 2.55, 1.25, 1.25, border=False)
    text_box(s, 2.4, 2.55, 10, 0.75, "AegisVAPT", 44, NAVY, True)
    text_box(s, 2.4, 3.3, 10.2, 0.55, "AI-Assisted VAPT Automation & Reporting Workflow", 22, TEAL, True)
    text_box(s, 0.95, 4.25, 11.6, 0.9,
             "An offline evidence-review workbench: deterministic findings with file:line proof, local-LLM "
             "enrichment behind a grounding guard, and reports built only from analyst-verified findings.",
             16, INK)
    rect(s, 0.95, 5.45, 1.6, 0.06, fill=TEAL)
    text_box(s, 0.95, 5.65, 11, 0.4, "Mohamed Reda Elhaddad (@7adadd)", 16, NAVY, True)
    text_box(s, 0.95, 6.05, 11, 0.4, "DEPI Graduation Program  ·  Project 5  ·  December 2026", 13, MUTED)

    # 2 — Problem & principles
    s = d.slide("Problem & design principles", "Why AegisVAPT")
    bullets(s, [
        ("Slow triage:", "analysts spend a large share of an engagement parsing scan output and re-writing the same findings."),
        ("Cloud LLMs leak:", "client evidence cannot leave the machine, and air-gapped labs have no cloud at all."),
        ("Unchecked LLMs invent:", "fake CVEs, ports that were never open, BloodHound edges that do not exist, inflated CVSS."),
        ("Our answer:", "rules find the facts, a local model only improves the wording, a guard rejects anything not in the evidence, and a human signs off."),
    ], 0.6, 1.45, 6.3, 5.3, size=15, gap=12)
    cards = [("100% offline", "Server on 127.0.0.1:8000, model on local Ollama. No external calls."),
             ("Passive only", "Reads evidence already collected. No scanning, no exploitation, no code executed."),
             ("Evidence before AI", "Stage 1 findings are saved with file:line before any model call."),
             ("Human decides", "Only Verified findings reach the report; hallucinations go to the appendix.")]
    for i, (h, t) in enumerate(cards):
        x, y = 7.25 + (i % 2) * 2.85, 1.5 + (i // 2) * 2.55
        rect(s, x, y, 2.65, 2.3, fill=TEAL_SOFT, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.07)
        text_box(s, x + 0.2, y + 0.2, 2.3, 0.45, h, 16, NAVY, True)
        text_box(s, x + 0.2, y + 0.75, 2.3, 1.45, t, 12.5, INK)

    # 3 — Architecture
    s = d.slide("How a piece of evidence becomes a report finding", "Architecture")
    steps = [("Evidence", "APK · Nmap XML/-oN · BloodHound JSON · HTTP · Burp · source .zip"),
             ("Parse", "AXML + DEX reader, XML/JSON parsers, type auto-detected"),
             ("Stage 1 rules", "Deterministic, every finding cites file:line"),
             ("Saved", "SQLite engagement, before any model call"),
             ("Stage 2 AI", "qwen2.5:3b on local Ollama, streamed live"),
             ("Grounding guard", "Rejects any port, host, line, file or AD node not in Stage 1 facts"),
             ("Analyst review", "Verified / Needs Edit / Hallucination, CVSS 3.1 recomputed"),
             ("Report", "Verified findings only → PDF, DOCX, Markdown")]
    bw, bh, gx = 2.75, 1.75, 0.38
    for i, (h, t) in enumerate(steps):
        row, col = divmod(i, 4)
        x = 0.6 + col * (bw + gx)
        y = 1.55 + row * 2.45
        ai = h in ("Stage 2 AI", "Grounding guard")
        rect(s, x, y, bw, bh, fill=TEAL_SOFT if not ai else RGBColor(0xFD, 0xF3, 0xE3),
             line=TEAL if not ai else AMBER, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.08)
        text_box(s, x + 0.15, y + 0.12, bw - 0.3, 0.3, f"{i + 1:02d}", 10, TEAL if not ai else AMBER, True)
        text_box(s, x + 0.15, y + 0.38, bw - 0.3, 0.4, h, 16, NAVY, True)
        text_box(s, x + 0.15, y + 0.85, bw - 0.3, 0.85, t, 11.5, INK)
        if col < 3:
            arrow(s, x + bw + 0.04, y + bh / 2, x + bw + gx - 0.04, y + bh / 2)
    # row 1 -> row 2: down from "Saved", across, down into "Stage 2 AI"
    x_end, x_start = 0.6 + bw / 2, 0.6 + 3 * (bw + gx) + bw / 2
    y_mid = 1.55 + bh + (2.45 - bh) / 2
    for (a, b, c_, d_) in ((x_start, 1.55 + bh, x_start, y_mid), (x_start, y_mid, x_end, y_mid)):
        seg = s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(a), Inches(b), Inches(c_), Inches(d_))
        seg.line.color.rgb = TEAL
        seg.line.width = Pt(2)
    arrow(s, x_end, y_mid, x_end, 1.55 + 2.45 - 0.03)
    rect(s, 0.6, 6.4, 12.13, 0.45, fill=NAVY, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.2)
    text_box(s, 0.8, 6.43, 11.8, 0.4,
             "Hardening:  127.0.0.1 only  ·  per-launch session token  ·  Origin check  ·  upload caps (APK ≤ 40 MiB, others ≤ 2 MiB)  ·  secrets shown as [REDACTED]",
             11.5, WHITE, anchor=MSO_ANCHOR.MIDDLE)

    # 4 — What's new
    s = d.slide("What changed since the first defense deck", "Phases 1 – 3")
    cols = [("Phase 1 · Engine & storage", [
                "Engagements persisted in local SQLite",
                "Two-stage pipeline: rules first, AI second",
                "Grounding guard on every AI field",
                "Report export from Verified findings only"]),
            ("Phase 2 · Engagements UI", [
                "Create / filter / delete engagements",
                "Live streamed Stage 2 with accept / reject",
                "Keyboard review: V · E · H",
                "CVSS 3.1 vector edit, server recomputes"]),
            ("Phase 3 · v1.3", [
                "Native APK reader (no jadx, no device)",
                "Tabbed workspace + Overview dashboard",
                "Multi-file drag & drop with pipeline stepper",
                "Show in artifact: source viewer at the cited line",
                "Report readiness checklist",
                "Demo pack + answer key + --demo mode"])]
    for i, (h, items) in enumerate(cols):
        x = 0.6 + i * 4.1
        rect(s, x, 1.5, 3.85, 5.25, fill=WHITE, line=LINE, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.04)
        rect(s, x, 1.5, 3.85, 0.62, fill=NAVY if i < 2 else TEAL, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.2)
        text_box(s, x + 0.2, 1.55, 3.5, 0.52, h, 15, WHITE, True, anchor=MSO_ANCHOR.MIDDLE)
        bullets(s, items, x + 0.2, 2.35, 3.5, 4.3, size=13, gap=9)

    # 5 — Batch upload
    s = d.slide("Seven evidence files, one drop, about three seconds", "Live demo · Add evidence")
    picture(s, crop(SHOTS / "evidence-batch.png", (0, 0.165, 1, 0.665), "batch-queue.png"), 0.6, 1.45, 7.4, 5.4)
    stat(s, 8.35, 1.45, 2.1, 1.25, "7", "files analysed in one batch")
    stat(s, 10.63, 1.45, 2.1, 1.25, "49", "findings, each with file:line")
    stat(s, 8.35, 2.88, 2.1, 1.25, "≈ 3 s", "end-to-end in the browser")
    stat(s, 10.63, 2.88, 2.1, 1.25, "0", "findings on the 3 hardened files", color=RGBColor(0x15, 0x80, 0x3D))
    bullets(s, [
        ("Type auto-detected:", "APK, Nmap XML, Nmap -oN, BloodHound, HTTP."),
        ("Pipeline stepper:", "Parse → Stage 1 rules → Saved, shown live."),
        ("No false alarms:", "every vulnerable file has a hardened twin that scores zero."),
    ], 8.35, 4.35, 4.4, 2.5, size=12.5, gap=8)

    # 6 — Overview
    s = d.slide("Overview: where to look first", "Live demo · Overview")
    picture(s, crop(SHOTS / "overview-grid.png", (0, 0, 1, 0.745), "overview-top.png"), 0.6, 1.4, 7.2, 5.5)
    bullets(s, [
        ("Exposure index:", "0–100, weighted by severity. Marked on screen as a prioritisation heuristic, not a CVSS score."),
        ("Severity mix & findings by track:", "which evidence type carries the risk."),
        ("Analyst review:", "starts at 0% — nothing is Verified automatically."),
        ("Top risks:", "one click opens the finding with its evidence already displayed."),
    ], 8.15, 1.5, 4.6, 5.3, size=13.5, gap=12)

    # 7 — APK
    s = d.slide("Reading a compiled APK directly", "Android · native APK reader")
    picture(s, crop(SHOTS / "apk-sqli-viewer.png", (0, 0.052, 1, 0.68), "apk-sqli.png"), 0.6, 1.4, 6.9, 5.5)
    bullets(s, [
        ("Binary manifest decoded:", "AXML → readable AndroidManifest.xml (debuggable, allowBackup, exported components)."),
        ("DEX bytecode listed in-process:", "strings, types, methods, instructions and original line numbers from debug info."),
        ("Nothing external:", "no jadx, no apktool, no emulator, no code executed. Library classes are skipped."),
        ("Results:", "ShopLite 19 findings (2 High · 14 Medium · 3 Low); NotesSecure-hardened 0; real DIVA APK 22 in < 0.1 s."),
        ("Precision:", "a constant execSQL(\"CREATE TABLE …\") is not flagged; only the concatenated rawQuery is. Secrets appear as [REDACTED]."),
    ], 7.8, 1.45, 4.95, 5.4, size=12.5, gap=9)

    # 8 — AD + network
    s = d.slide("Active Directory paths and network exposure", "BloodHound · Nmap")
    picture(s, SHOTS / "attack-paths.png", 0.6, 1.4, 6.9, 4.65)
    text_box(s, 0.6, 6.15, 6.9, 0.8,
             "Longest path (6 hops): o.hassan → ForceChangePassword → svc-sql → Server Admins → AdminTo → WS-SUPPORT07 → Domain Admin session.",
             11.5, MUTED)
    bullets(s, [
        ("BloodHound · 12 findings:", "4 Critical · 6 High · 2 Medium. Paths found by BFS, explained hop by hop."),
        ("Deliberate non-findings:", "SUPPORT-TIER1 has GetChanges only (DCSync needs both rights) · disabled old.admin is not Kerberoastable · DC01 unconstrained delegation is expected on a DC."),
        ("Nmap · 16 findings:", "vsFTPd 2.3.4 backdoor banner, unauthenticated Redis, SMBv1, SMB signing off, TLS 1.0 / 3DES, RDP without NLA."),
        ("Hardened scan · 0:", "port 80 only redirects to HTTPS. An open 80/443 alone is never rated High."),
    ], 7.8, 1.45, 4.95, 5.4, size=12.5, gap=10)

    # 9 — Stage 2
    s = d.slide("Stage 2: local AI, held to the evidence", "Live demo · AI + grounding guard")
    picture(s, crop(SHOTS / "stage2-ai.png", (0, 0.575, 1, 1), "stage2.png"), 0.6, 1.45, 7.6, 4.3)
    stat(s, 0.6, 5.95, 2.4, 0.95, "2 / 2", "AI enrichments accepted")
    stat(s, 3.2, 5.95, 2.4, 0.95, "≈ 1.7 s", "per finding (warm model)")
    stat(s, 5.8, 5.95, 2.4, 0.95, "≈ 70", "tokens / s on RTX 3050 Ti")
    bullets(s, [
        ("Local model:", "qwen2.5:3b through Ollama on 127.0.0.1, streamed token by token into the page."),
        ("What the AI may change:", "impact and remediation wording. Facts come from Stage 1."),
        ("Grounding guard:", "every port, host, line, file and AD node the model mentions is checked against Stage 1 facts; one invented fact rejects the field."),
        ("Fail-safe:", "Stage 1 is already saved, so stopping the model or losing Ollama never loses findings."),
    ], 8.5, 1.5, 4.25, 5.4, size=12.5, gap=10)

    # 10 — Review & report
    s = d.slide("The analyst decides what reaches the report", "Review · Report")
    picture(s, SHOTS / "report-readiness.png", 0.6, 1.5, 7.3, 2.85)
    bullets(s, [
        ("Keyboard review:", "V = Verified · E = Needs Edit · H = Hallucination · ↑/↓ to move."),
        ("Bulk action:", "Verify all \"Confirmed\" pending — only findings whose proof is confirmed in the file."),
        ("CVSS 3.1:", "edit the vector; score and severity are recomputed on the server, so they can never disagree."),
    ], 0.6, 4.6, 7.3, 2.3, size=13, gap=9)
    bullets(s, [
        ("Readiness checklist:", "how many findings will be exported, and why the rest are excluded."),
        ("Report:", "PDF + DOCX + Markdown, built from Verified findings only."),
        ("Hallucinations:", "kept in an appendix for the audit trail, never in the body."),
        ("Every finding:", "keeps its file:line citation in the exported report."),
    ], 8.2, 1.55, 4.55, 5.3, size=13, gap=12)

    # 11 — Answer key
    s = d.slide("Demo pack: expected results the instructor can check", "Answer key · demo-pack/README.md")
    table(s, ["File", "Track", "Findings", "What it proves"], [
        [("ShopLite-insecure.apk",), "Android APK", "19", "Compiled APK read directly; every finding cites a line in the decoded output"],
        [("NotesSecure-hardened.apk",), "Android APK", "0", "Same kind of app built safely: parameterised SQL, PBKDF2, AES-GCM, nothing exported"],
        [("acme-dmz-scan.xml",), "Nmap XML", "16", "Backdoor banner, Redis, SMBv1/signing, weak TLS and SSH, RDP without NLA"],
        [("hardened-web.nmap",), "Nmap -oN", "0", "Redirect-only port 80, TLS 1.2/1.3, current OpenSSH"],
        [("acme-corp-bloodhound.json",), "BloodHound", "12", "BFS paths to Tier-0, DCSync, Kerberoast, AS-REP roast, delegation"],
        [("01 – 05 *.http",), "HTTP", "3·2·2·2·2", "XSS, error-based SQLi, JWT alg=none (Review Candidate), cookies, SSRF + SSTI"],
        [("06-hardened-response.http",), "HTTP", "0", "HSTS, CSP, X-Frame-Options, __Host- cookie with all flags"],
        [("diva-beta.apk (real, public)",), "Android APK", "22", "Every DIVA challenge category, in under 0.1 s"],
    ], 0.6, 1.45, 12.13, col_w=[3.0, 1.55, 1.25, 6.33], size=11.5, row_h=0.52)
    text_box(s, 0.6, 6.35, 12.1, 0.55,
             "All fixtures are synthetic (documentation IP ranges, .example / .corp domains, fake keys). "
             "tests/test_apk_and_demo_pack.py asserts every number in this table.", 11.5, MUTED)

    # 12 — Journey
    s = d.slide("Project journey: Weeks 1 – 4 validation (historical)", "How we got here")
    table(s, ["Week / phase", "Claims checked", "Verified", "Partial", "Hallucinated", "Net result"],
          [[(r[0],)] + r[1:] for r in stats["accuracy_rows"]],
          0.6, 1.45, 12.13, col_w=[2.85, 1.55, 1.75, 1.55, 1.75, 2.68], size=11.5, row_h=0.55)
    bullets(s, [
        ("Week 1:", "6 tasks × 2 local models benchmarked (llama3.2:3b and qwen2.5:3b, 57–81 tok/s on a 4 GB GPU)."),
        ("Weeks 2 – 3:", "BFS ground truth for AD paths, 5 verified DVWA PoCs, DIVA mobile review."),
        ("Week 4:", stats["diff_summary"] + "."),
        ("Lesson that shaped v1.3:", "about 1 in 4 raw model claims was wrong, so facts now come from rules and the model is fenced by a guard."),
    ], 0.6, 4.45, 12.13, 2.5, size=12.5, gap=7)

    # 13 — Quality
    s = d.slide("Quality: tested, not just demonstrated", "Testing")
    table(s, ["Suite", "What it checks"], [
        [("test_apk_and_demo_pack.py",), "AXML decoding, DIVA and ShopLite rule sets, hardened files = 0, APK upload API and source viewer"],
        [("test_engine_quality.py · test_pipeline_quality.py",), "Rule precision per track and the grounding guard on invented facts"],
        [("test_engagements.py",), "Engagement store, review decisions, CVSS recompute, live report export"],
        [("test_gui_api.py · test_solver_unit.py",), "API security (session token, Origin), upload limits, solver logic"],
        [("verify_engagement_ui_playwright.py",), "The whole demo in a real browser: batch upload, overview, viewer, review, graph, report, optional live AI"],
        [("verify_gui · verify_analysis (Playwright)",), "Analyzer, dashboard, graph and reports pages end to end"],
    ], 0.6, 1.45, 12.13, col_w=[4.3, 7.83], size=11.5, row_h=0.55)
    rect(s, 0.6, 5.55, 12.13, 1.25, fill=TEAL_SOFT, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.08)
    text_box(s, 0.85, 5.62, 11.7, 1.1,
             "Grounding rule enforced in tests: every evidence snippet must be a substring of the exact line it cites "
             "(or be [REDACTED]). A finding that points to a line that does not say what it claims fails the build.",
             13.5, NAVY, anchor=MSO_ANCHOR.MIDDLE)

    # 14 — Demo plan
    s = d.slide("Live demo plan (about 15 minutes)", "docs/INSTRUCTOR-WALKTHROUGH.md")
    plan = [("1 min", "Intro", "Offline, passive, two stages, human sign-off."),
            ("0.5", "Create engagement", "ACME Corp — Q4 assessment on a fresh demo database."),
            ("2", "Drop 7 files", "AI off. Watch the stepper; three hardened files score 0."),
            ("1.5", "Overview", "Exposure index, charts, open the top risk."),
            ("1", "Show in artifact", "Original file, cited line highlighted."),
            ("3", "APK deep dive", "SQLi in SearchActivity, [REDACTED] secret, manifest issues; DIVA if asked."),
            ("1.5", "Nmap", "Critical banner and Redis; why 80/443 alone is not High."),
            ("2", "Attack paths", "6-hop path and the three deliberate non-findings."),
            ("2", "Live AI", "05-fetch-preview-ssrf.http, Top 3: streamed, accepted, guard."),
            ("1.5", "Review + report", "V/E/H, CVSS edit, verify confirmed, build PDF.")]
    table(s, ["Time", "Step", "What to show"], [[t, (h,), w] for t, h, w in plan],
          0.6, 1.4, 12.13, col_w=[1.0, 2.6, 8.53], size=11.5, row_h=0.49)

    # 15 — Lessons & limits
    s = d.slide("Lessons, honest limits and deliverables", "Wrap-up")
    text_box(s, 0.6, 1.4, 3.9, 0.4, "Lessons", 16, TEAL, True)
    bullets(s, [
        "Small local models are useful when they only phrase facts that rules already proved.",
        "A guard that rejects whole fields beats trying to fix model output.",
        "Hardened twins are the cheapest way to prove precision.",
    ], 0.6, 1.85, 3.9, 4.9, size=12.5, gap=10)
    text_box(s, 4.75, 1.4, 3.9, 0.4, "Honest limits", 16, AMBER, True)
    bullets(s, [
        "Static and passive only: no dynamic APK analysis; native .so libraries are listed, not analysed.",
        "Rule coverage is finite: an issue without a rule is not reported.",
        "Demo files are synthetic training fixtures (DIVA is the real third-party APK).",
        "Dashboard model scores are historical (Weeks 1–4), not current accuracy.",
    ], 4.75, 1.85, 3.9, 4.9, size=12.5, gap=10)
    text_box(s, 8.9, 1.4, 3.85, 0.4, "Deliverables", 16, NAVY, True)
    bullets(s, [
        "AegisVAPT workbench v1.3 (python run_gui.py, --demo)",
        "Demo pack with answer key",
        "Instructor walkthrough (Arabic)",
        "VAPT report (PDF / DOCX) and reusable SOP",
        "Master documentation PDF",
        "This deck",
    ], 8.9, 1.85, 3.85, 4.9, size=12.5, gap=10)

    # 16 — Close
    s = d.slide()
    rect(s, 0, 0, SLIDE_W, SLIDE_H, fill=NAVY)
    rect(s, 0, SLIDE_H - 0.12, SLIDE_W, 0.12, fill=TEAL)
    picture(s, ASSETS / "logo-aegisvapt.png", 5.92, 1.25, 1.5, 1.5, border=False)
    text_box(s, 0.6, 3.0, 12.13, 0.9, "Thank you", 44, WHITE, True, align=PP_ALIGN.CENTER)
    text_box(s, 0.6, 3.9, 12.13, 0.5, "Questions & live demo", 20, RGBColor(0x5E, 0xEA, 0xD4), align=PP_ALIGN.CENTER)
    text_box(s, 0.6, 4.6, 12.13, 0.5, "http://127.0.0.1:8000  ·  python run_gui.py --demo", 14,
             RGBColor(0xC8, 0xD3, 0xE0), align=PP_ALIGN.CENTER, font="Consolas")
    rect(s, 3.65, 5.55, 6.0, 1.25, fill=WHITE, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.12)
    picture(s, ASSETS / "logo-depi.png", 3.95, 5.65, 1.3, 1.05, border=False)
    picture(s, ASSETS / "logo-mcit-official.png", 5.6, 5.72, 3.8, 0.92, border=False)

    out.parent.mkdir(parents=True, exist_ok=True)
    d.prs.save(str(out))
    print(f"OK PPTX -> {out} ({len(d.prs.slides)} slides)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "deliverables" / "DEPI-Project5-Presentation-v2.pptx"))
    build(Path(ap.parse_args().out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
