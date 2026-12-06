#!/usr/bin/env python3
"""Build the updated (v1.5) DEPI Project 5 defense deck.

The original deck (deliverables/DEPI-Project5-Presentation.pptx, built by build_presentation.py) is kept
as a historical deliverable. This deck covers the current workbench: engagements, scope-guarded Active Mode,
the two-stage pipeline with the grounding guard, the native APK reader, the demo pack answer key and the v1.5 UI.

    python scripts/reporting/build_presentation_v2.py [--out deliverables/DEPI-Project5-Presentation-v1.5.pptx]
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
        logo = ASSETS / "logo-cyvex.png"
        if logo.exists():
            s.shapes.add_picture(str(logo), Inches(12.32), Inches(0.28), height=Inches(0.62))
        if eyebrow:
            text_box(s, 0.6, 0.3, 11, 0.3, eyebrow.upper(), 10.5, TEAL, True)
        text_box(s, 0.6, 0.55, 11.5, 0.6, title, 26, NAVY, True)
        # footer
        s.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(0.6), Inches(7.02), Inches(12.73), Inches(7.02)).line.color.rgb = LINE
        text_box(s, 0.6, 7.07, 8, 0.3, "CYVEX  ·  DEPI Graduation Project 5  ·  Offline evidence review workbench", 9.5, MUTED)
        text_box(s, 11.73, 7.07, 1.0, 0.3, str(self.n), 9.5, MUTED, align=PP_ALIGN.RIGHT)
        return s


# ---------------------------------------------------------------- motion
_P = 'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"'


def add_motion(prs, header_shapes: int = 7) -> None:
    """Fade transition on every slide; content (after the header) fades in, staggered, with the slide."""
    from lxml import etree
    for idx, slide in enumerate(prs.slides):
        sld = slide._element
        for old in sld.findall(qn("p:transition")) + sld.findall(qn("p:timing")):
            sld.remove(old)
        kind = "<p:push dir=\"u\"/>" if idx in (6, 7, 9, 11, 14, 16) else "<p:fade/>"
        sld.append(etree.fromstring(f'<p:transition {_P} spd="med">{kind}</p:transition>'))
        shapes = list(slide.shapes)
        content = shapes[header_shapes:] if idx not in (0, len(prs.slides) - 1) else []
        if not content:
            continue
        nid, effects = 5, []
        for k, sh in enumerate(content):
            delay = min(k, 8) * 120
            effects.append(
                f'<p:par><p:cTn id="{nid}" presetID="10" presetClass="entr" presetSubtype="0" fill="hold" nodeType="withEffect">'
                f'<p:stCondLst><p:cond delay="{delay}"/></p:stCondLst><p:childTnLst>'
                f'<p:set><p:cBhvr><p:cTn id="{nid + 1}" dur="1" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst></p:cTn>'
                f'<p:tgtEl><p:spTgt spid="{sh.shape_id}"/></p:tgtEl><p:attrNameLst><p:attrName>style.visibility</p:attrName></p:attrNameLst>'
                f'</p:cBhvr><p:to><p:strVal val="visible"/></p:to></p:set>'
                f'<p:animEffect transition="in" filter="fade"><p:cBhvr><p:cTn id="{nid + 2}" dur="450"/>'
                f'<p:tgtEl><p:spTgt spid="{sh.shape_id}"/></p:tgtEl></p:cBhvr></p:animEffect></p:childTnLst></p:cTn></p:par>')
            nid += 3
        xml = (f'<p:timing {_P}><p:tnLst><p:par><p:cTn id="1" dur="indefinite" restart="never" nodeType="tmRoot"><p:childTnLst>'
               '<p:seq concurrent="1" nextAc="seek"><p:cTn id="2" dur="indefinite" nodeType="mainSeq"><p:childTnLst>'
               '<p:par><p:cTn id="3" fill="hold"><p:stCondLst><p:cond delay="indefinite"/><p:cond evt="onBegin" delay="0"><p:tn val="2"/></p:cond></p:stCondLst>'
               '<p:childTnLst><p:par><p:cTn id="4" fill="hold"><p:stCondLst><p:cond delay="0"/></p:stCondLst><p:childTnLst>'
               + "".join(effects) +
               '</p:childTnLst></p:cTn></p:par></p:childTnLst></p:cTn></p:par></p:childTnLst></p:cTn>'
               '<p:prevCondLst><p:cond evt="onPrev" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:prevCondLst>'
               '<p:nextCondLst><p:cond evt="onNext" delay="0"><p:tgtEl><p:sldTgt/></p:tgtEl></p:cond></p:nextCondLst>'
               '</p:seq></p:childTnLst></p:cTn></p:par></p:tnLst></p:timing>')
        sld.append(etree.fromstring(xml))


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
    picture(s, ASSETS / "logo-cyvex.png", 0.95, 2.55, 1.25, 1.25, border=False)
    text_box(s, 2.4, 2.55, 10, 0.75, "CYVEX", 44, NAVY, True)
    text_box(s, 2.4, 3.3, 10.2, 0.55, "AI-Assisted VAPT Automation & Reporting Workflow", 22, TEAL, True)
    text_box(s, 0.95, 4.25, 11.6, 0.9,
             "A local-first VAPT workbench: authorized active collection behind a Scope Guard, deterministic "
             "file:line findings, local-LLM enrichment behind a Grounding Guard, and analyst-verified reports.",
             16, INK)
    rect(s, 0.95, 5.45, 1.6, 0.06, fill=TEAL)
    text_box(s, 0.95, 5.65, 11, 0.4, "Team 2  |  CAI5_ISS3_S3", 16, NAVY, True)
    text_box(s, 0.95, 6.05, 11, 0.4, "DEPI Graduation Program  ·  Project 5  ·  December 2026", 13, MUTED)

    # 2 — Problem & principles
    s = d.slide("Problem & design principles", "Why CYVEX")
    bullets(s, [
        ("Slow triage:", "analysts spend a large share of an engagement parsing scan output and re-writing the same findings."),
        ("Cloud LLMs leak:", "client evidence cannot leave the machine, and air-gapped labs have no cloud at all."),
        ("Unchecked LLMs invent:", "fake CVEs, ports that were never open, BloodHound edges that do not exist, inflated CVSS."),
        ("Our answer:", "rules find the facts, a local model only improves the wording, a guard rejects anything not in the evidence, and a human signs off."),
    ], 0.6, 1.45, 6.3, 5.3, size=15, gap=12)
    cards = [("Local-first AI", "Server on 127.0.0.1:8000 and model on local Ollama; target traffic is separately scoped."),
             ("Two guards", "Scope Guard constrains tools to authorized targets; Grounding Guard constrains AI to evidence."),
             ("Web + AD chains", "Katana/Arjun → Dalfox/sqlmap; DCOnly BloodHound, LDAP, SMB and Certipy — all scope-pinned."),
             ("Human decides", "Only Verified findings reach the report; hallucinations go to the appendix.")]
    for i, (h, t) in enumerate(cards):
        x, y = 7.25 + (i % 2) * 2.85, 1.5 + (i // 2) * 2.55
        rect(s, x, y, 2.65, 2.3, fill=TEAL_SOFT, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.07)
        text_box(s, x + 0.2, y + 0.2, 2.3, 0.45, h, 16, NAVY, True)
        text_box(s, x + 0.2, y + 0.75, 2.3, 1.45, t, 12.5, INK)

    # 3 — Architecture
    s = d.slide("How a piece of evidence becomes a report finding", "Architecture")
    steps = [("Evidence", "Web: Katana/Arjun/Dalfox/sqlmap · AD: LDAP/BloodHound/Certipy · APK/HTTP/Burp"),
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

    # ================================================================ WEEKS
    import statistics as st
    sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "scripts" / "ingest")]
    from analysis_pipeline import extract as _extract
    bench_path = ROOT / "evidence" / "week1" / "benchmark-raw.json"
    bench = {}
    if bench_path.exists():
        recs = json.loads(bench_path.read_text(encoding="utf-8"))
        for m in sorted({r["model"] for r in recs}):
            xs = [r for r in recs if r["model"] == m]
            bench[m] = (st.mean(r["eval_tok_s"] for r in xs), st.mean(r["auto_grounding_score"] for r in xs))
    q = bench.get("qwen2.5:3b", (69.3, 5.0)); ll = bench.get("llama3.2:3b", (39.3, 4.33))

    # 7 — Week 1
    s = d.slide("AI lab setup, local model benchmarks & prompt library", "Week 1 · AI lab & prompt engineering")
    picture(s, crop(SHOTS / "w1-dashboard.png", (0.208, 0.165, 0.985, 0.82), "w1-dash.png"), 0.6, 1.45, 7.3, 4.0)
    stat(s, 0.6, 5.7, 2.3, 1.15, f"{q[0]:.1f}", "tok/s · qwen2.5:3b (avg)")
    stat(s, 3.1, 5.7, 2.3, 1.15, f"{ll[0]:.1f}", "tok/s · llama3.2:3b (avg)", color=NAVY)
    stat(s, 5.6, 5.7, 2.3, 1.15, "24", "versioned prompt templates")
    bullets(s, [
        ("Local runtime:", "Ollama on 127.0.0.1:11434, RTX 3050 Ti (4 GB). The lab guide also documents LM Studio and GPT4All."),
        ("Benchmark:", f"6 security tasks × 2 models. qwen2.5:3b scored {q[1]:.1f}/5 grounding, llama3.2:3b {ll[1]:.1f}/5 → qwen became the primary model."),
        ("Prompt library:", "recon R1–R4, AD AD1–AD5, web W1–W5 + PS1, mobile M1–M4, reporting RP1–RP5; every answer must cite [source:line] or say UNKNOWN."),
        ("Privacy & ethics:", "rules P1–P6 / E1–E8: no cloud LLM, evidence kept local, non-destructive testing only."),
    ], 8.2, 1.5, 4.55, 5.4, size=12.5, gap=10)

    # 8 — Week 2 · Network 1: the real recon
    s = d.slide("Recon: scanning our own lab and letting AI read the result", "Week 2 · Network (1 of 2)")
    flow = [("Kali WSL2", "nmap -sV -sC 127.0.0.1"), ("nmap-lab.xml", "real scan output"),
            ("Parser", "nmap_to_context.py"), ("AI R1–R4", "explain ports & versions"), ("Validation", "every claim checked")]
    for i, (h, t) in enumerate(flow):
        x = 0.6 + i * 2.48
        rect(s, x, 1.45, 2.2, 0.95, fill=TEAL_SOFT, line=TEAL, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.12)
        text_box(s, x + 0.12, 1.5, 1.96, 0.38, h, 13, NAVY, True, align=PP_ALIGN.CENTER)
        text_box(s, x + 0.12, 1.88, 1.96, 0.45, t, 10, MUTED, align=PP_ALIGN.CENTER, font="Consolas" if i in (0, 2) else FONT)
        if i < 4:
            arrow(s, x + 2.22, 1.92, x + 2.46, 1.92)
    picture(s, crop(SHOTS / "w2-real-nmap-findings.png", (0, 0, 1, 0.62), "w2-nmap.png"), 0.6, 2.65, 6.6, 4.25)
    bullets(s, [
        ("Real scan, real ports:", "open 80/tcp Apache 2.4.68 (DVWA), 3306/tcp MariaDB 11.8.8, 8888/tcp Werkzeug; closed 22, 443, 445, 8080."),
        ("What the AI did:", "R1 mapped all open ports with [nmap:port] citations (W2-01 ✔). llama3.2:3b put Werkzeug on port 80 and called the default page exploitable (W2-03 ✘, caught)."),
        ("Why only Low findings:", "the target is 127.0.0.1, our own machine. Exposure-aware rules do not inflate loopback services — the same ports on a public host are rated higher."),
        ("Script generated:", "nmap_triage_verifier.py re-checks the AI's port list against the XML."),
    ], 7.45, 2.7, 5.3, 4.2, size=12, gap=8)

    # 9 — Week 2 · Network 2: exposure rules on a realistic network
    dmz = _extract((ROOT / "demo-pack/network/acme-dmz-scan.xml").read_text(encoding="utf-8"), "acme-dmz-scan.xml")["findings"]
    dmz = sorted(dmz, key=lambda f: (["Critical", "High", "Medium", "Low", "Info"].index(f["severity"]), -(f.get("cvss_score") or 0)))
    s = d.slide("Network findings on a realistic DMZ scan", "Week 2 · Network (2 of 2)")
    table(s, ["Severity", "Finding (from acme-dmz-scan.xml, 3 hosts)", "CVSS"],
          [[(f["severity"],), f["title"][:78], f"{f.get('cvss_score') or '—'}"] for f in dmz[:9]],
          0.6, 1.45, 7.6, col_w=[1.2, 5.6, 0.8], size=10.5, row_h=0.47)
    stat(s, 8.55, 1.45, 2.0, 1.15, str(len(dmz)), "findings, each with file:line")
    stat(s, 10.75, 1.45, 2.0, 1.15, "0", "on hardened-web.nmap", color=RGBColor(0x15, 0x80, 0x3D))
    bullets(s, [
        ("Same parser, richer target:", "a 3-host DMZ scan shows what the rules catch when real exposure exists."),
        ("Evidence-based severity:", "backdoored vsFTPd 2.3.4 and unauthenticated Redis are Critical; an open 80/443 alone is never High."),
        ("Proof of precision:", "the hardened scan (HTTP→HTTPS redirect, TLS 1.2/1.3, current OpenSSH) gives zero findings."),
    ], 8.55, 2.85, 4.2, 4.0, size=12.5, gap=10)

    # 10 — Week 2 · AD 1: attack paths
    s = d.slide("Active Directory: attack paths the AI must not invent", "Week 2 · Active Directory (1 of 2)")
    picture(s, SHOTS / "w2-lab-ad-paths.png", 0.6, 1.45, 6.9, 4.6)
    text_box(s, 0.6, 6.15, 6.9, 0.7, "Real screenshot: LAB.LOCAL BloodHound graph in the workbench — 11 nodes, 8 edges, 4 paths to Tier-0.", 11, MUTED)
    bullets(s, [
        ("Ground truth first:", "bloodhound_to_context.py runs BFS over the graph, so every path is computed, not guessed."),
        ("Path 1 (AI ✔, W2-04):", "m.ali → GenericAll → svc-backup → MemberOf → IT-Admins → WriteDacl → Domain Admins."),
        ("Path 2:", "j.smith (AS-REP roastable) → ForceChangePassword → svc-sync → DCSync → LAB.LOCAL."),
        ("Hallucination caught (W2-05 ✘):", "qwen2.5:3b attached edge E02 to svc-sync; the BFS ground truth shows E02 belongs to svc-backup."),
        ("Explained hop by hop:", "the workbench writes one sentence per edge, with the JSON line it came from."),
    ], 7.8, 1.5, 4.95, 5.4, size=12.5, gap=9)

    # 11 — Week 2 · AD 2: permissions, Kerberos, scripts
    s = d.slide("Permission analysis, Kerberos accounts & generated audit scripts", "Week 2 · Active Directory (2 of 2)")
    picture(s, crop(SHOTS / "w2-lab-ad-findings.png", (0, 0, 1, 0.75), "w2-adf.png"), 0.6, 1.45, 6.4, 5.45)
    bullets(s, [
        ("ACL analysis (AD2, W2-06 ✔):", "5 dangerous ACEs found in acl_dump.txt — GenericAll, WriteDacl, ForceChangePassword, GetChanges + GetChangesAll — benign rows ignored."),
        ("Kerberos (AD5):", "j.smith AS-REP roastable (DONT_REQ_PREAUTH) ✔; llama3.2:3b swapped the accounts and invented klist flags (W2-07 ✘)."),
        ("Scripts (AD3):", "ad_acl_audit.ps1, ad_spn_audit.ps1 (read-only, 0 AST errors), bh_path_auditor.py, nmap_triage_verifier.py."),
        ("Deliberate non-findings:", "GetChanges alone ≠ DCSync · disabled account with SPN ≠ Kerberoastable · unconstrained delegation on a DC is expected."),
        ("Week 2 accuracy:", "12 claims → 6 verified, 3 partial, 3 hallucinated — all caught before the report."),
    ], 7.3, 1.5, 5.45, 5.4, size=12, gap=9)

    # 12 — Week 3 · Web 1
    s = d.slide("Web: AI explains Burp/HTTP traffic and suggests safe payloads", "Week 3 · Web (1 of 3)")
    picture(s, SHOTS / "w3-web-findings.png", 0.6, 1.45, 6.6, 4.4)
    bullets(s, [
        ("W1 · request explainer:", "each request/response pair is explained with exact line citations; burp_to_context.py strips noise first."),
        ("W2 · payload suggester:", "proposes test payloads for the parameter that reflects or errors."),
        ("W5 · safety gate:", "rejects destructive payloads (DROP TABLE, rm, shutdown) before anything is tried in the lab."),
        ("Secrets masked:", "Authorization headers, cookies, JWTs and keys appear as [REDACTED]."),
        ("Calibrated:", "JWT alg=none is a Review Candidate — the capture does not prove the server accepted it."),
    ], 7.5, 1.5, 5.25, 5.4, size=12.5, gap=9)
    text_box(s, 0.6, 6.0, 6.6, 0.8, "Real screenshot: three HTTP captures analysed — error-based SQLi (Critical), reflected XSS, cookie and header issues.", 11, MUTED)

    # 13 — Week 3 · Web 2: DVWA PoCs
    s = d.slide("Validated PoCs on our own DVWA (Kali WSL2)", "Week 3 · Web (2 of 3)")
    pocs = [("poc-01-sqli.png", "SQL injection (UNION)", "user hashes extracted"), ("poc-02-xss-reflected.png", "Reflected XSS", "alert fired in browser"),
            ("poc-04-cmdi.png", "Command injection", "uid=33(www-data)"), ("poc-05-lfi.png", "Local file inclusion", "/etc/passwd read")]
    for i, (fn, h, t) in enumerate(pocs):
        x = 0.6 + i * 3.08
        picture(s, ROOT / "deliverables" / "assets" / fn, x, 1.5, 2.85, 3.7)
        text_box(s, x, 5.3, 2.85, 0.35, h, 13, NAVY, True)
        text_box(s, x, 5.65, 2.85, 0.35, t, 11, MUTED)
    rect(s, 0.6, 6.15, 12.13, 0.7, fill=TEAL_SOFT, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.15)
    text_box(s, 0.8, 6.18, 11.8, 0.64, "Every AI-suggested payload passed the W5 safety gate first; all PoCs ran only against our own DVWA and were captured with Playwright.",
             12, NAVY, anchor=MSO_ANCHOR.MIDDLE)

    # 14 — Week 3 · Web 3: Stage 2 + challenge suite
    s = d.slide("Local AI enrichment behind a grounding guard", "Week 3 · Web (3 of 3)")
    picture(s, crop(SHOTS / "stage2-ai.png", (0, 0.575, 1, 1), "stage2.png"), 0.6, 1.45, 7.6, 4.3)
    stat(s, 0.6, 5.95, 2.4, 0.95, "12 / 12", "DVWA + PortSwigger patterns diagnosed")
    stat(s, 3.2, 5.95, 2.4, 0.95, "2 / 2", "AI enrichments accepted")
    stat(s, 5.8, 5.95, 2.4, 0.95, "≈ 1.7 s", "per finding (warm model)")
    bullets(s, [
        ("Live in the workbench:", "qwen2.5:3b streams improved impact and remediation text into the page."),
        ("Grounding guard:", "any port, host, line, file or CVE the model mentions that is not in Stage 1 facts rejects the field."),
        ("Challenge suite:", "6 DVWA + 6 PortSwigger captures (SQLi, XSS, CMDi, LFI, CSRF, SSRF, XXE, SSTI, IDOR, JWT) — capture-based triage."),
        ("Fail-safe:", "rule findings are saved before the model runs; losing Ollama loses nothing."),
    ], 8.5, 1.5, 4.25, 5.4, size=12.5, gap=10)

    # 15 — Week 3 · Mobile 1: DIVA
    s = d.slide("Mobile: DIVA review, code explanation & Frida scripts", "Week 3 · Mobile (1 of 2)")
    picture(s, crop(SHOTS / "w3-diva-findings.png", (0, 0, 1, 0.7), "w3-diva.png"), 0.6, 1.45, 6.4, 5.45)
    bullets(s, [
        ("AI code explanation (M1/M3):", "jadx output of diva-beta.apk reviewed — hardcoded key, cleartext logging, plaintext storage, debuggable + allowBackup."),
        ("Hallucinations caught:", "llama3.2:3b called a RuntimeException 'weak crypto' (W3-08 ✘); the SSL-pinning script invented an OkHttp API (W3-10 ✘, fixed)."),
        ("Frida (M2):", "frida_diva_hardcode_hook.js and frida_ssl_pinning_bypass.js — syntax and method signatures validated; no rooted device, so not run on-device."),
        ("Real screenshot:", "the workbench on the real DIVA APK — 22 findings, every DIVA challenge category."),
    ], 7.3, 1.5, 5.45, 5.4, size=12, gap=10)

    # 16 — Week 3 · Mobile 2: native APK reader
    s = d.slide("Reading a compiled APK directly — no decompiler", "Week 3 · Mobile (2 of 2)")
    picture(s, crop(SHOTS / "apk-sqli-viewer.png", (0, 0.052, 1, 0.68), "apk-sqli.png"), 0.6, 1.4, 6.9, 5.5)
    bullets(s, [
        ("Binary manifest decoded:", "AXML → readable AndroidManifest.xml (debuggable, allowBackup, exported components)."),
        ("DEX bytecode listed in-process:", "strings, methods, instructions and original line numbers from debug info."),
        ("Nothing external:", "no jadx, no apktool, no emulator, no code executed. Library classes are skipped."),
        ("Results:", "ShopLite 19 findings; NotesSecure-hardened 0; real DIVA 22 in < 0.1 s."),
        ("Precision:", "a constant execSQL(\"CREATE TABLE …\") is not flagged; only the concatenated rawQuery is."),
    ], 7.8, 1.45, 4.95, 5.4, size=12.5, gap=9)

    # 17 — Week 4 · 1: QA
    s = d.slide("Hallucination check & AI draft vs human-edited report", "Week 4 · Reporting & QA (1 of 2)")
    table(s, ["Week / phase", "Claims", "Verified", "Partial", "Hallucinated", "Net result"],
          [[(r[0],)] + r[1:] for r in stats["accuracy_rows"]],
          0.6, 1.45, 12.13, col_w=[2.85, 1.3, 1.85, 1.6, 1.85, 2.68], size=11.5, row_h=0.52)
    stat(s, 0.6, 4.25, 2.9, 1.2, "10.3%", "word similarity, AI draft → human-edited", color=AMBER)
    stat(s, 3.7, 4.25, 2.9, 1.2, "9 / 9", "CVSS scores recomputed by calc_cvss.py")
    stat(s, 6.8, 4.25, 2.9, 1.2, "339", "ungrounded words removed", color=RED)
    stat(s, 9.9, 4.25, 2.83, 1.2, "0", "hallucinations in the final report")
    bullets(s, [
        ("Generated with RP1–RP5:", "executive summary, findings, CVSS, remediation — then edited by a human and diffed with diff_draft.py."),
        ("Lesson:", "about 1 in 4 raw model claims was wrong, so the final workbench takes facts from rules and fences the model with a guard."),
    ], 0.6, 5.7, 12.13, 1.2, size=12.5, gap=6)

    # 18 — Week 4 · 2: report & SOP
    s = d.slide("Verified-only reporting & the reusable SOP", "Week 4 · Reporting & QA (2 of 2)")
    picture(s, SHOTS / "report-cover.png", 0.6, 1.45, 3.4, 4.8)
    picture(s, SHOTS / "report-detail.png", 4.2, 1.45, 3.4, 4.8)
    text_box(s, 0.6, 6.35, 7.0, 0.5, "Real export from the workbench: cover and a finding page (PDF + DOCX + Markdown).", 11, MUTED)
    bullets(s, [
        ("Human sign-off:", "V = Verified · E = Needs Edit · H = Hallucination; only Verified findings are exported."),
        ("Readable report:", "cover, plain-language summary, 'fix these first', scope, method, one card per finding with evidence, impact and fix."),
        ("CVSS 3.1:", "computed on the server from the vector, so score and severity always agree."),
        ("Reusable SOP:", "SOP-VAPT-AI-01 (PDF/DOCX) — the same workflow, step by step, for the next engagement."),
    ], 7.9, 1.5, 4.85, 5.4, size=12.5, gap=10)

    # 19 — Conclusion
    s = d.slide("Conclusion", "Wrap-up")
    steps_c = ["Local evidence", "Stage 1 rules", "Guarded local AI", "Human validation", "Verified report"]
    for i, h in enumerate(steps_c):
        x = 0.6 + i * 2.48
        rect(s, x, 1.45, 2.2, 0.7, fill=TEAL if i in (0, 4) else TEAL_SOFT, line=TEAL, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.2)
        text_box(s, x, 1.47, 2.2, 0.66, h, 13, WHITE if i in (0, 4) else NAVY, True, align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
        if i < 4:
            arrow(s, x + 2.22, 1.8, x + 2.46, 1.8)
    text_box(s, 0.6, 2.5, 3.9, 0.4, "What we learned", 16, TEAL, True)
    bullets(s, ["3B local models are useful when they only phrase facts that rules already proved.",
                "A guard that rejects whole fields beats fixing model output.",
                "Hardened twins are the cheapest proof of precision."], 0.6, 2.95, 3.9, 3.9, size=12.5, gap=10)
    text_box(s, 4.75, 2.5, 3.9, 0.4, "Honest limits", 16, AMBER, True)
    bullets(s, ["Active execution is limited to explicitly authorized scope; findings still require human validation.",
                "Our lab recon targeted 127.0.0.1, so it shows few, low-severity issues.",
                "LAB.LOCAL / ACME graphs are training fixtures; Frida was validated statically."], 4.75, 2.95, 3.9, 3.9, size=12.5, gap=10)
    text_box(s, 8.9, 2.5, 3.85, 0.4, "Deliverables", 16, NAVY, True)
    bullets(s, ["Weeks 1–4 analyses, validation log & hallucination check",
                "AI draft + human-edited VAPT report, reusable SOP",
                "CYVEX workbench v1.5 + demo pack + tests",
                "This presentation & live demo"], 8.9, 2.95, 3.85, 3.9, size=12.5, gap=10)

    # 16 — Close
    s = d.slide()
    rect(s, 0, 0, SLIDE_W, SLIDE_H, fill=NAVY)
    rect(s, 0, SLIDE_H - 0.12, SLIDE_W, 0.12, fill=TEAL)
    picture(s, ASSETS / "logo-cyvex.png", 5.92, 1.25, 1.5, 1.5, border=False)
    text_box(s, 0.6, 3.0, 12.13, 0.9, "Thank you", 44, WHITE, True, align=PP_ALIGN.CENTER)
    text_box(s, 0.6, 3.9, 12.13, 0.5, "Questions & live demo", 20, RGBColor(0x5E, 0xEA, 0xD4), align=PP_ALIGN.CENTER)
    text_box(s, 0.6, 4.6, 12.13, 0.5, "http://127.0.0.1:8000  ·  python run_gui.py --demo", 14,
             RGBColor(0xC8, 0xD3, 0xE0), align=PP_ALIGN.CENTER, font="Consolas")
    rect(s, 3.65, 5.55, 6.0, 1.25, fill=WHITE, shape=MSO_SHAPE.ROUNDED_RECTANGLE, radius=0.12)
    picture(s, ASSETS / "logo-depi.png", 3.95, 5.65, 1.3, 1.05, border=False)
    picture(s, ASSETS / "logo-mcit-official.png", 5.6, 5.72, 3.8, 0.92, border=False)

    add_motion(d.prs)
    out.parent.mkdir(parents=True, exist_ok=True)
    d.prs.save(str(out))
    print(f"OK PPTX -> {out} ({len(d.prs.slides)} slides)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "deliverables" / "DEPI-Project5-Presentation-v1.5.pptx"))
    build(Path(ap.parse_args().out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
