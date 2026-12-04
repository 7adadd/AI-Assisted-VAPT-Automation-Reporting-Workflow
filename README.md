# AI-Assisted VAPT Automation & Reporting Workflow

**DEPI Graduation Program — Project 5**

A privacy-first, human-in-the-loop workbench for deterministic, evidence-linked review of local recon, Active Directory, Android and HTTP artifacts. Ollama is the default local model provider; a separate OpenRouter demo mode is available only with explicit per-run approval.

> **Core principle:** AI accelerates the analyst — it never replaces human validation.
> Every AI output (attack paths, payloads, scripts, report text) is **verified manually in an isolated lab** before it is trusted.

---

## Why local models?

| Benefit | Meaning |
|---|---|
| **Local inference** | Prompt data sent to Ollama is restricted to the configured loopback endpoint. |
| **Network scope** | Current web routes for PortSwigger import/inspection/solver are disabled. Local mode has no target contact; OpenRouter demo may make an approved inference request to the provider, not to a target. |
| **Reproducible** | Same model + same prompt = repeatable workflow |
| **Free** | No per-token cost for a full engagement |

## Human-in-the-Loop

The workflow enforces a strict validation gate at every phase:

1. **Ground every prompt** in real tool output (Nmap XML, BloodHound JSON, Burp requests, jadx code) — never ask the AI to invent.
2. **Require citations** — the model must reference the exact data it used and answer `UNKNOWN` when unsure.
3. **Never execute blindly** — every AI-generated script/command runs first in the lab.
4. **Log everything** — each AI claim is recorded in a validation log with a pass/fail verdict.

See [`docs/04-VALIDATION-FRAMEWORK.md`](docs/04-VALIDATION-FRAMEWORK.md).

---

## Repository Structure

```
AI-Assisted-VAPT-Automation-Reporting-Workflow/
|-- README.md
|-- docs/
|    |-- 00-PROJECT-PLAN.md            # Master plan — 4 weeks + fast-track schedule
|    |-- 01-LAB-SETUP-GUIDE.md         # AI lab + vulnerable lab environment setup
|    |-- 02-PROMPT-LIBRARY.md          # Prompt template standard + testing log
|    |-- 03-PRIVACY-ETHICS-CHECKLIST.md# Mandatory rules before any test
|    `-- 04-VALIDATION-FRAMEWORK.md    # Anti-hallucination & accuracy review SOP
|-- prompts/                          # 24 versioned prompt templates (5 phases)
|    |-- recon/                        # R1–R4
|    |-- active-directory/             # AD1–AD5
|    |-- web/                          # W1–W5 + PS1 PortSwigger lab analyst
|    |-- mobile/                       # M1–M4
|    `-- reporting/                    # RP1–RP5
|-- scripts/
|    |-- vapt_ai.py                    # Local-only Ollama runner + --cross-check
|    |-- safe_lab_http.py              # Scope-pinned HTTPS-only lab transport (host/redirect/request caps)
|    |-- lab_inspect.py                # Single-URL passive lab surface inspector
|    |-- port_solver.py                # Official-signal solve verification + secret redaction
|    |-- agentic_solver.py             # Evidence-driven Observe→Reason→Act→Verify loop
|    |-- evaluate_challenges.py        # 12-challenge DVWA/PortSwigger passive suite runner
|    |-- run_benchmarks.py             # 6-task x 2-model benchmark runner
|    |-- run_dvwa_pocs.py              # Live DVWA PoC & screenshot automation
|    |-- analysis_pipeline.py          # Two-stage pipeline: Stage 1 rules + Stage 2 local AI + grounding guard
|    |-- ingest/                       # Nmap XML, enum, BloodHound (+BFS), Burp, mobile + native APK reader (apk_static.py)
|    |-- generated/                    # Validated AI-generated PS1, Python, Frida JS
|    `-- reporting/                    # calc_cvss.py, diff_draft.py, PDF/DOCX/PPTX builders
|-- deliverables/                     # Final evaluated Week 2–4 reports, SOP & slides
|-- app/                              # Localhost-only FastAPI Web GUI (127.0.0.1:8000) + SQLite engagement store
|-- demo-pack/                        # Fresh demo evidence (APKs, Nmap, BloodHound, HTTP) + answer key
|-- run_gui.py                        # One-command GUI launcher
|-- tests/                            # API smoke tests & Playwright UI checks
|-- templates/                        # Report & validation-log skeletons
|-- lab/                              # Benchmarks, AD dataset & DVWA/PortSwigger samples
|-- evidence/                         # Raw scans, captures & validation log (gitignored)
`-- reports/                          # Built docs & scratch outputs (gitignored)
```

## Deliverables & Measured Highlights

| Deliverable | Path | Highlights |
|---|---|---|
| **Week 1 Benchmarks** | [`lab/model-benchmarks.md`](lab/model-benchmarks.md) | Recorded local runs; see task-level methodology and limitations in the file |
| **Week 2 AD & Recon** | [`deliverables/week2-ad-recon-analysis.md`](deliverables/week2-ad-recon-analysis.md) | Includes collected recon artifacts and a documented synthetic AD graph/BFS validation path |
| **Week 3 Web & Mobile** | [`deliverables/week3-web-mobile-analysis.md`](deliverables/week3-web-mobile-analysis.md) | DVWA test artifacts and static DIVA review; Frida code validation is not equivalent to on-device execution |
| **Week 4 AI Draft vs Final** | [`deliverables/VAPT-Report-Human-Edited.pdf`](deliverables/VAPT-Report-Human-Edited.pdf) | Human-edited report; CVSS vectors are re-computed by `calc_cvss.py` |
| **Hallucination Audit** | [`deliverables/week4-hallucination-check-and-diff.md`](deliverables/week4-hallucination-check-and-diff.md) | Recorded validation outcomes; challenge evaluator signals are heuristic unless explicitly human-adjudicated |
| **Reusable SOP** | [`deliverables/REUSABLE-VAPT-AI-SOP.pdf`](deliverables/REUSABLE-VAPT-AI-SOP.pdf) | End-to-end repeatable workflow SOP |
| **Presentation (v1.3, current)** | [`deliverables/DEPI-Project5-Presentation-v2.pptx`](deliverables/DEPI-Project5-Presentation-v2.pptx) | 16-slide deck: engagements, two-stage pipeline + grounding guard, native APK reader, demo-pack answer key, live demo plan. Built by `scripts/reporting/build_presentation_v2.py` |
| **Presentation (original)** | [`deliverables/DEPI-Project5-Presentation.pptx`](deliverables/DEPI-Project5-Presentation.pptx) | 15-slide defense deck covering Weeks 1–4, AegisVAPT GUI, 12-challenge suite & Port Solver |
| **Instructor Walkthrough** | [`docs/INSTRUCTOR-WALKTHROUGH.md`](docs/INSTRUCTOR-WALKTHROUGH.md) | Arabic, timed 15-minute live-demo script with expected numbers, Q&A and troubleshooting |
| **Demo Pack** | [`demo-pack/README.md`](demo-pack/README.md) | Never-loaded evidence for a live demo: 2 APKs, Nmap, BloodHound, 6 HTTP captures, with an answer key asserted by tests |
| **AegisVAPT Workbench** | [`run_gui.py`](run_gui.py) | Two loopback UI modes; artifact analyzer / dashboard / graph / reports with session-token hardening. Network-dependent lab routes are disabled. |
| **Challenge Suite Eval** | [`deliverables/challenge-evaluation-results.md`](deliverables/challenge-evaluation-results.md) | 12/12 passive diagnoses across DVWA + PortSwigger patterns |
| **Defense & Walkthrough Guide** | [`deliverables/PROJECT-WALKTHROUGH-AND-DEFENSE-GUIDE.pdf`](deliverables/PROJECT-WALKTHROUGH-AND-DEFENSE-GUIDE.pdf) | Complete Arabic walkthrough of Weeks 1–4, post-plan additions, live demo script & 12 Q&A cards |

## Documentation Map

| Doc | Purpose |
|---|---|
| [00-PROJECT-PLAN](docs/00-PROJECT-PLAN.md) | Full day-by-day plan (4 weeks) + 12-day fast track |
| [01-LAB-SETUP-GUIDE](docs/01-LAB-SETUP-GUIDE.md) | Install Ollama/LM Studio/GPT4All, models, benchmarks, lab VMs |
| [02-PROMPT-LIBRARY](docs/02-PROMPT-LIBRARY.md) | Prompt format standard + starter templates per phase |
| [03-PRIVACY-ETHICS-CHECKLIST](docs/03-PRIVACY-ETHICS-CHECKLIST.md) | Must-pass checklist before testing |
| [04-VALIDATION-FRAMEWORK](docs/04-VALIDATION-FRAMEWORK.md) | How we validate AI output & measure hallucination rate |

## Weekly Deliverables

| Week | Theme | Deliverables |
|---|---|---|
| 1 | AI Lab Setup & Prompt Engineering | AI lab setup guide, local model benchmarks, prompt library, privacy/ethics checklist |
| 2 | AI for Recon & Active Directory Analysis | AI-assisted AD analysis, generated scripts, validation notes, hallucination/accuracy review |
| 3 | AI for Web & Mobile Analysis | AI-assisted web/mobile findings, payload suggestions, code explanations, validated PoCs |
| 4 | AI-Assisted Reporting & Quality Assurance | Final AI-assisted VAPT report, human-edited report, hallucination check, reusable workflow/SOP, presentation |

## Current workbench: two local UI modes

Both modes serve the same deterministic four-track analyzer on loopback; they differ only in optional model enrichment. Historical deliverables and the separate legacy CLI tools remain available, but the web app disables the old PortSwigger URL importer and active solver routes.

```powershell
# Offline mode: localhost UI and Ollama on loopback only
python run_gui.py --mode local
# Open http://127.0.0.1:8000

# Demo mode: localhost UI, but a *separately approved* model request goes to OpenRouter
$env:OPENROUTER_API_KEY = '<set-your-key-in-this-terminal>'
python run_gui.py --mode openrouter-demo
# Open http://127.0.0.1:8002
```

The demo uses `baidu/ernie-5.5-flash-preview:free` through OpenRouter. The key stays in the server process. For every demo run, review the preview and approve the minimized payload (finding IDs, categories, severity and counts) before it is sent over HTTPS. The model never receives raw artifacts or evidence snippets through this mode. Without approval or a configured key, deterministic findings remain available without an external request. Do not use real client or third-party data in the demo. See [privacy checklist](docs/03-PRIVACY-ETHICS-CHECKLIST.md).

For current tests use `python -m unittest discover -s tests -p "test_*.py"`; UI checks are `python tests/verify_gui_playwright.py` and `python tests/verify_analysis_playwright.py` against a current local server. The dashboard's historical accuracy figures are not measurements of this updated analyzer.

## Quickstart

```powershell
# 1. Create a virtual environment and install dependencies
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. Confirm local Ollama and models
ollama list   # expected: llama3.2:3b and qwen2.5:3b

# 3. Run deterministic offline tests (no Ollama or network)
python -I -m unittest discover -s tests -p "test_solver_unit.py" -v
python -I -m unittest discover -s tests -p "test_gui_api.py" -v

# 4. Start the localhost AegisVAPT GUI in this terminal
python -I run_gui.py
```

The launcher prints a one-run session token. Open `http://127.0.0.1:8000` in that same local browser session; POST requests from the GUI use the injected token. For API smoke tests, use the GUI session or a local test client; do not expose the server to a LAN.

The historical `tests/test_gui_api_live.py` exercises a lab import route now disabled in this web app; it is not part of the current verification suite. OpenRouter transport is tested with mocks, not a real key or network request.

For a scan/review workflow, use artifacts you captured from your own lab:

```powershell
python -I scripts/ingest/nmap_to_context.py <your-nmap.xml> --out <context.txt>
python -I scripts/vapt_ai.py --template R1 --var-file nmap_xml_summary=<context.txt>
python -I scripts/reporting/calc_cvss.py "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

## Web GUI Studio (`run_gui.py`)

The same FastAPI app serves local mode on `127.0.0.1:8000` and OpenRouter demo mode on `127.0.0.1:8002`. Static assets are bundled. In demo mode, approving a preview authorizes one unchanged artifact run for at most five minutes; a changed input, replayed ticket, or expired preview requires another review. Only the displayed minimized categories/IDs/counts reach the provider. The deterministic assessment and citations never depend on that external call.

1. **Analyzer:** Paste/upload local Nmap, enumeration, BloodHound, HTTP, extracted Android source or a compiled **`.apk`**; view structured facts, evidence-linked findings and optional model enrichment.
2. **Engagements (v1.3):** Persistent SQLite workspaces with tabs for Overview (exposure index, severity mix, top risks), Add evidence (multi-file drop queue + live pipeline stepper), Findings (keyboard review, in-artifact evidence viewer), Artifacts, Attack paths and Report (Verified-only PDF/DOCX/MD).
   - APKs are read passively in-process (`scripts/ingest/apk_static.py`): binary `AndroidManifest.xml` is decoded and DEX bytecode is listed per class with source line numbers; nothing is installed, executed or sent anywhere.
   - `python run_gui.py --demo` starts on an empty, throw-away database; fresh demo files and the answer key are in [`demo-pack/`](demo-pack/README.md); the presentation script is [`docs/INSTRUCTOR-WALKTHROUGH.md`](docs/INSTRUCTOR-WALKTHROUGH.md).
3. **Dashboard:** Historical validation and benchmark charts; archived scores do not measure the updated analyzer.
4. **AD Attack Paths:** Fixture graph with directed path highlights and node details, not a live-domain claim.
5. **Reports & Export:** Historical report tools, CVSS, diff and PoC gallery; these exports are not generated automatically from a current analysis.

The old PortSwigger URL import and Port Solver remain disabled in both web modes.

## Ethics & Legal Notice

This project is an **educational deliverable** for the DEPI graduation program.
All testing is performed **only** against self-owned, isolated lab machines
(DVWA, OWASP Juice Shop, Metasploitable, intentionally-vulnerable AD labs, DIVA/InsecureBankv2 Android apps).

- No unrelated third-party system is targeted. The current web app does not import URLs or execute the historical PortSwigger Solver.
- Local mode uses loopback Ollama only. The separate OpenRouter demo serves its UI locally but inference is external after a per-run preview and approval; do not use it with real client data.
- The privacy/ethics checklist in [`docs/03-PRIVACY-ETHICS-CHECKLIST.md`](docs/03-PRIVACY-ETHICS-CHECKLIST.md) is mandatory and must pass before any test.
- Any real engagement would require explicit written authorization.

## License

No license file is currently included. Do not redistribute or reuse this repository until the owner selects and adds a license.
