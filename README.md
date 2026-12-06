# CYVEX | AI-Assisted VAPT Automation & Reporting Workflow

<img src="docs/assets/logo-cyvex.png" alt="CYVEX logo" width="88">

**DEPI Graduation Program — Project 5**

A privacy-first, human-in-the-loop workbench for deterministic, evidence-linked review of local recon, Active Directory, Android and HTTP artifacts. An optional, scope-guarded **Active Mode (v1.5)** can collect evidence with a fixed WSL tool chain only from explicitly authorized targets, then feed the generated files into the same review pipeline. Ollama is the default local model provider; a separate OpenRouter demo mode is available only with explicit per-run approval.

> **Core principle:** AI accelerates the analyst — it never replaces human validation.
> Every AI output (attack paths, payloads, scripts, report text) is **verified manually in an isolated lab** before it is trusted.

---

## Why local models?

| Benefit | Meaning |
|---|---|
| **Local inference** | Prompt data sent to Ollama is restricted to the configured loopback endpoint. |
| **Network scope** | Local artifact analysis and local model inference make no target contact. Legacy PortSwigger import/inspection/solver routes remain disabled. Active Mode (v1.5) is the only target-contact path and reaches only hosts inside the saved engagement scope after explicit authorization. The OpenRouter demo may make an approved inference request to the provider, never to a target. |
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
|    |-- lab_inspect.py                # Single-URL bounded read-only lab surface inspector
|    |-- port_solver.py                # Official-signal solve verification + secret redaction
|    |-- agentic_solver.py             # Evidence-driven Observe→Reason→Act→Verify loop
|    |-- evaluate_challenges.py        # 12-challenge DVWA/PortSwigger capture-based suite runner
|    |-- run_benchmarks.py             # 6-task x 2-model benchmark runner
|    |-- run_dvwa_pocs.py              # Live DVWA PoC & screenshot automation
|    |-- analysis_pipeline.py          # Two-stage pipeline: Stage 1 rules + Stage 2 local AI + grounding guard
|    |-- ingest/                       # Nmap, enum, BloodHound (+BFS), Burp, APK + active tool output
|    |-- generated/                    # Validated AI-generated PS1, Python, Frida JS
|    `-- reporting/                    # calc_cvss.py, diff_draft.py, PDF/DOCX/PPTX builders
|-- deliverables/                     # Final evaluated Week 2–4 reports, SOP & slides
|-- app/                              # Localhost FastAPI Web GUI (127.0.0.1:8000) + SQLite engagement store
|    |-- scope_guard.py                # Fail-closed per-engagement target scope matcher
|    `-- active_scan.py                # Fixed WSL argument-vector runner + full command audit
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
| **Presentation** | [`deliverables/CYVEX-DEPI-Project5-Defense.pptx`](deliverables/CYVEX-DEPI-Project5-Defense.pptx) | 21 slides organised by Week 1–4 (network & AD recon, web & mobile, reporting & QA) with Network, Web and Android rules tables, workbench screenshots, and Arabic speaker notes |
| **Infographic** | [`deliverables/infographic/AegisVAPT-Infographic.png`](deliverables/infographic/AegisVAPT-Infographic.png) | One-slide 16:9 project roadmap (PNG + PPTX). Built by `scripts/reporting/build_infographic.py` |
| **Instructor Walkthrough** | [`docs/INSTRUCTOR-WALKTHROUGH.md`](docs/INSTRUCTOR-WALKTHROUGH.md) | Arabic, timed 15-minute live-demo script with expected numbers, Q&A and troubleshooting |
| **Demo Pack** | [`demo-pack/README.md`](demo-pack/README.md) | Never-loaded evidence for a live demo: 2 APKs, Nmap, BloodHound, 6 HTTP captures, with an answer key asserted by tests |
| **CYVEX Workbench** | [`run_gui.py`](run_gui.py) | Two loopback UI modes; artifact analyzer / dashboard / graph / reports with session-token hardening. Legacy PortSwigger routes stay disabled; Active Mode (v1.5) is scope-guarded and fully audit-logged. |
| **Active Mode (v1.5)** | [`app/active_scan.py`](app/active_scan.py) | Scope + authorization + fixed WSL vectors + full audit. Network profile; Web chain (Katana/Arjun → Dalfox/sqlmap/Nikto/nuclei); AD chain (LDAP/SMB/DCOnly BloodHound/dc-only Certipy). Per-run AD secret redaction and original file:line bundles. |
| **Challenge Suite Eval** | [`deliverables/challenge-evaluation-results.md`](deliverables/challenge-evaluation-results.md) | 12/12 capture-based diagnoses across DVWA + PortSwigger patterns |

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

Both modes serve the same deterministic multi-track analyzer on loopback; they differ only in optional model enrichment. Historical deliverables and the separate legacy CLI tools remain available, but the web app keeps the old PortSwigger URL importer and solver routes disabled. Active Mode is a separate, opt-in collection path with its own scope and authorization gate.

```powershell
# Local mode: localhost UI and loopback Ollama inference
python run_gui.py --mode local
# Open http://127.0.0.1:8000

# Demo mode: localhost UI, but a *separately approved* model request goes to OpenRouter
$env:OPENROUTER_API_KEY = '<set-your-key-in-this-terminal>'
python run_gui.py --mode openrouter-demo
# Open http://127.0.0.1:8002
```

The demo uses `baidu/ernie-5.5-flash-preview:free` through OpenRouter. The key stays in the server process. For every demo run, review the preview and approve the minimized payload (finding IDs, categories, severity and counts) before it is sent over HTTPS. The model never receives raw artifacts or evidence snippets through this mode. Without approval or a configured key, deterministic findings remain available without an external request. Do not use real client or third-party data in the demo. See [privacy checklist](docs/03-PRIVACY-ETHICS-CHECKLIST.md).

For current tests use `python -m unittest discover -s tests -p "test_*.py"` (128 tests). UI checks are `python tests/verify_gui_playwright.py`, `python tests/verify_analysis_playwright.py` and `python tests/verify_active_ui_playwright.py` against a current local server. Active Mode adds `tests/test_active_ingest.py` (27), `tests/test_active_mode.py` (11), and `tests/test_active_web_ad.py` (11) for scope enforcement, redaction, Web/AD output parsing, cross-file BloodHound paths, and report audit. The Active UI check mocks only the scan stream; its local import and findings path are real. The dashboard's historical accuracy figures are not measurements of this updated analyzer.

## Active Mode (v1.5)

Active Mode is an optional collection path inside an engagement. It never starts without a saved scope and an explicit authorization confirmation.

- **Scope is per engagement.** One entry per line: an exact IP, CIDR, exact hostname, or an explicit `*.domain` wildcard that alone allows subdomains. A platform/lab value and the authorization checkbox are mandatory; both are stored with the engagement.
- **Two guards.** The fail-closed Scope Guard re-validates every target immediately before WSL execution and blocks out-of-scope hosts. Collected files then follow the normal **Stage 1 → optional local AI → Grounding Guard → analyst review → verified-only PDF/DOCX/MD** pipeline.
- **No arbitrary shell.** The browser cannot submit command strings. Tool names and arguments come from fixed templates and are passed as an argument vector to `wsl.exe --exec` with a per-tool timeout. Every attempted command, target, status, exit code and log path is written to the engagement audit trail, and imports are recorded as imports.
- **Network profile:** `subfinder` → `httpx` (`httpx-toolkit`, ProjectDiscovery, not Python `httpx`) → `nmap -sV -sC` → classic `enum4linux` only when TCP/445 is open. Discovery never expands authorization: subfinder hosts pass to httpx only after exact/wildcard matching or full resolution inside an authorized CIDR.
- **Web chain:** WhatWeb/WAFW00F fingerprints → FQDN-scoped Katana (or Gospider for FQDN targets) → ffuf → Arjun with a bounded small wordlist → Dalfox, sqlmap level 1/risk 1, Nikto and nuclei. Redirect following and blind OOB/interactsh are disabled. Only valid non-credential Arjun parameters are forwarded to injection tools; Dalfox v3 `data` results and exit-status 1 are handled correctly. Crawlers, parameters and fingerprints stay Info; only explicit scanner evidence becomes a vulnerability finding.
- **AD chain:** enum4linux-ng, SMBMap with `--no-write-check`, ldapdomaindump, BloodHound **DCOnly**, Certipy **-dc-only**, and standard DNSRecon records. BloodHound pins DC, GC and nameserver to the scoped target instead of connecting to every domain computer. Multi-file LDAP/BloodHound bundles retain each original `file:line`, and BloodHound bundles feed the engagement Attack paths graph.
- **AD credentials stay per-run.** Domain/username/password are never stored in the engagement. Passwords use a secret request type, are removed from command display, live output, audit trails and reports as `[REDACTED]`, and are cleared from the browser field after the run. BloodHound/Certipy require domain + username + password; LDAP/SMB enumeration may run anonymously.
- **Separate collection badge.** Findings from this path keep `Active` alongside `Deterministic` / `AI-Enriched` in the findings source filter and report source column; it does not replace them.
- **Reports carry the Rules of Engagement:** recorded platform, authorization timestamp, authorized scope, and the command/import audit table in PDF, DOCX and Markdown.
- **Hexstrike / saved output import.** The **Active scan** tab imports any supported Web/network/AD artifact (Nmap, nuclei, sqlmap, Dalfox, Katana, Arjun, Nikto, WhatWeb/WAFW00F, enum4linux-ng, SMBMap, Certipy, DNSRecon, BloodHound or ldapdomaindump JSON). That path executes no command and needs no MCP connection; it is audited and parsed by the same Stage 1 path.

Prerequisite for direct scans: a WSL distribution exposing `nmap subfinder httpx-toolkit enum4linux enum4linux-ng ffuf sqlmap nuclei dalfox katana gospider arjun nikto whatweb wafw00f smbmap ldapdomaindump bloodhound-python certipy-ad dnsrecon`. The tab's tool inventory checks the actual binaries. Gospider upstream does not accept IP/localhost targets, so it is skipped with a clear FQDN requirement instead of failing silently.

For a real loopback Web smoke test, run `python3 lab/active_web_lab.py 8765` inside WSL, then authorize `127.0.0.1` and scan `http://127.0.0.1:8765/`. The intentionally vulnerable fixture binds only to loopback and includes reflected XSS plus an injectable SQLite item endpoint.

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

# 4. (Optional) Confirm the Active Mode tool inventory inside WSL
wsl.exe --exec which nmap subfinder httpx-toolkit enum4linux enum4linux-ng ffuf sqlmap nuclei dalfox katana gospider arjun nikto whatweb wafw00f smbmap ldapdomaindump bloodhound-python certipy-ad dnsrecon

# 5. Start the localhost CYVEX GUI in this terminal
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
2. **Engagements (v1.5):** Persistent SQLite workspaces with tabs for Overview (exposure index, severity mix, top risks, Active count), Add evidence (multi-file drop queue + live pipeline stepper), Active scan (authorization/scope, fixed-tool run, Hexstrike import, Rules of Engagement audit), Findings (keyboard review, in-artifact evidence viewer), Artifacts, Attack paths and Report (Verified-only PDF/DOCX/MD).
   - APKs are read statically in-process (`scripts/ingest/apk_static.py`): binary `AndroidManifest.xml` is decoded and DEX bytecode is listed per class with source line numbers; nothing is installed, executed or sent anywhere.
   - `python run_gui.py --demo` starts on an empty, throw-away database; fresh demo files and the answer key are in [`demo-pack/`](demo-pack/README.md); the presentation script is [`docs/INSTRUCTOR-WALKTHROUGH.md`](docs/INSTRUCTOR-WALKTHROUGH.md).
3. **Dashboard:** Historical validation and benchmark charts; archived scores do not measure the updated analyzer.
4. **AD Attack Paths:** Directed path highlights and node details from the bundled fixture or a scope-pinned BloodHound bundle; uncollected properties are never inferred as live-domain facts.
5. **Reports & Export:** Historical report tools, CVSS, diff and PoC gallery; these exports are not generated automatically from a current analysis.

The old PortSwigger URL import and Port Solver remain disabled in both web modes. Active Mode does not re-enable them: it runs only the fixed tool vectors above against the saved scope.

## Ethics & Legal Notices

This project is an **educational deliverable** for the DEPI graduation program.
All testing is performed **only** against self-owned, isolated lab machines
(DVWA, OWASP Juice Shop, Metasploitable, intentionally-vulnerable AD labs, DIVA/InsecureBankv2 Android apps)
or, in Active Mode, targets explicitly listed in a saved engagement scope on an authorized platform
(private lab, TryHackMe, Hack The Box or another environment you are permitted to test).

- No unrelated third-party system is targeted. Legacy PortSwigger URL import and solver routes remain disabled; Active Mode only executes fixed, non-destructive collection tools against the saved, explicitly authorized scope.
- Active Mode requires a recorded platform and authorization confirmation. The Scope Guard blocks out-of-scope targets before WSL starts, and every command or import is preserved in the report's Rules of Engagement audit.
- Local mode uses loopback Ollama only. The separate OpenRouter demo serves its UI locally but inference is external after a per-run preview and approval; do not use it with real client data.
- The privacy/ethics checklist in [`docs/03-PRIVACY-ETHICS-CHECKLIST.md`](docs/03-PRIVACY-ETHICS-CHECKLIST.md) is mandatory and must pass before any test.
- Any real engagement would require explicit written authorization.

## License
##f#nsrngbsnlfkbnslknbklsn
No license file is currently included. Do not redistribute or reuse this repository until the owner selects and adds a license.
