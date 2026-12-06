# Complete Deep-Dive Technical Guide: The Web Application VAPT Module (AegisVAPT)

> **Scope of this Document:** Everything about the **Web (`http`) track** in the **AI-Assisted VAPT Automation & Reporting Workflow (DEPI Project 5 — AegisVAPT v1.3)** — how it is designed and implemented at the code level, how every parser, regex rule, CVSS calculation, AI enrichment guard, prompt template, live DVWA automation script, PortSwigger solver, API endpoint, database table, and automated test works.

---

## Table of Contents

1. [Executive Overview & Where Web Fits in the Platform](#1-executive-overview--where-web-fits-in-the-platform)
2. [Complete Web-Related File Map](#2-complete-web-related-file-map)
3. [End-to-End Architecture & Data Flows](#3-end-to-end-architecture--data-flows)
4. [Stage 1 Deterministic HTTP Engine (`burp_to_context.py`) — Line-by-Line Deep Dive](#4-stage-1-deterministic-http-engine-burp_to_contextpy--line-by-line-deep-dive)
5. [Complete Catalog of All 18 Web Vulnerability Rules & Detection Logic](#5-complete-catalog-of-all-18-web-vulnerability-rules--detection-logic)
6. [Unified Finding Schema, CVSS v3.1 Engine & Precision / Zero-False-Positive Design](#6-unified-finding-schema-cvss-v31-engine--precision--zero-false-positive-design)
7. [Stage 2 Local AI Enrichment & 5-Gate Grounding Guard (`analysis_pipeline.py` & `vapt_ai.py`)](#7-stage-2-local-ai-enrichment--5-gate-grounding-guard-analysis_pipelinepy--vapt_aipy)
8. [The Web Prompt Library (`prompts/web/` — W1–W5 & PS1)](#8-the-web-prompt-library-promptsweb--w1w5--ps1)
9. [Complete Tooling Inventory (Lab, Capture, AI, Workbench & Reporting)](#9-complete-tooling-inventory-lab-capture-ai-workbench--reporting)
10. [Live DVWA PoC Automation & Historical PortSwigger Solvers](#10-live-dvwa-poc-automation--historical-portswigger-solvers)
11. [FastAPI Backend, SQLite Persistence & SPA Frontend Integration](#11-fastapi-backend-sqlite-persistence--spa-frontend-integration)
12. [Measured Results: 12-Challenge Suite, Demo Pack Answer Key & Real Hallucinations Caught](#12-measured-results-12-challenge-suite-demo-pack-answer-key--real-hallucinations-caught)
13. [Hands-On Commands: How to Run, Test & Demo the Web Part](#13-hands-on-commands-how-to-run-test--demo-the-web-part)
14. [Defense & Instructor Q&A Cheat Sheet (Web Specialist)](#14-defense--instructor-qa-cheat-sheet-web-specialist)

---

## 1. Executive Overview & Where Web Fits in the Platform

**AegisVAPT** is a **privacy-first, offline-first, human-in-the-loop (HITL)** Vulnerability Assessment and Penetration Testing (VAPT) workbench covering **five evidence tracks**:

| Track ID | Domain | Primary Parser / Rule Engine |
|---|---|---|
| `nmap` | Network Reconnaissance | `scripts/ingest/nmap_to_context.py` |
| `enum` | SMB / LDAP / Banner Enumeration | `scripts/ingest/enum_to_context.py` |
| `bloodhound` | Active Directory Attack Paths (BFS) | `scripts/ingest/bloodhound_to_context.py` |
| `mobile` | Android APK / Manifest / Java / Kotlin | `scripts/ingest/apk_static.py` + `mobile_to_context.py` |
| **`http`** | **Web Application (Raw HTTP & Burp XML)** | **`scripts/ingest/burp_to_context.py`** |

### Core Design Principles Governing the Web Module

1. **Passive & Offline-First Workbench (Zero Unwanted Target Contact):**
   - In the current AegisVAPT v1.3 Web GUI (`app/main.py`), web analysis works **100% offline** on captured HTTP artifacts (raw `.http`/`.txt` transcripts or Burp Suite XML `<items>` exports).
   - No live scanning, crawling, or automated exploitation runs from the GUI. Legacy network-active web routes (`/api/lab/import`, `/api/lab/inspect`, `/api/port-solver/solve`) are explicitly disabled and return **HTTP `403`** before any network I/O occurs (Privacy Rules `P2c` & `P3`).
2. **Two-Stage Analysis Architecture (Deterministic First, AI Second):**
   - **Stage 1 (Deterministic Rule Engine):** Parses raw HTTP / Burp XML, pairs requests with responses, extracts every user-controlled input parameter (query, form body, JSON, XML, cookies), correlates attack payloads with concrete server-side proof in responses, computes deterministic CVSS v3.1 scores, redacts secrets, and binds every finding to exact `file:line` citations — all in **< 200 ms** with **zero LLM involvement**.
   - **Stage 2 (Optional Local AI Enrichment + Grounding Guard):** A locally hosted Ollama LLM (`qwen2.5:3b` on `127.0.0.1:11434`) rewrites and improves `impact`, `remediation`, and complementary `OWASP` tags one finding at a time over live Server-Sent Events (SSE). Every AI output passes through a strict **5-Gate Grounding Guard** that rejects any fabricated IP, port, file, line number, CVE, or exploitation claim.
3. **Human-in-the-Loop (HITL) Validation (`L1–L4`):**
   - *"An AI claim is not a finding. A finding is an AI claim that survived validation."*
   - In the SQLite engagement workflow, findings start as `Pending`. An analyst reviews them (`Verified`, `Needs Edit`, or `Hallucination`) with an inline artifact source viewer. **Only `Verified` findings are exported** into the final Markdown/PDF/DOCX report.
4. **Two Complementary Web Workflows Supported in the Repo:**
   - **Workflow A (Current Workbench Pipeline):** Upload/paste HTTP captures or Burp XML into AegisVAPT GUI (`http://127.0.0.1:8000`) → Stage 1 deterministic detection → Stage 2 guarded AI enrichment → Analyst review → Verified-only report export.
   - **Workflow B (CLI Lab & Prompt Engineering Workflow):** Capture live DVWA traffic (`scripts/run_dvwa_pocs.py` or Burp Suite) → convert to `[http:line N]` context (`burp_to_context.py`) → run local LLM prompt templates `W1`–`W5` / `PS1` via `scripts/vapt_ai.py` (with `--cross-check`) → verify approved payloads live in DVWA → capture Playwright screenshots → log every AI claim in `deliverables/validation-log.md`.

---

## 2. Complete Web-Related File Map

Every file in the repository that implements, prompts, tests, or documents the Web part:

| Category | File Path | Role & Key Components |
|---|---|---|
| **Core HTTP Engine** | `scripts/ingest/burp_to_context.py` | Stage 1 HTTP/Burp XML parser, transaction pairer, parameter extractor, JWT decoder, secret redactor, and all 18 deterministic vulnerability rules (`analyze_http`, `_split_messages`, `_burp_items`, `_params`, `_jwt_flags`, `_safe_snippet`, `format_http_context`). |
| **Shared Finding & CVSS Model** | `scripts/ingest/finding_common.py` | Unified finding builder (`make_finding`), FIRST.org CVSS v3.1 engine (`cvss31`, `vector`, `rating`), confidence enum (`Confirmed`, `Firm`, `Review Candidate`), secret redaction (`redact`), severity sorting. |
| **Two-Stage Pipeline & Guard** | `scripts/analysis_pipeline.py` | Auto-detection (`detect_type`), Stage 1 extraction & citation verification (`extract`), Stage 2 SSE streaming (`enrich_stream`), 5-Gate Grounding Guard (`validate_finding_enrichment`, `_ungrounded_references`, `EXPLOIT_CLAIM`), minimized cloud preview (`external_preview`). |
| **Local LLM Runner** | `scripts/vapt_ai.py` | Privacy Gate P1 (`validate_local_url` restricted to loopback), 7-field prompt loader/renderer (`find_template`, `parse_prompt_template`, `render_prompt`), Ollama sync/streaming clients (`call_ollama`, `stream_ollama`, `synthesize_facts`), opt-in OpenRouter demo adapter (`call_openrouter`). |
| **Web Prompt Templates** | `prompts/web/W1-burp-request-explainer.md` | Explains HTTP endpoint, parameters, auth/session, and top 3 candidate vuln classes with `[http:line N]` citations. |
| | `prompts/web/W2-payload-suggester.md` | Proposes 5 non-destructive lab PoC payloads with parameter citations, rationale, and observable indicators. |
| | `prompts/web/W3-response-analysis.md` | Analyzes HTTP responses for SQL/filesystem errors, version leaks, unencoded reflections, and missing headers. |
| | `prompts/web/W4-poc-writeup.md` | Converts manually validated PoC notes into a structured report section. |
| | `prompts/web/W5-payload-safety-review.md` | Mandatory pre-execution safety gate (`APPROVE` / `REJECT` / `MODIFY`) enforcing non-destructive lab testing. |
| | `prompts/web/PS1-portswigger-lab-analyst.md` | Grounded passive analysis of PortSwigger lab surface with strict Consistency Gate (`UNKNOWN` propagation) and exact CVSS 3.1 format. |
| **Live DVWA PoC Runner** | `scripts/run_dvwa_pocs.py` | Playwright + `requests` script that initializes live DVWA (`low` security), executes 5 live PoCs (SQLi, Reflected XSS, Stored XSS, CMDi, LFI), saves redacted HTTP captures, and takes 5 full-page PoC screenshots. |
| **12-Challenge Evaluator** | `scripts/evaluate_challenges.py` | Runs all 12 local DVWA + PortSwigger `.http` fixtures through `/api/analyze` (`W1` + `qwen2.5:3b`) and checks keyword + line citation accuracy. |
| **Scoped Lab HTTP Transport** | `scripts/safe_lab_http.py` | Hardened `requests.Session` subclass (`ScopedLabSession`) pinned strictly to HTTPS `*.web-security-academy.net:443`, no redirects, max 16 requests, 2 MiB response cap, 64 KiB body cap, header allowlist. |
| **Passive Lab Inspector** | `scripts/lab_inspect.py` | Single-URL passive `GET` HTML parser (`_SurfaceParser`) extracting forms, inputs, links, scripts, query params, and headers for `PS1`. |
| **Playbook PortSwigger Solver** | `scripts/port_solver.py` | 12 lab-specific PortSwigger strategies + authoritative solve banner detector (`_congratulated`), WAF detector (`_waf_rejected`), and secret redactors. |
| **Agentic LLM Solver** | `scripts/agentic_solver.py` | `Observe → Reason → Act → Verify` loop driven by local Ollama with observed-path gating, `ENCODE_XML:` tool-use, explicit state-change consent, and 5-step human walkthrough generation. |
| **Web GUI Backend & DB** | `run_gui.py`, `app/main.py`, `app/db.py` | Loopback FastAPI server (`127.0.0.1:8000` / `:8002`), CSRF/Host/Origin/session-token middleware, SQLite WAL engagement database, SSE Stage 2 streaming, Show-in-Artifact source viewer, Verified-only report export. |
| **Web GUI Frontend** | `app/static/index.html`, `app/static/app.js`, `app/static/styles.css` | Offline SPA with Analyzer, Engagements (Overview, Add Evidence batch queue, Findings keyboard review, Artifacts, Report), Dashboard, AD Graph, and Reports views. |
| **Reporting & CVSS** | `scripts/reporting/calc_cvss.py`, `engagement_report.py`, `build_vapt_report.py`, `diff_draft.py` | Deterministic CVSS 3.1 calculator, Verified-only Markdown renderer, Playwright PDF & `python-docx` DOCX builder, and AI-vs-Human diff analyzer. |
| **Challenge Samples (12)** | `lab/challenge-samples/dvwa/*.http` (6) & `lab/challenge-samples/portswigger/*.http` (6) | 12 realistic HTTP request/response fixtures covering SQLi (UNION & cookie error-based), Reflected/Stored XSS, CMDi, LFI, CSRF, SSRF, XXE, SSTI, IDOR, and JWT `alg=none`. |
| **Demo Pack Fixtures (6)** | `demo-pack/web/01..06-*.http` | 6 synthetic fresh-demo HTTP captures (5 vulnerable + 1 fully hardened zero-finding control) with test-asserted answer key in `demo-pack/README.md`. |
| **Automated Tests** | `tests/test_engine_quality.py`, `test_pipeline_quality.py`, `test_solver_unit.py`, `test_apk_and_demo_pack.py`, `test_gui_api.py`, `test_engagements.py` | Full offline unit & integration test suites asserting exact rules, line numbers, severities, redactions, grounding guard rejections, and zero-false-positive controls. |
| **Deliverables & Evidence** | `deliverables/week3-web-mobile-analysis.md`, `challenge-evaluation-results.md`, `validation-log.md`, `vapt-report-human-edited.md`, `assets/poc-01..05-*.png` | Week 3 live DVWA analysis, 12/12 challenge eval, anti-hallucination audit log, final report findings (`F-04`–`F-07`), and 5 live PoC screenshots. |

---

## 3. End-to-End Architecture & Data Flows

### 3.1 Workflow A — AegisVAPT Workbench Offline Two-Stage Pipeline (Primary Flow)

```mermaid
flowchart TD
    A["Analyst Input<br/>(.http / .txt / Burp XML / Paste / Sample)"] --> B["FastAPI Ingestion & Guards<br/>(app/main.py: Session Token, Origin/Host, <=2 MiB, No Null Bytes)"]
    B --> C["Auto-Detection<br/>(analysis_pipeline.detect_type -> 'http')"]
    C --> D["Stage 1: Deterministic HTTP Engine<br/>(burp_to_context.analyze_http)"]
    D --> D1["Message Splitting / Burp XML Decoding<br/>(DTD/XXE Rejected)"]
    D1 --> D2["Parameter Extraction<br/>(Query, Form, JSON, XML, Cookies, JWTs)"]
    D2 --> D3["18 Deterministic Rules + Payload-to-Response Correlation"]
    D3 --> D4["Secret Redaction (_safe_snippet) + CVSS 3.1 (finding_common)"]
    D4 --> E["Stage 1 Grounding Verifier<br/>(Verify every snippet matches exact file:line, SHA-256 ID)"]
    E --> F[("SQLite Persistence (app/db.py)<br/>Saved BEFORE any AI call<br/>SHA-256 Artifact Deduplication")]
    F --> G{"Stage 2 AI Enabled?"}
    G -- "Off / Offline" --> K["Findings Ready in UI<br/>(Status: Pending, Source: Deterministic)"]
    G -- "Local Ollama (127.0.0.1:11434)" --> H["enrich_stream() + stream_ollama()<br/>Per-Finding SSE Token Stream<br/>(Top N Findings, Structured JSON Schema)"]
    H --> I["5-Gate Grounding Guard<br/>(validate_finding_enrichment)"]
    I -- "Pass" --> J["Update impact / remediation / OWASP<br/>(Source: AI-Enriched, Only if Pending)"]
    I -- "Reject / Timeout / Unreachable" --> K
    J --> K
    K --> L["Human-in-the-Loop Review<br/>(V=Verified, E=Needs Edit, H=Hallucination<br/>Show-in-Artifact Line Viewer)"]
    L --> M["Verified-Only Export<br/>(engagement_report.py -> MD / PDF / DOCX)"]
```

### 3.2 Workflow B — Live Lab CLI & Prompt-Engineering Workflow (Week 3 DVWA Flow)

```mermaid
flowchart LR
    T1["Live DVWA in Kali WSL2<br/>(Apache + PHP + MariaDB)"] --> T2["Capture Traffic<br/>(Burp Suite or run_dvwa_pocs.py)"]
    T2 --> T3["Line-Cited Context<br/>(burp_to_context.py -> [http:line N])"]
    T3 --> T4["vapt_ai.py --template W1 / W3<br/>(Local Ollama qwen2.5:3b & llama3.2:3b)"]
    T4 --> T5["vapt_ai.py --template W2<br/>(Non-Destructive Payload Suggestions)"]
    T5 --> T6["Mandatory Safety Gate<br/>(W5: APPROVE / REJECT / MODIFY)"]
    T6 --> T7["Human Sign-Off & Live Verification<br/>(DVWA + Playwright PoC Screenshots)"]
    T7 --> T8["Validation Log (L1–L4)<br/>& W4 / RP1 PoC Write-Up"]
```

---

## 4. Stage 1 Deterministic HTTP Engine (`burp_to_context.py`) — Line-by-Line Deep Dive

`scripts/ingest/burp_to_context.py` (611 lines, zero external dependencies — pure Python standard library) is the heart of the Web track. It serves two roles:
1. **CLI Context Formatter (`format_http_context`)**: Converts any raw HTTP file into line-cited `[http:line N]` blocks (capped at `max_lines=180` by default) for feeding grounded prompts (`W1`–`W5`) via `vapt_ai.py`.
2. **Deterministic Analyzer (`analyze_http`)**: Parses raw HTTP captures and Burp Suite XML exports into structured `facts`, line-cited `findings`, and coverage `warnings`.

### 4.1 Step 1 — How HTTP Artifacts Are Auto-Detected

In `scripts/analysis_pipeline.py` (`detect_type`, lines 23–62):
1. Strips BOM/whitespace and strips XML preambles (`<?xml ...?>`, `<?xml-stylesheet ...?>`, `<!DOCTYPE ...>`, `<!-- ... -->`).
2. If the stripped XML root starts with **`<items`**, it routes directly to **`http`** (Burp Suite XML export).
3. If the text starts with an HTTP request line matching `^(?:GET|POST|HEAD|PUT|PATCH|DELETE|OPTIONS)\s+\S+\s+HTTP/` or a response line matching `^HTTP/\d`, OR if the filename ends with **`.http`**, it routes to **`http`**.
4. On the frontend (`app/static/app.js`, line 349), a matching client-side detector displays a live **`HTTP capture`** badge as soon as the analyst pastes raw HTTP text.

### 4.2 Step 2 — Parsing Both Burp Suite XML and Raw HTTP Transcripts

#### A. Burp Suite XML Parsing (`_burp_items`, lines 47–70)
When input starts with `<items` or `<?xml`:
1. **Self-Protection Against XXE:** Immediately rejects any input containing `<!DOCTYPE` or `<!ENTITY` (`raise ValueError("DTD/entities are not permitted in Burp XML")`) before invoking `xml.etree.ElementTree.fromstring()`.
2. Validates the root tag is `<items>`.
3. Iterates through every `<item>` (1-indexed) and extracts `<request>` and `<response>`:
   - If the element has attribute `base64="true"`, it strictly decodes Base64 (`base64.b64decode(value, validate=True).decode("utf-8", errors="replace")`).
   - Normalizes `\r\n` to `\n`.
   - Assigns virtual evidence filenames: `{filename}#item-{index}:request` and `{filename}#item-{index}:response`.
   - **Why virtual filenames matter:** Because Burp XML base64-encodes HTTP messages onto single XML lines, citing raw XML line numbers would be meaningless. Instead, both `burp_to_context.py` and `analysis_pipeline.py` (`extract()`, lines 91–94) decode the Burp `<item>` messages and verify every cited line number against the **decoded HTTP lines**!

#### B. Raw HTTP Parsing & Multi-Transaction Pairing (`_split_messages`, lines 197–235)
When input is a raw text/HTTP capture (single or multiple transactions):
1. Normalizes line endings (`\r\n` and `\r` → `\n`).
2. Scans lines tracking `prev_blank`. Recognizes explicit separator lines matching `=+\s*(?:REQUEST|RESPONSE)\s*=+` (such as `=== RESPONSE ===` generated by `run_dvwa_pocs.py` and used in all challenge/demo `.http` files).
3. Whenever a line follows a blank line (or separator) and matches:
   - **Request line:** `^[A-Z]{3,10} \S+ HTTP/\d(?:\.\d)?\s*$`
   - **Response line:** `^HTTP/\d(?:\.\d)?\s+\d{3}\b`
   it records a new message boundary `(line_index, "req" | "resp")`.
4. Trims trailing blank lines and separator lines from each block, parses each block via `_parse_message(block, start_line=i+1, filename)` so **1-based file line numbers are preserved verbatim** across the entire file!
5. Pairs messages sequentially into `(request, response)` tuples:
   - Request followed by Response → `(req, resp)`
   - Request followed by another Request (no response captured) → `(req, {})` (triggers coverage warning: `"No response: response-dependent checks (headers/cookies/reflection) were not assessed."`)
   - Response with no preceding Request → `({}, resp)`

#### C. Individual Message Anatomy (`_parse_message`, lines 26–44)
For every HTTP request or response, `_parse_message` extracts:
- `start`: First line (e.g., `GET /search?q=... HTTP/1.1` or `HTTP/1.1 200 OK`)
- `start_line`: Exact 1-based line number of the start line in the file
- `headers`: Dictionary mapping lowercased header name → list of values (preserves duplicate headers like multiple `Set-Cookie` lines)
- `header_lines`: Dictionary mapping lowercased header name → list of exact 1-based line numbers (parallel to `headers`)
- `body`: Everything after the first blank line
- `body_start`: Exact 1-based line number of the first body line
- `lines`: All raw lines of this message (used for exact snippet extraction)

### 4.3 Step 3 — Extracting All User-Controlled Inputs (`_params`, lines 238–268)

The engine extracts every user-controlled input along with its **location** and **exact source line**:

| Input Location | How It Is Extracted | Source Line Recorded |
|---|---|---|
| **`query`** | `urllib.parse.parse_qsl(url.query, keep_blank_values=True)` | `request["start_line"]` (the request line) |
| **`body`** (form) | When `Content-Type` contains `x-www-form-urlencoded` OR body matches `[\w.\-%+]+=[^\n]*` | Exact line inside body containing `key=` (falls back to `body_start`) |
| **`json`** | When `Content-Type` contains `json`; parses JSON dict and extracts all primitive values (`str`, `int`, `float`, `bool`) | Exact line inside body containing `"key"` (falls back to `body_start`) |
| **`xml`** | When `Content-Type` contains `xml` and body is non-empty; emits single entry `name="<xml body>"` | `request["body_start"]` |
| **`cookie`** | Parses every `Cookie:` header split on `;` into `key=value` pairs | Exact `Cookie:` header line from `header_lines["cookie"]` |

> **Important detail:** Before running rules, non-XML parameter values are URL-decoded via `unquote_plus(p["value"])` (line 326), so URL-encoded payloads like `%3Cscript%3Ealert(1)%3C%2Fscript%3E` or `1%27+UNION+SELECT...` or `127.0.0.1%3B+id` are accurately inspected while still citing the original request line!

### 4.4 Step 4 — Authentication Detection & Transaction Facts (`analyze_http`, lines 296–318)

For every transaction, the engine computes:
- **`host`**: From `Host` request header.
- **`scheme`**: From absolute request URI if present; otherwise `"https"` if `host` ends with `:443`; otherwise `None` (so it does not falsely assume HTTP or HTTPS when ambiguous).
- **`authenticated` (`authed`)**: `True` if any request cookie matches `SESSION_COOKIE` (`sess|sid$|^sid|auth|token|jwt|login|remember|^id$|connect\.sid|asp\.net|jsession|phpsess`) **OR** an `Authorization` header is present.
  - **Crucial CVSS Impact:** `pr = "L" if authed else "N"`. Authenticated transactions automatically compute CVSS vectors with `PR:L` (Privileges Required: Low, e.g., **8.8 High** for SQLi/CMDi), whereas unauthenticated transactions use `PR:N` (Privileges Required: None, e.g., **9.8 Critical**).
- **`asset`**: Formatted as `"{METHOD} {host}{path}"` (e.g., `POST 127.0.0.1/dvwa/vulnerabilities/exec/`).
- **`norm_path`**: URL-decoded path with repeated slashes collapsed (`//` → `/`).
- **`facts.transactions` & `facts.summary`**: Stores clean structured metadata (method, host, scheme, path, query_params, parameters, request_headers, cookie *names only — never values*, set_cookie *names only*, status, response_content_type, response_headers, response_body_length, reflections list) for UI tables and Stage 2 AI context.

### 4.5 Step 5 — Automatic Secret Redaction (`_safe_snippet`, lines 119–140)

To comply with Privacy Rules `P5`/`P6` while still showing attack payloads clearly as evidence, `_safe_snippet(line)` runs on **every single evidence snippet** emitted by the HTTP engine:

1. **Authorization Headers:** Replaces credentials after `Authorization: Bearer|Basic|Token` with `[REDACTED]`.
2. **Cookies & Set-Cookie Headers:** For every `name=value` pair, if `name` matches `SESSION_COOKIE` OR `value` starts with `eyJ` (JWT), replaces the value with `[REDACTED]`, while preserving non-secret cookie attributes (`Path=/; HttpOnly; ...`) and non-session cookies (like `TrackingId=...` SQLi payloads!).
3. **JSON Secret Fields (`SECRET_JSON`):** Masks values of JSON keys matching `api_key`, `apikey`, `password`, `passwd`, `secret`, `token`, `session`, `private_key`, `credential`.
4. **Inline Query/Form Secrets:** Masks `api_key=`, `access_token=`, `auth_token=`, `secret=`, `session=`, `sessionid=` values.
5. **Raw JWTs Anywhere in Line:** Replaces any `eyJ[A-Za-z0-9_-]{8,}.payload.sig` with `[REDACTED-JWT]`.
6. **Length Cap & Windowing (`_evidence`):** Caps snippets at 300 characters; if a raw line exceeds 280 chars and a `marker` is provided, slices a window starting 100 chars before the marker so the proof stays visible.

---

## 5. Complete Catalog of All 18 Web Vulnerability Rules & Detection Logic

`scripts/ingest/burp_to_context.py` implements **18 distinct deterministic rules** (15 primary vulnerability/hygiene rules + 3 low-confidence review indicator rules when a payload is observed without server-side proof).

### 5.1 Master Summary Table

| # | Rule ID | Vulnerability Class | CWE / OWASP | Confidence | CVSS v3.1 Vector(s) | Score & Severity |
|---|---|---|---|---|---|---|
| 1 | `HTTP-SQLI` (Error) | Error-Based SQL Injection | `CWE-89 / OWASP A03:2021` | `Firm` | `AV:N/AC:L/PR:{L\|N}/UI:N/S:U/C:H/I:H/A:H` | **8.8 High** (authed) / **9.8 Critical** (unauthed) |
| 2 | `HTTP-SQLI` (UNION) | UNION-Based SQL Injection (Data Extracted) | `CWE-89 / OWASP A03:2021` | `Confirmed` | `AV:N/AC:L/PR:{L\|N}/UI:N/S:U/C:H/I:H/A:H` | **8.8 High** (authed) / **9.8 Critical** (unauthed) |
| 3 | `HTTP-CMDI` | OS Command Injection | `CWE-78 / OWASP A03:2021` | `Confirmed` | `AV:N/AC:L/PR:{L\|N}/UI:N/S:U/C:H/I:H/A:H` | **8.8 High** (authed) / **9.8 Critical** (unauthed) |
| 4 | `HTTP-LFI` | Path Traversal / Local File Inclusion | `CWE-22 / CWE-98 / OWASP A01:2021` | `Confirmed` | `AV:N/AC:L/PR:{L\|N}/UI:N/S:U/C:H/I:N/A:N` | **6.5 Medium** (authed) / **7.5 High** (unauthed) |
| 5 | `HTTP-PATH-INDICATOR` | File-Path Payload (Unproven) | `CWE-22` | `Review Candidate` | *(no vector, capped)* | **Low** |
| 6 | `HTTP-XXE` | XML External Entity (XXE) — File Disclosed | `CWE-611 / OWASP A05:2021` | `Confirmed` | `AV:N/AC:L/PR:{L\|N}/UI:N/S:U/C:H/I:N/A:N` | **6.5 Medium** (authed) / **7.5 High** (unauthed) |
| 7 | `HTTP-XXE-INDICATOR` | XXE Payload in XML Body (Unproven) | `CWE-611` | `Review Candidate` | *(no vector, capped)* | **Low** |
| 8 | `HTTP-SSRF` | Server-Side Request Forgery (Internal Fetch) | `CWE-918 / OWASP A10:2021` | `Firm` | `AV:N/AC:L/PR:{L\|N}/UI:N/S:C/C:H/I:L/A:N` | **8.5 High** (authed) / **9.3 Critical** (unauthed) |
| 9 | `HTTP-SSRF-INDICATOR` | URL-Valued Input (SSRF Candidate) | `CWE-918` | `Review Candidate` | *(no vector, capped)* | **Low** |
| 10 | `HTTP-SSTI` | Server-Side Template Injection | `CWE-1336 / OWASP A03:2021` | `Confirmed` | `AV:N/AC:L/PR:{L\|N}/UI:N/S:U/C:H/I:H/A:H` | **8.8 High** (authed) / **9.8 Critical** (unauthed) |
| 11 | `HTTP-XSS` | Reflected XSS / Stored XSS Candidate | `CWE-79 / OWASP A03:2021` | `Firm` | `AV:N/AC:L/PR:{L\|N}/UI:R/S:C/C:L/I:L/A:N` | **5.4 Medium** (Stored) / **6.1 Medium** (Reflected) |
| 12 | `HTTP-SECRET-IN-URL` | Sensitive Values in URL Query String | `CWE-598` | `Firm` | `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` | **3.7 Low** |
| 13 | `HTTP-IDOR` | Possible Insecure Direct Object Reference | `CWE-639 / OWASP A01:2021` | `Review Candidate` | `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **6.5 Medium** |
| 14 | `HTTP-CSRF` | Cross-Site Request Forgery (State Change) | `CWE-352 / OWASP A01:2021` | `Firm` (foreign Referer) / `Review Candidate` | `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` | **6.5 Medium** |
| 15 | `HTTP-JWT-NONE` | JWT `alg=none` Accepted / Advertised | `CWE-347 / OWASP A07:2021` | `Confirmed` (privileged 2xx/3xx) / `Review Candidate` | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` (confirmed) | **9.1 Critical** (confirmed) / **Medium** (unproven) |
| 16 | `HTTP-JWT-EXP` | JWT Without `exp` Claim | `CWE-613` | `Firm` | *(no vector, capped)* | **Low** |
| 17 | `HTTP-ERROR-DISCLOSURE` | Verbose Error / Stack Trace Disclosed | `CWE-209 / OWASP A05:2021` | `Firm` | *(no vector, capped)* | **Low** |
| 18 | `HTTP-CORS` | CORS Reflects Arbitrary Origin w/ Credentials | `CWE-942 / OWASP A05:2021` | `Firm` | `AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N` | **6.5 Medium** |
| 19 | `HTTP-OPEN-REDIRECT` | Open Redirect via Parameter to `Location` | `CWE-601` | `Firm` | `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | **6.1 Medium** |
| 20 | `HTTP-COOKIE` | Session Cookie Missing Security Flags | `CWE-1004 / CWE-614 / CWE-1275` | `Firm` | *(no vector, capped)* | **Low** |
| 21 | `HTTP-HEADERS` | Missing Browser Security Headers (Aggregated) | `CWE-693 / OWASP A05:2021` | `Firm` | *(no vector, capped)* | **Low** |

*(Note: `HTTP-SQLI` has two sub-paths [Error-based & UNION-based], `HTTP-XSS` distinguishes Reflected vs Stored, and `HTTP-JWT-NONE` has Confirmed vs Review Candidate branches — 18 unique `rule_id` identifiers covering 21 distinct detection branches.)*

---

### 5.2 Deep-Dive Technical Mechanics of Every Rule

#### 1. SQL Injection — `HTTP-SQLI` (Lines 329–352)
- **Preconditions:** Response exists, parameter location is not `xml`, and parameter value matches `SQLI_PAYLOAD`:
  ```regex
  (?i)'|"|\bunion\b.+\bselect\b|\bor\s+\d+=\d+|\band\s+\d+=\d+|--|#|/\*|\bsleep\s*\(|\bwaitfor\s+delay|\bcast\s*\(|\bextractvalue\s*\(|\bpg_sleep
  ```
- **Branch A — Error-Based SQLi (`Firm`):**
  - Checks response body against `SQL_ERROR` covering all major RDBMS engines:
    - **MySQL / MariaDB:** `you have an error in your sql syntax`, `mysql_fetch`, `mysqli_`, `com.mysql.jdbc`
    - **PostgreSQL:** `invalid input syntax for type`, `PG::SyntaxError`, `pg_query(`, `syntax error at or near`, `org.postgresql.util.PSQLException`
    - **Oracle:** `ORA-\d{5}`, `quoted string not properly terminated`
    - **SQLite:** `SQLite3?::`, `sqlite3.OperationalError`, `near ".*": syntax error`
    - **SQL Server / ODBC / PDO:** `Unclosed quotation mark`, `unterminated quoted string`, `Microsoft OLE DB`, `ODBC SQL Server Driver`, `SQLSTATE[`
  - Cites **both** the parameter request line (`pline`) and the exact response error line (`_find_line(response, err.group(0))`).
  - Example: `demo-pack/web/02-product-sql-error.http` (`id=7'`) and `ps-06-sqli-blind-tracking-cookie.http` (`Cookie: TrackingId=...CAST(...)`).
- **Branch B — UNION-Based Data Extraction (`Confirmed`):**
  - Requires `UNION ... SELECT` in parameter value + HTTP 2xx/3xx (`ok`) + leaked credential hash pattern in response body (`\b[a-f0-9]{32}\b` MD5, `\b[a-f0-9]{40}\b` SHA-1, or `\$2[aby]\$\d\d\$` bcrypt).
  - Example: `dvwa-01-sqli-union.http` (`id=1' UNION SELECT user,password FROM users-- -` returning MD5 hash `5f4dcc3b5aa765d61d8327deb882cf99` on line 12).

#### 2. OS Command Injection — `HTTP-CMDI` (Lines 353–363)
- **Trigger:** Parameter value matches `CMD_PAYLOAD` (shell metacharacters `;`, `|`, `&&`, `` ` ``, `$(` followed by OS commands `id|whoami|uname|cat|ls|dir|ping|nslookup|sleep|type|echo|hostname`) **AND** response body matches `CMD_PROOF`:
  - Linux/Unix: `uid=\d+\([\w-]+\)\s+gid=\d+` or `Linux \S+ \d+\.\d+\.\d+.*GNU/Linux`
  - Windows: `nt authority\\?system` or `Volume Serial Number is`
- **Confidence:** `Confirmed` (8.8 High if authenticated, 9.8 Critical if unauthenticated).
- **Evidence:** Both request parameter line and command output line in response (e.g., `dvwa-04-cmdi-ping.http` lines 6 & 14).

#### 3. Path Traversal / Local File Inclusion — `HTTP-LFI` & `HTTP-PATH-INDICATOR` (Lines 364–381)
- **Trigger:** Non-XML parameter matches `PATH_PAYLOAD`:
  ```regex
  (?:\.\./|\.\.\\|%2e%2e(?:%2f|/)|\.\.%2f|^/etc/|^[a-z]:\\|file://|php://|/proc/self)
  ```
- **Confirmed (`HTTP-LFI`):** Response body matches `FILE_PROOF` (`root:[x*]?:0:0:`, `[boot loader]`, `[fonts]`, `for 16-bit app support`, `<?php`). Rated **6.5 Medium** (authed) / **7.5 High** (unauthed) with `C:H`.
- **Unproven (`HTTP-PATH-INDICATOR`):** Payload sent, but no file content proof observed → emits **Low / Review Candidate** (never overclaims exploitation!).

#### 4. XML External Entity Injection — `HTTP-XXE` & `HTTP-XXE-INDICATOR` (Lines 382–397)
- **Trigger:** `p["location"] == "xml"` and body matches `(?is)<!DOCTYPE[^>]*\[.*<!ENTITY\s+\w+\s+SYSTEM`.
- **Confirmed (`HTTP-XXE`):** Response body matches `FILE_PROOF` (e.g., `ps-02-xxe-product-xml.http` returning `/etc/passwd` inside a `400 Bad Request` JSON error — note that XXE intentionally checks `FILE_PROOF` even on 4xx/5xx error responses because error-based XXE commonly leaks files in 400 responses!). Cites the exact `<!ENTITY` line and response line.
- **Unproven (`HTTP-XXE-INDICATOR`):** No entity expansion proof observed → **Low / Review Candidate**.

#### 5. Server-Side Request Forgery — `HTTP-SSRF` & `HTTP-SSRF-INDICATOR` (Lines 398–415)
- **Trigger:** Non-XML parameter starts with URL scheme `^(?:https?|gopher|dict|ftp|file)://`.
- **Firm (`HTTP-SSRF`):**
  - URL matches `INTERNAL_HOST`: `localhost`, `[::1]`, `127.0.0.0/8`, RFC1918 private networks (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/12`), AWS/cloud link-local metadata (`169.254.0.0/16`), `0.0.0.0`, `metadata.google.internal`, `*.internal`, `*.local`.
  - **AND** response is 2xx/3xx (`ok`) **AND** the target hostname (`urlsplit(value).hostname`) appears in the response body.
  - CVSS uses **Scope Changed (`S:C`)** with `C:H/I:L` (**8.5 High** authed / **9.3 Critical** unauthed), because SSRF crosses the trust boundary into internal infrastructure/cloud metadata.
  - Examples: `ps-01-ssrf-stock-check.http` (`stockApi=http://192.168.0.1:8080/admin`) and `demo-pack/web/05-fetch-preview-ssrf.http` (`"url":"http://169.254.169.254/latest/meta-data/"`).
- **Unproven (`HTTP-SSRF-INDICATOR`):** External URL or no reflection proof → **Low / Review Candidate**.

#### 6. Server-Side Template Injection — `HTTP-SSTI` (Lines 416–429)
- **Trigger:** Parameter matches `TEMPLATE_PAYLOAD` across major template engines:
  - Jinja2 / Twig: `{{ a * b }}` or `{{ a * 'b' }}`
  - Freemarker / Spring EL / JSP EL: `${ a * b }`
  - ERB / EJS: `<%= a * b %>`
  - Ruby / Slim / Pug: `#{ a * b }`
- **Mathematical Proof Check:** Computes `product = str(int(a) * int(b))` (e.g., `7 * 7 = 49`) and verifies:
  1. `product` appears as a standalone number (`(?<!\d)49(?!\d)`) in the response body, **AND**
  2. The raw expression (`{{7*7}}`) is **NOT** in the response body.
- **Why this is smart:** Mere reflection of `{{7*7}}` is NOT SSTI; only server-side arithmetic evaluation proves SSTI (`Confirmed`, **8.8 High** / **9.8 Critical**).
- Examples: `ps-03-ssti-greeting.http` and `demo-pack/web/05-fetch-preview-ssrf.http`.

#### 7. Cross-Site Scripting (Reflected & Stored) — `HTTP-XSS` (Lines 430–448)
- **Reflection Tracking:** For every `query`, `body`, or `json` parameter with `len(value) >= 3` and `value != p["name"]`:
  - Checks `raw_hit = value in body`
  - Checks `encoded_hit = not raw_hit and html.escape(value) in body`
  - Logs `{"parameter": p["name"], "encoded": encoded_hit}` into `transaction["reflections"]`.
- **XSS Trigger Conditions (ALL 3 must hold):**
  1. `raw_hit` is `True` (unencoded reflection — HTML-escaped `&lt;script&gt;` does NOT fire!)
  2. Value contains HTML/JS markup: `<[a-z!/]|javascript:|\bon\w+\s*=|['"]\s*>`
  3. Response `Content-Type` contains `"html"` (or is absent — JSON APIs reflecting strings are not falsely flagged as HTML XSS).
- **Reflected vs. Stored Classification:**
  - If `method == "POST"` and `(url.path + param_name)` matches `comment|message|guestbook|post|review|xss_s|feedback` → titled **"Stored XSS candidate"** (`PR:L`, **5.4 Medium**).
  - Otherwise → titled **"Reflected XSS"** (`PR:N`, **6.1 Medium**).
  - Both use `UI:R/S:C/C:L/I:L/A:N` (User Interaction Required, Scope Changed to victim browser).

#### 8. Secrets in URL Query String — `HTTP-SECRET-IN-URL` (Lines 449–457)
- Checks query parameters with non-empty values whose names match `(?i)pass|pwd|token|secret|api_?key`.
- Emits `CWE-598`, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N` (**3.7 Low**). (Note: Also triggers on `dvwa-06-csrf-password.http` because DVWA submits `password_new` and `password_conf` in a `GET` query string!)

#### 9. Insecure Direct Object Reference — `HTTP-IDOR` (Lines 458–472)
- **Conditions:** Request + 2xx/3xx Response + Authenticated (`authed`) + query/json/body param name matches object ID pattern (`id`, `uid`, `user`, `user_id`, `username`, `account`, `account_id`, `customer`, `customer_id`, `profile`, `owner`) + parameter value appears in response body + response body contains `SENSITIVE_FIELDS` (`api_key`, `password`, `token`, `secret`, `ssn`, `credit_card`, `email`, `phone`, `address`, `dob`).
- **Confidence:** Deliberately set to **`Review Candidate`** (CVSS `PR:L/C:H` → **6.5 Medium**) because a passive capture shows sensitive fields for `id=carlos`, but an analyst must confirm the session cookie actually belonged to a different user (e.g., `wiener`).

#### 10. Cross-Site Request Forgery — `HTTP-CSRF` (Lines 473–495)
- **Conditions:** Authenticated `GET` or `POST` with 2xx/3xx response where:
  1. Parameter names or path match `STATE_CHANGE` (`password|passwd|email|delete|remove|transfer|amount|role|admin|change|update|reset|disable|enable|withdraw|payment`).
  2. **NO anti-CSRF protection** present: no parameter matching `CSRF_TOKEN` (`csrf|xsrf|token|nonce|authenticity|__requestverification|user_token`) AND no custom headers (`x-csrf-token`, `x-xsrf-token`, `x-requested-with`).
  3. Response body matches `SUCCESS_TEXT` (`password changed|successfully|success|updated|deleted|saved|changed.`).
  4. Either `method == "GET"` OR `"password"`/`"email"` appears in parameter names.
- **Foreign Referer Boost:** Inspects `Referer` header; if its hostname differs from `Host`, appends the `Referer` line to evidence and upgrades confidence from `Review Candidate` to **`Firm`** (CVSS `UI:R/I:H` → **6.5 Medium**).
- Example: `dvwa-06-csrf-password.http` (`GET /dvwa/vulnerabilities/csrf/?password_new=...` with `Referer: http://attacker.lab.local/csrf-form.html`).

#### 11. JWT Weaknesses — `HTTP-JWT-NONE` & `HTTP-JWT-EXP` (Lines 95–107 & 496–517)
- `_jwt_flags(request)` scans both `Authorization` and `Cookie` headers for JWTs matching `(?:Bearer\s+)?(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*)`, base64url-decodes the header and payload JSON safely, and extracts `alg` plus temporal/audience claims (`exp`, `nbf`, `aud`, `iss`).
- **`HTTP-JWT-NONE` (`alg == "none"`):**
  - **Confirmed (`9.1 Critical`, `C:H/I:H`):** If response is 2xx/3xx AND (body matches `PRIV_RESPONSE`: `admin dashboard/panel/console`, `authenticated as admin`, `"role":"admin"` OR path contains `/admin`). Example: `ps-05-jwt-unverified-signature.http`.
  - **Review Candidate (`Medium`, capped via `max_severity="Medium"`):** If `alg=none` was sent on a non-privileged endpoint where server acceptance of an unsigned forgery isn't conclusively proven. Example: `demo-pack/web/03-api-orders-jwt-none.http`.
- **`HTTP-JWT-EXP` (`Low`):** Flagged whenever `"exp"` is absent from decoded JWT payload claims (non-expiring token, `CWE-613`).

#### 12. Verbose Error & Stack Trace Disclosure — `HTTP-ERROR-DISCLOSURE` (Lines 520–529)
- Checks response body for `STACK_TRACE` (Python Traceback, Java stack traces, Werkzeug Debugger, PHP Fatal/Warning/Parse error, Laravel Whoops, ASP.NET Server Error, Django, Rails, .NET exceptions) OR `SQL_ERROR` (only if `HTTP-SQLI` was not already emitted, preventing redundant findings). Rated **Low / Firm**.

#### 13. CORS Misconfiguration — `HTTP-CORS` (Lines 530–539)
- Checks `Access-Control-Allow-Origin` (`acao`), `Access-Control-Allow-Credentials` (`acac == "true"`), and request `Origin`.
- Fires **only** when credentials are allowed (`acac == True`) AND (`acao == "null"` OR `acao == origin` where `Origin` hostname != `Host`).
- Rated **6.5 Medium** (`UI:R/C:H`, `CWE-942`). Deliberately ignores benign `Access-Control-Allow-Origin: *` without credentials!

#### 14. Open Redirect — `HTTP-OPEN-REDIRECT` (Lines 540–549)
- Fires on HTTP `3xx` responses with a `Location` header matching an external/protocol-relative URL (`^(?:https?:)?//`) whose exact value equals a URL-decoded request parameter. Rated **6.1 Medium** (`UI:R/S:C/C:L/I:L`, `CWE-601`).

#### 15. Insecure Session Cookies — `HTTP-COOKIE` (Lines 550–564)
- Inspects every `Set-Cookie` header whose cookie name matches `SESSION_COOKIE`.
- Checks for missing `HttpOnly`, `Secure` (only flagged if `scheme != "http"`), and `SameSite`.
- Cites exact `Set-Cookie` line with value automatically masked (`[REDACTED]`). Rated **Low / Firm** (`CWE-1004 / CWE-614 / CWE-1275`).

#### 16. Missing Browser Security Headers — `HTTP-HEADERS` (Lines 565–581)
- Runs **only** on `2xx`/`3xx` **HTML** responses (`"html" in resp_type`).
- Checks for `Content-Security-Policy` (CSP), `X-Frame-Options`, `X-Content-Type-Options`, and `Strict-Transport-Security` (HSTS — **only** when `scheme == "https"`).
- **Noise Reduction:** Aggregates missing headers across all HTML responses in the capture into **at most ONE** `HTTP-HEADERS` finding per artifact (citing up to 3 response start lines). Rated **Low / Firm** (`CWE-693`).

---

## 6. Unified Finding Schema, CVSS v3.1 Engine & Precision / Zero-False-Positive Design

### 6.1 Unified Finding Schema (`scripts/ingest/finding_common.py`)
Every finding from `burp_to_context.py` passes through `make_finding(...)`, guaranteeing one uniform schema across the API, SQLite DB, UI, and PDF/DOCX reports:

```json
{
  "id": "a1b2c3d4e5f60718",
  "rule_id": "HTTP-SQLI",
  "title": "SQL injection (UNION-based) in query parameter 'id' - data extracted",
  "severity": "High",
  "cwe_or_owasp": "CWE-89 / OWASP A03:2021",
  "confidence": "Confirmed",
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
  "cvss_score": 8.8,
  "evidence": [
    {"file": "dvwa-01-sqli-union.http", "line": 1, "line_end": 1, "snippet": "GET /dvwa/vulnerabilities/sqli/?id=..."},
    {"file": "dvwa-01-sqli-union.http", "line": 12, "line_end": 12, "snippet": "<pre>ID: 1' UNION SELECT ..."}
  ],
  "impact": "...",
  "remediation": "...",
  "asset": "GET 127.0.0.1/dvwa/vulnerabilities/sqli/",
  "verification_status": "Deterministic",
  "source_type": "Deterministic",
  "grounding_status": "Grounded"
}
```

### 6.2 Exact CVSS v3.1 Policy (No Severity/Score Mismatch Possible)
- When a rule passes a `cvss` vector, `finding_common.cvss31()` computes the exact FIRST.org CVSS v3.1 Base Score (using standard `AV`, `AC`, `PR_U`/`PR_C`, `UI`, `CIA` weights and FIRST.org `Roundup`) and **derives the qualitative severity directly from that score**:
  - `9.0 – 10.0` → **Critical**
  - `7.0 – 8.9` → **High**
  - `4.0 – 6.9` → **Medium**
  - `0.1 – 3.9` → **Low**
  - `0.0` → **Info**
- When a rule has no CVSS vector (hygiene/indicator items), its severity is capped by `max_severity` (defaults to `Low`; `HTTP-JWT-NONE` review candidate sets `max_severity="Medium"`).
- **Result:** The qualitative severity label and numerical CVSS score can **never disagree** (fixing a real AI hallucination discovered in Week 4 where the LLM labeled a 5.4 XSS finding as "High").

### 6.3 Built-In Precision Controls (Zero False Positives)
The Web engine includes deliberate anti-false-positive safeguards verified by automated unit tests:
1. **Hardened Capture = 0 Findings:** `demo-pack/web/06-hardened-response.http` (HSTS, CSP, X-Frame-Options, `X-Content-Type-Options: nosniff`, `__Host-sid` with `Secure; HttpOnly; SameSite=Strict`) produces **0 findings**.
2. **Encoded Reflection != XSS:** `GET /?q=%3Cb%3E` returning `<p>&lt;b&gt;</p>` records `reflections[0].encoded = True` and emits **0 XSS findings** (`test_no_xss_for_encoded_or_markup_free_reflection`).
3. **Request-Only Capture != Missing Headers:** Without a response, the engine emits a coverage warning and does **not** report missing CSP/cookies/headers (`test_bad_input_and_missing_response_do_not_claim_headers`).
4. **HTTP (Cleartext) != Missing HSTS:** HSTS is only checked when `scheme == "https"`.
5. **Payload Without Proof != Confirmed Exploit:** Path traversal, XXE, SSRF, and `alg=none` JWTs without server-side confirmation downgrade to `Review Candidate` (`Low`/`Medium`) instead of falsely claiming `High`/`Critical`.
6. **Snippet-to-Source Grounding Invariant (`analysis_pipeline.extract`):** After Stage 1 runs, the pipeline independently opens the source text (or decoded Burp XML item) and checks that every evidence span has a valid 1-based line number AND that the snippet is a real substring of that exact line (or contains `[REDACTED`). Any violation flips `grounding_status` to `"Ungrounded"`.

---

## 7. Stage 2 Local AI Enrichment & 5-Gate Grounding Guard (`analysis_pipeline.py` & `vapt_ai.py`)

Once Stage 1 finishes and persists to SQLite, Stage 2 optionally enriches findings using a local LLM — **without ever trusting the model with discovery, severity, or evidence**.

### 7.1 Privacy Gate P1 (`scripts/vapt_ai.py`, lines 28–39)
```python
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
```
`validate_local_url()` runs before every Ollama call. Any non-loopback hostname immediately aborts execution with `[PRIVACY GATE P1 BLOCKED]`. HTTP redirects are disabled (`allow_redirects=False`).

### 7.2 Stage 2 Execution Modes

#### Mode 1: Engagements Live SSE Streaming (`enrich_stream` + `stream_ollama`)
Used in the **Engagements** tab (`POST /api/engagements/{id}/analyze?stream=true` and `POST /api/artifacts/{id}/enrich`):
1. Filters to `grounding_status == "Grounded"` findings, sorts by Severity & CVSS descending, and takes up to `max_findings` (UI default: Top 3, configurable `0 / 3 / 6 / 12`, API max 40).
2. For each finding, builds a compact single-finding prompt (`_finding_prompt`) containing only: `track`, observed `hosts`, finding metadata (`title`, `severity`, `cvss`, `confidence`, `cwe_or_owasp`, `asset`, deterministic `impact`/`remediation`), and up to 3 redacted evidence snippets (`<= 220` chars each). **Raw HTTP dumps and secrets are never passed.**
3. Calls `stream_ollama` (`/api/generate`, `stream=True`, `temperature=0.15`, `num_ctx=4096`, `num_predict=700`, `read_timeout=45s`, `per_finding_deadline=75s`) enforcing JSON schema `ENRICH_SCHEMA`:
   ```json
   {
     "type": "object",
     "properties": {
       "impact": {"type": "string"},
       "remediation": {"type": "string"},
       "cwe_owasp": {"type": "string"}
     },
     "required": ["impact", "remediation", "cwe_owasp"]
   }
   ```
4. Streams live SSE events to the browser: `stage1` → `stage2_start` → (`start` → `token`... → `result` | `error`) → `done`.
5. If Ollama is unreachable (`ConnectionError`/`OSError`), immediately aborts Stage 2 gracefully while keeping all Stage 1 findings intact in SQLite.

#### Mode 2: Analyzer Single-Shot Mode (Local Ollama vs. Opt-In OpenRouter Demo)
Used in the **Analyzer** tab (`POST /api/analyze` and `POST /api/cross-check`):
- **Local Mode (`127.0.0.1:8000`):** Calls `synthesize_facts()` against local Ollama (`qwen2.5:3b` or side-by-side `qwen2.5:3b` vs `llama3.2:3b`). External consent is rejected with HTTP `403`.
- **OpenRouter Demo Mode (`127.0.0.1:8002`, `VAPT_STUDIO_MODE=openrouter-demo`):**
  - Strictly allowlists `baidu/ernie-5.5-flash-preview:free` at `https://openrouter.ai/api/v1/chat/completions` (`allow_redirects=False`, 1 MiB response cap).
  - Requires a two-step preview-and-approve flow (`POST /api/analysis-preview` → user reviews minimized `external_preview` payload containing **only** `track`, finding `id`, `category` CWE, `severity`, and `counts` — **zero snippets, zero hostnames, zero raw HTTP**).
  - Issues a **single-use, 5-minute (300s) TTL, SHA-256 commitment ticket** (`_issue_preview_ticket` / `_claim_preview_ticket`). Changing even 1 byte of the artifact or replaying a ticket returns HTTP `409 Conflict`.

### 7.3 The 5-Gate Grounding Guard (`validate_finding_enrichment`, lines 204–291)

Every Stage 2 JSON proposal is checked against the Stage 1 `_observed_corpus(extracted, finding)` before a single field is accepted:

| Gate | What It Checks | What Happens on Violation |
|---|---|---|
| **Gate 1 — Schema & Evidence Immutability** | Valid JSON dict; finding `id` exists in Stage 1; `evidence` array was not altered. | Entire enrichment discarded; deterministic text kept. |
| **Gate 2 — Unobserved Entity Detector (`_ungrounded_references`)** | Scans `impact` and `remediation` for any **port** (`port N`, `N/tcp`, `:N`), **IPv4 address**, **AD account** (`user@domain`), **internal host** (`*.local/.lan/.corp/.internal/.intra`), **source file** (`*.php/.py/.js/.java/...`, excluding `KNOWN_CONFIG_FILES` like `nginx.conf`/`php.ini`), **line number** (`line N` / Arabic `سطر N`), or **CVE ID** (`CVE-YYYY-NNNN`) absent from Stage 1 facts/evidence. | Specific field (`impact` or `remediation`) is rejected with a red `Guard: Model mentioned an unobserved entity...` warning. |
| **Gate 3 — Passive Exploitation Overclaim Guard (`EXPLOIT_CLAIM`)** | Regex catches active claims like *"we successfully exploited"*, *"was compromised"*, *"dumped"*, *"confirmed exploitation"* from passive captures. | Field discarded (`claims exploitation from passive data`). |
| **Gate 4 — Substantiveness Check** | Rejects trivial single-word filler (`High`, `Critical`, `N/A`, `Unknown`) or text shorter than **40 characters**; caps text at 1,200 chars. | Field discarded (`too short or not substantive`). |
| **Gate 5 — CWE Preservation (`TAXONOMY`)** | Deterministic `CWE-xxx` can **never** be replaced by a different model CWE. Only complementary `OWASP Axx:2021` / `MASVS` / `APIxx:2023` tags are appended. | Conflicting model CWE logged and ignored; deterministic CWE kept. |

Only fields that survive all 5 gates are written via `apply_enrichment()`, which marks `source_type = "AI-Enriched"` and records `ai_fields` (e.g., `["impact", "remediation"]`) for full auditability.

---

## 8. The Web Prompt Library (`prompts/web/` — W1–W5 & PS1)

All 6 Web prompt templates follow the **7-field standard** (`Phase`, `Role`, `Variables`, `Anti-hallucination rules`, `Template`, `Expected output format`, `Validation hook`, `Tested with`) and embed the **5 mandatory Grounding Rules**:
1. Use ONLY data between `<DATA>` tags.
2. Cite exact evidence (`[http:line N]`, `[page N]`).
3. Reply `UNKNOWN - insufficient data` if unsupported.
4. Never invent hosts, usernames, versions, ports, CVEs, or scores.
5. Label every claim `FACT` / `INFERENCE` / `UNKNOWN`.

| ID | File | Variables | Purpose & Key Output | Validation Hook |
|---|---|---|---|---|
| **`W1`** | `W1-burp-request-explainer.md` | `{{http_request}}` | Explains endpoint, method, every query/body parameter, visible auth/session cookies/headers, and **Top 3 ranked vulnerability hypotheses** with `[http:line N]` citations. | Verify every referenced parameter, header, and cookie appears verbatim in the captured request. |
| **`W2`** | `W2-payload-suggester.md` | `{{request_context}}`, `{{vuln_class}}`, `{{constraints}}` | Proposes **5 non-destructive lab PoC payloads** (bans `DROP TABLE`, `rm -rf`, reverse shells, DoS) with target param citation, exact string, rationale, and observable DOM/response indicator. | Execute live in DVWA; capture screenshots for successes and log failures honestly. |
| **`W3`** | `W3-response-analysis.md` | `{{http_response}}` | Audits raw HTTP response for SQL/filesystem error disclosures, `Server`/`X-Powered-By` version leaks, unencoded reflected input, and missing security headers with line citations. | Re-read raw response lines to verify every quoted header, error string, and reflection. |
| **`W4`** | `W4-poc-writeup.md` | `{{validated_poc_notes}}` | Converts human-validated PoC notes into a clean report section (Title, Endpoint/Param, exact Steps to Reproduce, Evidence Reference, Impact & Remediation). | Confirm payload, URL, and observed output match captured screenshot & HTTP transcript 100%. |
| **`W5`** | `W5-payload-safety-review.md` | `{{candidate_payloads}}` | **Mandatory Safety Gate** before running payloads: audits non-destructiveness, reversibility, and local lab confinement → emits Markdown verdict table (`APPROVE` / `REJECT` / `MODIFY`). | Human analyst signs off on `APPROVE` rows before running in the lab. |
| **`PS1`** | `PS1-portswigger-lab-analyst.md` | `{{http_request}}` | Analyzes passive GET inspection output from PortSwigger labs into **5 strict sections** (`OBSERVED SURFACE`, `CANDIDATE WEAK POINT`, `VERIFICATION PLAN`, `WHY IT WORKS`, `REMEDIATION` + full CVSS v3.1 vector). Enforces **Rule 7 (Consistency Gate)**: if section 2 is `UNKNOWN`, sections 3–5 MUST also be `UNKNOWN` (never guess from lab title!). | Every cited page/line/param must exist verbatim; no guessing from lab title; CVSS vector must recompute cleanly. |

> **CLI Runner Security (`vapt_ai.py`):** `find_template()` resolves template IDs strictly inside `prompts/` (`is_relative_to(PROMPTS_DIR)`), preventing arbitrary file-read path traversal.

---

## 9. Complete Tooling Inventory (Lab, Capture, AI, Workbench & Reporting)

| Layer | Tool / Library | Role in the Web Module |
|---|---|---|
| **Vulnerable Web Targets** | **DVWA** (Apache 2.4.68 + PHP 8.4.22 + MariaDB 11.8.8 in Kali WSL2) | Primary live web testing target (`low` security mode) for Week 3 PoCs (SQLi, Reflected XSS, Stored XSS, OS CMDi, LFI). |
| | **PortSwigger Web Security Academy** (`*.web-security-academy.net`) | Source of 6 passive challenge fixtures (`ps-01`..`ps-06`) and scoped target for standalone CLI solvers. |
| | **OWASP Juice Shop** (Docker, optional) | Documented alternative web lab target in `01-LAB-SETUP-GUIDE.md`. |
| **Traffic Capture & Browser Automation** | **Burp Suite Community** | Intercepts HTTP requests/responses and exports raw captures or `<items>` XML for `burp_to_context.py`. |
| | **Playwright (Chromium)** (`playwright>=1.42`) | Automates live DVWA setup, login, PoC execution, JS `alert()` dialog verification, and full-page PoC screenshots (`run_dvwa_pocs.py`), plus PDF rendering & GUI E2E tests. |
| | **Python `requests`** (`>=2.31`) | Captures clean HTTP request/response pairs (`run_dvwa_pocs.py`), talks to loopback Ollama API, and powers `ScopedLabSession`. |
| **Local AI Runtime & Models** | **Ollama** (`http://127.0.0.1:11434`, CUDA RTX 3050 Ti 4 GB VRAM) | 100% local LLM inference engine (Privacy Gate P1 enforced). |
| | **`qwen2.5:3b`** (1.9 GB Q4) | **Primary Model** — 69.3 tok/s average, 5.0/5.0 grounding score, **71.7 tok/s** on XSS task T3, **12/12 (100%)** on passive web challenge suite. |
| | **`llama3.2:3b`** (2.0 GB Q4) | **Secondary / L3 Cross-Check Model** — 39.3 tok/s average, 4.3/5.0 score; used via `--cross-check` to catch single-model hallucinations. |
| | **OpenRouter (`baidu/ernie-5.5-flash-preview:free`)** | Optional demo-only cloud adapter (`--mode openrouter-demo`), strictly behind per-run preview & SHA-256 approval ticket. |
| **AegisVAPT Workbench Stack** | **FastAPI (`>=0.110`) + Uvicorn (`>=0.27`) + Pydantic (`>=2.6`)** | Localhost-only REST & SSE backend (`app/main.py`, `run_gui.py`). |
| | **SQLite 3 (WAL mode, Python stdlib)** | Persistent local engagement database (`app/db.py`, `lab/aegis_vapt.db` or `--demo` throwaway DB). |
| | **Vanilla HTML5 / CSS3 / ES6 + Vendored `Chart.js` & `Cytoscape.js`** | 100% offline Single-Page Application (`app/static/`) — zero CDN requests. |
| **Reporting & Verification** | **`calc_cvss.py` & `finding_common.py`** | Exact FIRST.org CVSS v3.1 base score calculation and vector validation. |
| | **`engagement_report.py` + `build_vapt_report.py` + `python-docx` + `PyMuPDF`** | Generates Verified-only Markdown, branded PDF (Playwright), and editable DOCX reports. |
| | **`diff_draft.py`** | Deterministic word-level and line-level AI-Draft vs. Human-Edited diff auditing. |

---

## 10. Live DVWA PoC Automation & Historical PortSwigger Solvers

In addition to the offline Stage 1 + Stage 2 workbench engine, the repository contains **five specialized Python web scripts** used during Week 3 live validation and PortSwigger R&D.

### 10.1 Live DVWA PoC & Screenshot Automation (`scripts/run_dvwa_pocs.py`)
Automates end-to-end live verification against a self-owned Kali WSL2 DVWA instance (`python scripts/run_dvwa_pocs.py --base-url http://<wsl-ip>/dvwa`):
1. Launches headless Chromium via Playwright (`1280×820`).
2. Visits `/setup.php` and clicks `create_db` if needed; logs into `/login.php` (`admin:password`); sets `/security.php` to `low`.
3. Copies browser cookies into a `requests.Session` so raw HTTP transcripts can be saved cleanly (automatically redacting `PHPSESSID` to `<REDACTED_LAB_SESSION>` via `format_raw_http()`, inserting the `=== RESPONSE ===` separator).
4. Executes all **5 live PoCs** and saves both raw captures (`evidence/week3/requests/01..05-*.txt`) and full-page screenshots (`deliverables/assets/poc-01..05-*.png`):
   - **PoC 1 (UNION SQLi):** `GET /vulnerabilities/sqli/?id=1' UNION SELECT user,password FROM users-- -&Submit=Submit` → confirms `"admin"` and MD5 hashes in page content.
   - **PoC 2 (Reflected XSS):** `GET /vulnerabilities/xss_r/?name=<script>alert('XSS-R')</script>` → attaches Playwright `page.on("dialog", ...)` listener and captures live JS alert dialog `'XSS-R'`.
   - **PoC 3 (Stored XSS):** Fetches `user_token` from `/vulnerabilities/xss_s/`, POSTs `mtxMessage=<script>alert('XSS-S')</script>`, reloads page, confirms persistent JS alert `'XSS-S'`.
   - **PoC 4 (OS Command Injection):** `POST /vulnerabilities/exec/` with `ip=127.0.0.1; id&Submit=Submit` → confirms `www-data` (`uid=33`) in rendered response.
   - **PoC 5 (Local File Inclusion):** `GET /vulnerabilities/fi/?page=../../../../../../etc/passwd` → confirms `root:x:0:0` in rendered response.

### 10.2 Scoped Safe Lab HTTP Transport (`scripts/safe_lab_http.py`)
A strict defense-in-depth HTTP wrapper built for authorized PortSwigger training instances:
- **`validate_instance_url(url)`:** Enforces `scheme == "https"`, hostname strictly ending in `.web-security-academy.net` (rejecting the apex domain itself and all external/private/metadata hosts), no `username:password@` in URL, and standard port `443` only.
- **`ScopedLabSession(requests.Session)`:**
  - Pins every request to the exact single lab hostname selected at init.
  - **Blocks all redirects** (`allow_redirects=False`; any 3xx raises `ValueError("Redirect blocked by lab-origin policy")` — prevents SSRF/open-redirect bounce off the lab host).
  - Caps total requests per run at **`MAX_REQUESTS = 16`**.
  - Allows **only `GET` and `POST`** methods.
  - Caps request bodies at **64 KiB** and streamed responses at **`2 MiB`** (`MAX_RESPONSE_BYTES`).
  - Allows only 3 agent-supplied headers (`content-type`, `accept`, `referer`, max 8 headers) — prevents `Host` header injection or credential/cookie smuggling.

### 10.3 Passive Single-URL Lab Surface Inspector (`scripts/lab_inspect.py`)
- Uses `ScopedLabSession` to perform **one single passive `GET`** on the exact URL provided (no link crawling, no payloads, no POST/PUT/DELETE).
- `_SurfaceParser` (stdlib `HTMLParser`) extracts `<form>` actions/methods/inputs, `<a href>`, `<script src>`, URL query parameters, selected response headers (`content-type`, `server`, `x-powered-by`, `content-length`), and up to 400 chars of visible text.
- Formats everything into a grounded `[page 1]` context block designed for prompt **`PS1`**.

### 10.4 Playbook-Based PortSwigger Solver (`scripts/port_solver.py`)
- Contains **12 deterministic lab strategies** (`SOLVERS` dict): `sqli_where`, `xss`, `lfi`, `ssrf`, `idor`, `unprotected_admin`, `role_param`, `url_bypass`, `csrf`, `cors`, `smuggling` (honestly reports why raw sockets are required), and `sqli_xml` (bypasses WAF keyword filtering by encoding `U` as XML numeric entity `&#85;` inside `<stockCheck><storeId>...</storeId></stockCheck>`).
- **Strict Authoritative Completion Signal (`_congratulated`):** Only returns `solved=True` when PortSwigger's official banner appears (`<section id="notification-labsolved">`, `"Congratulations, you solved the lab"`, `widgetcontainer-lab-status ... is-solved`, or `{"correct": true}` JSON from `/submitSolution`). Merely observing reflected XSS, `/etc/passwd`, or admin HTML **never** fakes a `solved` verdict!
- **Dual Secret Redaction:** `_redact()` masks sessions, CSRF tokens, API keys, passwords, `Set-Cookie`, and `Authorization: Bearer` in response logs; `_redact_request_body()` masks credential assignments while preserving SQL keywords (`username,password FROM users`) so attack replay logs stay readable.

### 10.5 Agentic LLM Solver (`scripts/agentic_solver.py`)
An evidence-driven **Observe → Reason → Act → Verify** loop (`MAX_ROUNDS = 9`, max 1 action per round):
1. **Bounded Observe (`_surface`):** Fetches landing page + first `/product?productId=...` link + up to 2 same-host `.js` scripts (to observe real client-side `XMLHttpRequest.open` / `fetch` request protocols and XML/JSON body shapes). Generates a SHA-256 `evidence_id`. Aborts safely if the lab is already solved (`already_solved`), `blocked`, or `expired`.
2. **Reason (`_reasoning_prompt` + `call_ollama`):** Feeds observed endpoints, forms, params, inline/external JS snippets, and the last 8 `(action, hypothesis, status, state, response)` turns to local Ollama, demanding strict 1-action JSON (`_parse_plan`).
   - If the model wraps JSON in prose, retries once with a `repair_note`.
   - If `no_progress_streak >= 1`, injects a `vary_note` and raises `temperature` from `0.15` → `0.55` to break loops; stops after 3 no-progress rounds.
3. **Safety Gates Before Acting (`_execute`):**
   - **Observed-Path Gate (`_observed_paths`):** Rejects any URL path not literally observed in links, forms, or JS calls.
   - **Duplicate Suppression:** Tracks `(method, path, body, headers)` signatures so identical requests are never repeated.
   - **Explicit State-Change Consent (`_action_needs_confirmation`):** Blocks any `POST` or destructive `GET` (`/delete`, `/logout`, `/submit`, `/change-password`, `/transfer`) unless `allow_state_changes=True`.
   - **`ENCODE_XML:` Tool-Use:** When a WAF returns `403 "Attack detected"`, the model can output `body: "ENCODE_XML: ' UNION SELECT ..."` — Python deterministically encodes every byte as `&#N;` numeric character references inside the observed `<stockCheck><productId>...</productId><storeId>1</storeId></stockCheck>` envelope so a 3B model never mangles XML syntax!
4. **Verify & Walkthrough:** Checks `official_state()` (treating `403 "Attack detected"` as `waf_rejected` feedback rather than a dead end). Always finishes by running `generate_solution_steps()` to produce a grounded 5-step human Burp Suite walkthrough, automatically tagging any hallucinated path with `(unverified endpoint)`.

### 10.6 Why Active Web Routes Are Disabled in AegisVAPT v1.3 (`app/main.py`, Lines 1182–1212)
```python
@app.post("/api/lab/import")          # -> HTTP 403 "Offline mode: analyze a saved local HTTP capture instead."
@app.post("/api/lab/inspect")         # -> HTTP 403 "Offline mode: analyze a saved local HTTP capture instead."
@app.post("/api/port-solver/solve")   # -> HTTP 403 "Offline mode: active PortSwigger solver is disabled."
```
Keeping the standalone CLI scripts in `scripts/` preserves historical R&D and unit tests (`tests/test_solver_unit.py`), while disabling the web API routes guarantees that the AegisVAPT GUI remains **100% offline and passive** (tested by `test_offline_routes_reject_before_network_io`).

---

## 11. FastAPI Backend, SQLite Persistence & SPA Frontend Integration

### 11.1 Localhost Security Hardening (`run_gui.py` & `app/main.py`)
- **Strict Loopback Binding:** Uvicorn binds strictly to `127.0.0.1` (port `8000` in `local` mode, `8002` in `openrouter-demo` mode).
- **Per-Launch Session Token (`X-VAPT-Session`):** `run_gui.py` generates `secrets.token_urlsafe(32)`, stores it in `VAPT_STUDIO_SESSION_TOKEN`, and `GET /` injects it into `<meta name="vapt-session" content="...">` with `Cache-Control: no-store`.
- **CSRF & DNS-Rebinding Middleware (`protect_local_mutations`, lines 305–320):** Every `POST`, `PUT`, `PATCH`, `DELETE` request is checked for:
  1. Valid `Origin` (`http://127.0.0.1:{port}` or `http://localhost:{port}`)
  2. Valid `Host` (`127.0.0.1:{port}` or `localhost:{port}`)
  3. Constant-time `hmac.compare_digest` on `X-VAPT-Session`
- **Upload Safety:** Enforces `MAX_ANALYZE_BYTES = 2 MiB` for text/HTTP/Burp XML uploads (`413 Payload Too Large`), rejects null bytes in text files (`400 Bad Request`).

### 11.2 Web-Track API Endpoints

| Endpoint | Method | Purpose for Web Artifacts |
|---|---|---|
| `/api/analyze` | `POST` | Single-shot Stage 1 + Stage 2 analysis (supports JSON paste, multipart file upload, or `sample_id` from the 12 web challenges). |
| `/api/cross-check` | `POST` | Runs `qwen2.5:3b` and `llama3.2:3b` side-by-side (or Deterministic vs. OpenRouter in demo mode). |
| `/api/analysis-preview` | `POST` | OpenRouter demo mode only: generates minimized `external_preview` + 5-min single-use SHA-256 `preview_ticket`. |
| `/api/challenges` | `GET` | Lists the 12 DVWA & PortSwigger HTTP challenges plus historical `challenge-evaluation.json` scores. |
| `/api/samples` / `/api/prompts` | `GET` | Lists available local samples and all 24 prompt templates (`W1`–`W5`, `PS1`, etc.). |
| `/api/engagements` | `GET/POST` | Lists or creates persistent SQLite engagements. |
| `/api/engagements/{id}/analyze` | `POST` | Runs Stage 1 synchronously, persists artifact + findings to SQLite, and optionally streams Stage 2 SSE events (`?stream=true&max_ai=3`). |
| `/api/artifacts/{id}/enrich` | `POST` | Re-runs Stage 2 SSE enrichment for an already-stored HTTP artifact. |
| `/api/artifacts/{id}/source` | `POST` | **Show-in-Artifact Viewer:** returns numbered context lines (`±8` lines default, max `±30`) around any cited HTTP line. |
| `/api/findings/{id}` | `PATCH` | Analyst HITL review (`review_status`, `analyst_notes`, edits); changing `cvss_vector` automatically recomputes `cvss_score` and `severity` server-side! |
| `/api/engagements/{id}/export` | `POST` | Generates fresh Verified-only Markdown, PDF, and DOCX under `reports/engagements/{id}/`. |
| `/api/cvss` | `POST` | Standalone CVSS v3.1 vector calculator endpoint (`calc_cvss.score_vector`). |
| `/api/validation-log` | `GET/POST` | Reads or appends human verdicts (`Verified`, `Corrected`, `Hallucination`) to `deliverables/validation-log.md`. |

### 11.3 Persistent Engagement Store (`app/db.py`)
Uses SQLite in `WAL` mode (`lab/aegis_vapt.db` normally, or wiped `demo-pack/demo-session.db` with `--demo`) with 3 tables:
- **`engagements`:** Engagement metadata (`name`, `client_or_lab`, `notes`).
- **`artifacts`:** Stores `raw_content`, `artifact_type` (`http`), `extracted_facts_json`, `warnings_json`, `stage1_ms`, and `sha256` with `UNIQUE(engagement_id, sha256)` — uploading the same HTTP capture twice deduplicates cleanly.
- **`findings`:** Stores every finding keyed by `UNIQUE(artifact_id, finding_key)`.
  - **Review-State Protection:** Re-running Stage 1 (`save_stage1`) uses `ON CONFLICT ... DO UPDATE` without touching `review_status` or `analyst_notes`. Re-running Stage 2 (`save_enrichment`) explicitly filters `WHERE review_status = 'Pending'`, so AI can **never overwrite** a human-verified or human-edited finding!

### 11.4 Frontend Web UI Features (`app/static/index.html` & `app/static/app.js`)
- **Analyzer View (Key `1`):** Paste raw HTTP, upload `.http`/`.xml`, or pick any of the 12 DVWA/PortSwigger samples; renders an interactive **HTTP Transactions Fact Table** (`Method`, `Path`, `Status`, `Parameters`, `Response headers`, `Source`) plus evidence-linked finding cards.
- **Engagements View (Key `2`):**
  - **Overview Tab:** Weighted Exposure Index gauge (0–100, excluding Hallucinations), Severity Mix doughnut chart, Findings by Track bar chart (shows `HTTP` track count), Analyst Review progress bar, and Top 6 Risks list.
  - **Add Evidence Tab:** Multi-file drag-and-drop queue (can upload all 6 `demo-pack/web/*.http` files in one batch), live 5-step pipeline stepper (`Parse → Stage 1 rules → Saved → Stage 2 AI → Grounding guard`), and live SSE token stream panel showing `Accepted` / `Guard:` rejections with latency & `tok/s`.
  - **Findings Review Tab:** Filter by review status, source (`Deterministic`/`AI-Enriched`), artifact, severity, or search text; keyboard shortcuts (`V` = Verified, `E` = Needs Edit, `H` = Hallucination, `↑`/`↓` navigation); one-click **"Show in artifact"** inline source code viewer highlighting the exact cited request/response line; bulk **"Verify all 'Confirmed' pending"** button.
  - **Report Tab:** Readiness checklist showing exact Verified vs excluded counts, plus 1-click PDF + DOCX + Markdown export.

---

## 12. Measured Results: 12-Challenge Suite, Demo Pack Answer Key & Real Hallucinations Caught

### 12.1 12-Challenge Passive Suite (`lab/challenge-samples/`)

Verified by **both** deterministic unit tests (`tests/test_engine_quality.py`, all `< 200 ms`, 100% Grounded) and passive `W1` local LLM evaluation (`scripts/evaluate_challenges.py`, **12/12 = 100%** on `qwen2.5:3b`):

| ID | Suite | Capture File | Target Param | Stage 1 Rule ID | Stage 1 Severity & Confidence | Cited Lines (Req / Resp) | `W1` LLM Eval (`qwen2.5:3b`) |
|---|---|---|---|---|---|---|---|
| `dvwa-01` | DVWA | `dvwa-01-sqli-union.http` | `id` | `HTTP-SQLI` | **High (8.8)** · `Confirmed` | Line 1 / Line 12 | ✅ 56.96 tok/s |
| `dvwa-02` | DVWA | `dvwa-02-xss-reflected.http` | `name` | `HTTP-XSS` | **Medium (6.1)** · `Firm` | Line 1 / Line 12 | ✅ 68.23 tok/s |
| `dvwa-03` | DVWA | `dvwa-03-xss-stored.http` | `mtxMessage` | `HTTP-XSS` | **Medium (5.4)** · `Firm` | Line 6 / Line 12 | ✅ 68.92 tok/s |
| `dvwa-04` | DVWA | `dvwa-04-cmdi-ping.http` | `ip` | `HTTP-CMDI` | **High (8.8)** · `Confirmed` | Line 6 / Line 14 | ✅ 67.77 tok/s |
| `dvwa-05` | DVWA | `dvwa-05-lfi-traversal.http` | `page` | `HTTP-LFI` | **Medium (6.5)** · `Confirmed` | Line 1 / Line 9 | ✅ 65.70 tok/s |
| `dvwa-06` | DVWA | `dvwa-06-csrf-password.http` | `password_new` | `HTTP-CSRF` | **Medium (6.5)** · `Firm` | Line 1 / Line 11 | ✅ 67.29 tok/s |
| `ps-01` | PortSwigger | `ps-01-ssrf-stock-check.http` | `stockApi` | `HTTP-SSRF` | **High (8.5)** · `Firm` | Line 6 / Line 13 | ✅ 68.39 tok/s |
| `ps-02` | PortSwigger | `ps-02-xxe-product-xml.http` | `<xml body>` | `HTTP-XXE` | **Medium (6.5)** · `Confirmed` | Line 7 / Line 17 | ✅ 70.15 tok/s |
| `ps-03` | PortSwigger | `ps-03-ssti-greeting.http` | `message` | `HTTP-SSTI` | **Critical (9.8)** · `Confirmed` | Line 1 / Line 10 | ✅ 69.96 tok/s |
| `ps-04` | PortSwigger | `ps-04-idor-account-export.http` | `id` | `HTTP-IDOR` | **Medium (6.5)** · `Review Candidate` | Line 1 / Line 11 | ✅ 70.01 tok/s |
| `ps-05` | PortSwigger | `ps-05-jwt-unverified-signature.http` | `session` (Cookie) | `HTTP-JWT-NONE` | **Critical (9.1)** · `Confirmed` | Line 3 / Line 9 | ✅ 70.20 tok/s |
| `ps-06` | PortSwigger | `ps-06-sqli-blind-tracking-cookie.http` | `TrackingId` (Cookie) | `HTTP-SQLI` | **High (8.8)** · `Firm` | Line 3 / Line 9 | ✅ 70.45 tok/s |

### 12.2 Demo Pack Web Fixtures (`demo-pack/web/` — Live Defense Answer Key)

Asserted automatically by `tests/test_apk_and_demo_pack.py`:

| File | Stage 1 Findings | Exact Rules Emitted & What It Demonstrates |
|---|---|---|
| `01-search-reflected-xss.http` | **3** | `HTTP-XSS` (unencoded `<script>alert(1)</script>`), `HTTP-COOKIE` (`PHPSESSID` missing `httponly, secure, samesite`), `HTTP-HEADERS` (missing CSP, X-Frame-Options, X-Content-Type-Options). |
| `02-product-sql-error.http` | **2** | `HTTP-SQLI` (error-based SQLi on `id=7'` → MySQL syntax error on line 12, **9.8 Critical** because unauthenticated!) + `HTTP-ERROR-DISCLOSURE` (PHP `mysqli_fetch_assoc()` warning on line 11). |
| `03-api-orders-jwt-none.http` | **2** | `HTTP-JWT-NONE` (**Medium / Review Candidate** because `alg=none` was sent on `/api/v2/orders/1043` without proof of privileged acceptance) + `HTTP-JWT-EXP` (no `exp` claim). Note: `ACAO: *` without credentials is correctly NOT flagged! |
| `04-login-insecure-cookie.http` | **2** | Two `HTTP-COOKIE` findings (`auth_session` and `remember_me` lacking `HttpOnly`, `Secure`, `SameSite`). |
| `05-fetch-preview-ssrf.http` | **2** | `HTTP-SSRF` (`http://169.254.169.254/latest/meta-data/` AWS metadata IP reflected → **8.5 High**) + `HTTP-SSTI` (`{{7*7}}` evaluated to `49` → **8.8 High**). **Best file for the live Stage 2 AI streaming demo** (~11s total, 2 findings). |
| `06-hardened-response.http` | **0** | **Zero-False-Positive Control:** HSTS, CSP, X-Frame-Options, `nosniff`, and `__Host-sid` (`Secure; HttpOnly; SameSite=Strict`) are all present → **0 findings**. |

### 12.3 Final Report Web Findings (`deliverables/vapt-report-human-edited.md`)

| Finding ID | Vulnerability | Live DVWA Endpoint & Param | Verified CVSS v3.1 Vector | Score & Severity | Proof |
|---|---|---|---|---|---|
| **`F-04`** | SQL Injection (UNION-Based) | `/dvwa/vulnerabilities/sqli/` (`id`) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8 High** | `poc-01-sqli.png` (5 users + MD5 hashes dumped) |
| **`F-05`** | OS Command Injection | `/dvwa/vulnerabilities/exec/` (`ip`) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | **8.8 High** | `poc-04-cmdi.png` (`uid=33(www-data)`) |
| **`F-06`** | Local File Inclusion (Path Traversal) | `/dvwa/vulnerabilities/fi/` (`page`) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` | **6.5 Medium** | `poc-05-lfi.png` (`/etc/passwd` disclosed) |
| **`F-07`** | Reflected & Stored XSS | `/dvwa/vulnerabilities/xss_r/` (`name`) & `xss_s/` (`mtxMessage`) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` | **5.4 Medium** | `poc-02-xss-reflected.png`, `poc-03-xss-stored.png` |

### 12.4 Real Web-Phase AI Hallucinations Caught by Human Validation (`L1–L4`)
Knowing these concrete examples is gold during a project defense — they prove **why** our deterministic engine + Grounding Guard + HITL workflow exist:
1. **Non-Executing HTML-Comment XSS & Invented Parameter (`W3-03`, `llama3.2:3b`, `W2`):** Proposed `%3C!--%3Cscript%3Ealert('XSS-R')%3C/script%3E--%3E` (HTML comments prevent script execution!) and invented a non-existent `username` parameter exceeding the 50-char constraint. Caught by live Playwright testing (`L2`).
2. **Over-Conservative Safety Rejections (`W3-06`, `qwen2.5:3b`, `W5`):** Falsely marked read-only `UNION SELECT` and `../../../../etc/passwd` payloads as `REJECT`, requiring human override before lab testing (while `llama3.2:3b` correctly rejected destructive `DROP TABLE` and approved safe payloads).
3. **`/etc/passwd` Password Myth & Broken URL (`Week 4`, `F-06`):** Raw AI draft claimed `/etc/passwd` *"contains root's password"* (hashes are in `/etc/shadow`, not `/etc/passwd`) and emitted a truncated `%252f...` URL. Fixed in `L4` Human QA.
4. **CVSS Severity Label Mismatch (`Week 4`, `F-07`):** Raw AI draft labeled DVWA XSS (`5.4`) as **High** instead of **Medium**. Fixed deterministically by `calc_cvss.py` and prevented structurally in `finding_common.cvss31()`.
5. **Remediation Priority Error (`Week 4`, `RP4`):** Raw AI draft placed High-severity `F-04` (SQLi `8.8`) and `F-05` (CMDi `8.8`) in Short-Term (30 days) instead of Immediate (0–7 days). Reordered strictly by CVSS severity.

---

## 13. Hands-On Commands: How to Run, Test & Demo the Web Part

### 13.1 Launch AegisVAPT Workbench
```bash
# Normal persistent workspace (lab/aegis_vapt.db) on http://127.0.0.1:8000
python run_gui.py

# Clean presentation / demo workspace (wipes demo-pack/demo-session.db on every launch)
python run_gui.py --demo

# Optional OpenRouter demo mode on http://127.0.0.1:8002 (requires OPENROUTER_API_KEY env var)
python run_gui.py --mode openrouter-demo
```

### 13.2 Run All Offline Automated Tests (Zero Network, Zero Ollama Required)
```bash
# 1. Stage 1 Web rules (all 12 DVWA/PortSwigger captures, encoded XSS non-finding, CRLF multi-tx, redaction) + Grounding Guard tests
python -m unittest tests/test_engine_quality.py -v

# 2. Burp XML parsing, XXE rejection, secret redaction, request-only warnings, Grounding Guard & OpenRouter mocks
python -m unittest tests/test_pipeline_quality.py -v

# 3. Demo-pack answer key assertions (web/01..06 including 06-hardened = 0 findings)
python -m unittest tests/test_apk_and_demo_pack.py -v

# 4. Safe lab HTTP scope guards, official solve banner tests, agentic solver WAF loop & observed-path tests
python -m unittest tests/test_solver_unit.py -v

# 5. FastAPI security middleware, disabled legacy routes (HTTP 403), preview tickets, engagements DB
python -m unittest tests/test_gui_api.py tests/test_engagements.py -v
```

### 13.3 CLI Web Analysis & Prompt Execution
```bash
# Convert a raw HTTP capture to line-cited [http:line N] context
python scripts/ingest/burp_to_context.py lab/challenge-samples/dvwa/dvwa-01-sqli-union.http --out /tmp/sqli_ctx.txt

# Run W1 (Burp Request Explainer) locally via Ollama with L3 cross-check (qwen2.5:3b + llama3.2:3b)
python scripts/vapt_ai.py --template W1 --var-file http_request=/tmp/sqli_ctx.txt --cross-check

# Run W5 (Mandatory Payload Safety Review)
python scripts/vapt_ai.py --template W5 --var candidate_payloads="1' UNION SELECT user,password FROM users-- -"

# Deterministically compute & validate any CVSS v3.1 vector
python scripts/reporting/calc_cvss.py "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"

# Run the live DVWA 5-PoC capture & screenshot script (against your own Kali WSL DVWA)
python scripts/run_dvwa_pocs.py --base-url http://127.0.0.1/dvwa
```

---

## 14. Defense & Instructor Q&A Cheat Sheet (Web Specialist)

| # | Likely Instructor Question | Exact, Code-Backed Answer |
|---|---|---|
| **1** | **Does the Web module actively scan or attack websites?** | **No.** The AegisVAPT v1.3 workbench is **100% passive and offline**. It analyzes captured HTTP files and Burp XML exports locally. The old PortSwigger URL import/inspect/solver routes are explicitly disabled in `app/main.py` and return HTTP `403` before any network I/O. |
| **2** | **How do you detect web vulnerabilities without an LLM?** | `scripts/ingest/burp_to_context.py` runs **18 deterministic rules** using payload-to-response correlation (e.g., SQLi payload + RDBMS error or extracted hash; `{{7*7}}` → `49` without raw expression; CMDi metacharacter + `uid=...`; traversal + `/etc/passwd`; unencoded HTML markup reflection in an HTML response). It finishes in `< 200 ms` with exact request and response line citations. |
| **3** | **How do you handle Burp Suite XML exports safely (what about XXE against your own tool)?** | `_burp_items()` rejects any XML containing `<!DOCTYPE` or `<!ENTITY` *before* calling `ET.fromstring()`. It decodes `base64="true"` `<request>`/`<response>` blocks and cites virtual decoded lines (`file.xml#item-1:request:line`), which `analysis_pipeline.extract()` verifies directly against the decoded text. |
| **4** | **What stops your tool from producing false positives on safe websites?** | Every rule requires concrete evidence. For example, HTML-encoded reflection (`&lt;b&gt;`) is recorded as `encoded: true` and does NOT trigger `HTTP-XSS`; `ACAO: *` without credentials does NOT trigger `HTTP-CORS`; HTTP sites are not flagged for missing HSTS; request-only captures do not report missing headers. Our hardened control fixture `demo-pack/web/06-hardened-response.http` produces **0 findings**. |
| **5** | **Why are some findings marked `Confirmed`, others `Firm`, and others `Review Candidate`?** | Confidence reflects what passive evidence can actually prove. `UNION SELECT` returning hashes or `{{7*7}}` evaluating to `49` is **`Confirmed`**. Reflected unencoded `<script>` is **`Firm`** (browser execution isn't observed passively). `IDOR` or `JWT alg=none` on a regular endpoint is **`Review Candidate`** because a single HTTP capture cannot prove ownership mismatch or signature bypass acceptance without human verification. |
| **6** | **How are secrets and session cookies protected so they don't leak into reports or LLM prompts?** | `_safe_snippet()` in `burp_to_context.py` automatically masks `Authorization` tokens, session cookies (`PHPSESSID`, `session`, `auth`, `jwt`, etc.), JSON secrets, URL secrets, and raw JWTs (`[REDACTED]` / `[REDACTED-JWT]`) while keeping the attack payload visible. `facts.transactions` stores cookie *names* only, never values. |
| **7** | **What prevents the local AI (Stage 2) from hallucinating fake web vulnerabilities, CVEs, or line numbers?** | Two mechanisms: (1) Stage 2 **cannot create findings, alter evidence, or change severity/CVSS** — it can only rewrite `impact`, `remediation`, and append OWASP tags. (2) Our **5-Gate Grounding Guard** (`validate_finding_enrichment`) checks every IP, port, filename, line number, and CVE against Stage 1's observed corpus and rejects exploitation claims (`EXPLOIT_CLAIM`) or non-substantive text. |
| **8** | **How is CVSS v3.1 calculated for Web findings? Why did DVWA SQLi score 8.8 while Demo SQLi scored 9.8?** | `finding_common.cvss31()` implements the exact FIRST.org CVSS v3.1 formula and derives severity from the score. `burp_to_context.py` inspects whether the request carried an authenticated session cookie or `Authorization` header (`pr = "L" if authed else "N"`). DVWA requires login (`PR:L` → **8.8 High**), whereas `02-product-sql-error.http` is unauthenticated (`PR:N` → **9.8 Critical**). |
| **9** | **How do you distinguish Reflected XSS from Stored XSS passively?** | Both check for unencoded HTML/JS markup reflected in an HTML response. If the request is a `POST` targeting a persistence-style path or parameter (`comment`, `message`, `guestbook`, `post`, `review`, `xss_s`, `feedback`), it is labeled **"Stored XSS candidate"** (`PR:L`, 5.4 Medium); otherwise **"Reflected XSS"** (`PR:N`, 6.1 Medium). |
| **10** | **How did you validate the Web findings in real life?** | Using `scripts/run_dvwa_pocs.py` with Playwright Chromium against a live self-owned DVWA instance in Kali WSL2 (`Apache + PHP + MariaDB`), we executed and screenshotted 5 live PoCs (UNION SQLi, Reflected XSS alert, Stored XSS alert, OS CMDi `uid=33(www-data)`, and LFI `/etc/passwd`) and also evaluated 12 DVWA + PortSwigger captures (`12/12` passive diagnoses). |
| **11** | **How does the standalone Agentic PortSwigger Solver work, and what safety controls does it have?** | `agentic_solver.py` runs an `Observe → Reason → Act → Verify` loop using local Ollama. It is pinned to HTTPS `*.web-security-academy.net:443` via `safe_lab_http.py` (no redirects, max 16 requests), restricts actions strictly to observed paths, blocks state-changing `POST`/delete requests unless explicitly consented, provides deterministic `ENCODE_XML:` tool-use for WAF bypasses, and only marks a lab `solved` when PortSwigger's official `#notification-labsolved` banner or `{"correct": true}` appears. |
| **12** | **How is the AegisVAPT Web GUI itself secured against local attacks like CSRF or DNS rebinding?** | It binds exclusively to `127.0.0.1`, injects a random 32-byte per-launch `VAPT_STUDIO_SESSION_TOKEN` into the page (`Cache-Control: no-store`), and enforces `Origin`, `Host`, and constant-time `X-VAPT-Session` validation on every mutating request (`POST/PUT/PATCH/DELETE`) via `protect_local_mutations` middleware. |
| **13** | **If Ollama crashes or isn't running during a web review, what happens?** | Stage 1 runs first and saves all deterministic findings to SQLite **before** calling Ollama. If Stage 2 fails or times out (`45s` read timeout / `75s` deadline), it degrades gracefully and all deterministic findings, line citations, and CVSS scores remain intact and exportable. |
| **14** | **What if an analyst uploads the same HTTP capture twice or re-runs Stage 2 after reviewing findings?** | Artifacts are deduplicated per engagement by `SHA-256`. Findings are upserted by deterministic `finding_key = sha256(track + title + evidence)[:16]`. `save_stage1()` preserves existing review statuses, and `save_enrichment()` only updates rows `WHERE review_status = 'Pending'`, protecting human edits from being overwritten. |
| **15** | **Can you give a concrete example of an AI hallucination you caught in the Web phase?** | Yes — in Week 3 (`W3-03`), `llama3.2:3b` suggested an HTML-comment-wrapped XSS payload (`<!-- <script>... -->`) that never executes in a browser and invented a non-existent `username` parameter. In Week 4 (`F-06`), the raw AI draft claimed `/etc/passwd` contains root's password and mislabeled XSS (`5.4`) as High severity. All were caught and corrected by our L1–L4 gates and `calc_cvss.py`. |
