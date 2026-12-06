# Presentation Speaker Script — CYVEX Web Track (Slides 13, 14, 15 & 16)

> **Deck:** `deliverables/CYVEX-DEPI-Project5-Defense.pptx` (**CYVEX v1.5** — Team 2 | `CAI5_ISS3_S3`)  
> **Important Note:** In this updated **CYVEX** deck (23 slides total), the **Web Application Security** track expanded from 3 slides to **4 slides**: **Slides 13, 14, 15, and 16** (`Week 3 · Web (1 of 4)` through `Week 3 · Web (4 of 4)`). All 4 slides are fully scripted below.  
> **Estimated Delivery Time:** ~8–10 minutes total (~2–2.5 minutes per slide at a calm, confident engineering pace)  
> **Position in Deck:** Follows **Slide 12 (Week 2 · Active Directory, 2 of 2)** → Hands off to **Slide 17 (Week 3 · Mobile, 1 of 3)**

---

## Delivery Tips Before You Start
- **Use the new project name:** Always say **CYVEX** (never the old name).
- **Tell the 4-slide story clearly:**
  1. **Slide 13 (`1 of 4`):** How CYVEX ingests Burp/HTTP captures, pairs AI prompts (`W1`, `W2`, `W5`) with safety gating and secret masking, and calibrates confidence (`Review Candidate`).
  2. **Slide 14 (`2 of 4`):** Under the hood of `burp_to_context.py` — our **20 deterministic `HTTP-*` rules**, how we separate `Confirmed` response proof from `Review Candidate` indicators, and our **0-finding** hardened control.
  3. **Slide 15 (`3 of 4`):** Live L2 lab verification — our 4 real Playwright PoC screenshots on our own isolated **DVWA** instance in Kali WSL2.
  4. **Slide 16 (`4 of 4`):** Scaling to **12/12** DVWA + PortSwigger captures and streaming **Stage 2 local AI (`qwen2.5:3b`)** behind our **fail-safe Grounding Guard**.
- **Pointer Cues:** Follow the `[POINTER CUE]` notes to point directly at screenshots, KPI cards, and table rows instead of reading bullet text word for word.

---

## SLIDE 13 — Week 3 · Web (1 of 4)
### On-Screen Title: *Web: AI explains Burp/HTTP traffic and suggests safe payloads*

**What is visible on screen:**
- **Left / Bullets (5 points):**
  - `W1 · request explainer`: each request/response pair is explained with exact line citations; `burp_to_context.py` strips noise first.
  - `W2 · payload suggester`: proposes test payloads for the parameter that reflects or errors.
  - `W5 · safety gate`: rejects destructive payloads (`DROP TABLE`, `rm`, `shutdown`) before anything is tried in the lab.
  - `Secrets masked`: `Authorization` headers, cookies, JWTs and keys appear as `[REDACTED]`.
  - `Calibrated`: `JWT alg=none` is a `Review Candidate` — the capture does not prove the server accepted it.
- **Right Visual (`image10.png`):** Real screenshot of the CYVEX workbench showing three HTTP captures analyzed — error-based SQLi (`Critical`), reflected XSS, and cookie/header issues.

---

### Full Spoken Script — Slide 13

**[OPENING & HANDOFF FROM SLIDE 12 — ACTIVE DIRECTORY]**

> "Thank you. Now that we have walked through Network Reconnaissance and Active Directory analysis in Week 2, let's move into **Week 3**, where I will present the **Web Application Security** track in **CYVEX**.
>
> Across the next four slides, I will show you how CYVEX handles web evidence from start to finish: first, how we combine grounded AI prompts with a strict payload safety gate and automatic secret redaction; second, the deterministic HTTP rule engine inside `burp_to_context.py`; third, our live proof-of-concept validations against our own DVWA lab; and fourth, our 12-challenge DVWA and PortSwigger suite paired with live Stage 2 local AI behind our Grounding Guard."

**[POINTER CUE: Gesture to the first three bullets — `W1`, `W2`, and `W5`]**

> "Let's start here on Slide 13 with how a pentester actually interacts with HTTP traffic in CYVEX.
>
> During a web assessment—whether the analyst captures traffic manually in Burp Suite Proxy and Repeater, or collects authorized web evidence through CYVEX's scoped active tools—they end up with raw HTTP requests and responses. Raw HTTP is noisy, repetitive, and full of sensitive session tokens. If you just paste raw captures into a small local LLM, the model loses track of line numbers, leaks credentials, or proposes unsafe payloads.
>
> So we built a disciplined, step-by-step web workflow around **`scripts/ingest/burp_to_context.py`** and our grounded web prompt library:
> - First, **`burp_to_context.py`** parses raw `.http` transcripts and Burp Suite XML `<items>` exports—stripping noise and tagging every line as `[http:line N]`. And before parsing any Burp XML file, it explicitly rejects `<!DOCTYPE` and `<!ENTITY` declarations so a hostile export cannot trigger XXE against our own workbench.
> - Next, **`W1` — our Request Explainer** — walks through each captured request/response pair, identifies every query, form, JSON, XML, and cookie parameter, notes the visible authentication mechanism, and ranks candidate vulnerability classes while citing exact `[http:line N]` evidence.
> - Then, **`W2` — our Payload Suggester** — proposes up to five non-destructive test payloads specifically targeting the parameter that reflected or threw an error, complete with constraints and the expected indicator to look for in the response.
> - Crucially, **nothing proposed by the AI goes straight to a target**. Every candidate payload passes through **`W5` — our mandatory Safety Gate**. `W5` audits each payload to verify it is non-destructive, reversible, and confined to our isolated lab, explicitly rejecting dangerous commands like `DROP TABLE`, `rm`, or `shutdown` before a human ever runs a test."

**[POINTER CUE: Move to Bullets 4 & 5 — Secrets masked & Calibrated confidence]**

> "Two design details on this slide are especially important for real-world VAPT work:
>
> First, **automatic secret masking**. Real HTTP captures carry live `Authorization: Bearer` tokens, `PHPSESSID` session cookies, JWTs, and JSON API keys. Inside CYVEX, our redactor automatically replaces those credential values with **`[REDACTED]`** before anything is stored, rendered on screen, or passed to a local model—while keeping the attack payload visible so the technical proof remains intact.
>
> Second, **calibrated confidence**. Look at the last bullet: when a captured request contains an unsigned **`JWT alg=none`** token—like in our demo orders API capture—the capture shows the token was *sent*, but the response doesn't conclusively prove the server accepted an unsigned admin forgery. Instead of exaggerating and screaming 'Critical', CYVEX flags it honestly as a **`Review Candidate`**, telling the analyst clearly that server acceptance still needs human verification."

**[POINTER CUE: Point to the real workbench screenshot on the right (`image10.png`)]**

> "And you can see this running live in the real CYVEX screenshot on the right: three captured HTTP files analyzed inside one engagement—flagging an unauthenticated error-based SQL Injection as **Critical**, reflected XSS, and missing session cookie flags and security headers, every single one linked back to its exact source line.
>
> Now, how does CYVEX detect all of those deterministically—without relying on the LLM to guess? Let's open the hood of `burp_to_context.py` on Slide 14."

---

## SLIDE 14 — Week 3 · Web (2 of 4)
### On-Screen Title: *Web deterministic rules and HTTP evidence* (`BURP_TO_CONTEXT.PY`)

**What is visible on screen:**
- **Top 4 KPI Cards:**
  - **`20 Rules`** — distinct `HTTP-*` rule IDs
  - **`Confirmed`** — response supports the finding
  - **`Review Candidate`** — indicator needs analyst review
  - **`0 Findings`** — hardened HTTP fixture
- **6-Row Rule Architecture Table:**
  1. `HTTP-SQLI` | SQL injection | `CWE-89` | Checks request and response evidence together.
  2. `HTTP-CMDI / HTTP-LFI` | Command injection and LFI | `CWE-78 / 22` | Distinguishes response proof from request indicators.
  3. `HTTP-SSRF / SSTI / XXE` | Server-side input handling | `CWE-918 / 1336 / 611` | Separates response evidence from weaker signals.
  4. `HTTP-XSS` | Reflected markup | `CWE-79` | Checks for unencoded request markup in HTML.
  5. `HTTP-JWT-NONE / IDOR / CSRF` | Authentication and access | `CWE-347 / 639 / 352` | Keeps acceptance or authorization gaps under review.
  6. `HTTP-COOKIE / HEADERS / CORS` | HTTP configuration | `CWE-614 / 693 / 942` | Reviews cookie flags, response headers and origin policy.
- **Footer:** *Findings cite request or response lines. Evidence display masks supported credentials as `[REDACTED]`.*

---

### Full Spoken Script — Slide 14

**[OPENING — POINTER CUE: Point to the 4 KPI Cards across the top (`20 Rules`, `Confirmed`, `Review Candidate`, `0 Findings`)]**

> "Slide 14 shows the deterministic Stage 1 engine that makes our web analysis fast, repeatable, and trustworthy: **`scripts/ingest/burp_to_context.py`**.
>
> Just like the Nmap engine we saw earlier in Week 2, CYVEX never asks a 3-billion-parameter LLM to 'hunt for bugs' from scratch. Instead, Stage 1 runs **20 deterministic `HTTP-*` rules** directly over every paired request and response—finishing in milliseconds and citing exact 1-based request and response line numbers before any AI model is ever invoked.
>
> And look at the second and third cards at the top: our rules deliberately separate **`Confirmed`** findings—where the server's response directly proves the vulnerability—from **`Review Candidate`** items, where a suspicious request indicator is present but needs human confirmation. That honesty is what eliminates noisy false alarms."

**[POINTER CUE: Walk cleanly down the 6 rows of the table on screen]**

> "Let me briefly walk you through the six rule families in this table and how each one correlates evidence:
>
> 1. **Row 1 — `HTTP-SQLI` (`CWE-89`):** Checks request and response together. It detects SQL payloads across query, form, JSON, and cookie parameters—including error-based SQLi when the response leaks a real MySQL, PostgreSQL, Oracle, SQLite, or MSSQL syntax error, and UNION-based SQLi as **`Confirmed`** when a `UNION SELECT` returns extracted password hash patterns in a 200 OK response. It even adapts CVSS Privileges Required automatically: `PR:L` if a session cookie or `Authorization` header was present, and `PR:N` if unauthenticated.
> 2. **Row 2 — `HTTP-CMDI` and `HTTP-LFI` (`CWE-78` / `CWE-22`):** For command injection, it pairs shell metacharacters like `; id` with real OS command output such as `uid=... gid=...`. For path traversal and LFI, it only marks **`Confirmed`** when traversal payloads return actual file contents like `root:x:0:0:` from `/etc/passwd`; if a traversal payload appears without file content in the response, it downgrades cleanly to a low-confidence `Review Candidate` indicator.
> 3. **Row 3 — `HTTP-SSRF`, `HTTP-SSTI`, and `HTTP-XXE` (`CWE-918` / `CWE-1336` / `CWE-611`):** Again, proof over guesswork.
>    - For **SSRF**, it checks whether an internal or cloud metadata URL—like `169.254.169.254` or `192.168.0.1`—was actually reflected back from the server, separating real SSRF from plain URL-valued `Review Candidate` inputs.
>    - For **SSTI**, it parses expressions like `{{7*7}}`, computes `49` mathematically, and confirms `49` appears in the response while the raw `{{7*7}}` does *not*—proving server-side template execution.
>    - For **XXE**, it checks XML bodies for external `<!ENTITY ... SYSTEM` declarations correlated with disclosed file contents—even inside `400 Bad Request` error responses.
> 4. **Row 4 — `HTTP-XSS` (`CWE-79`):** Tracks every reflected parameter and distinguishes raw reflection from HTML-escaped reflection. If the server safely encodes `<script>` to `&lt;script&gt;`, CYVEX records an encoded reflection and raises **zero** XSS findings. It only fires when unencoded HTML or JavaScript markup lands in an HTML response—and distinguishes Reflected XSS from POST-based Stored XSS candidates.
> 5. **Row 5 — `HTTP-JWT-NONE`, `HTTP-IDOR`, and `HTTP-CSRF` (`CWE-347` / `CWE-639` / `CWE-352`):** Decodes JWTs directly from `Authorization` and `Cookie` headers, checks state-changing requests lacking anti-CSRF tokens (boosting confidence when a foreign `Referer` is present), and detects object IDs returning sensitive JSON fields like `apiKey` or `email`—while keeping authorization gaps like IDOR and unconfirmed `alg=none` tokens honestly labeled as **`Review Candidate`** until a human checks session ownership.
> 6. **Row 6 — `HTTP-COOKIE`, `HTTP-HEADERS`, and `HTTP-CORS` (`CWE-614` / `CWE-693` / `CWE-942`):** Even on normal traffic with zero attack payloads, these rules audit session cookies for missing `HttpOnly`, `Secure`, and `SameSite` flags, aggregate missing HTML security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, and `HSTS` on HTTPS only) into a single clean finding to prevent alert fatigue, and flag CORS only when `Access-Control-Allow-Credentials: true` is combined with an arbitrary reflected or `null` Origin—ignoring benign `ACAO: *`."

**[POINTER CUE: Point to the 4th KPI Card — `0 Findings · hardened HTTP fixture`]**

> "And look at the fourth card at the top right: **`0 Findings` on our hardened HTTP fixture** (`06-hardened-response.http`). That capture has HSTS, a strict CSP, `X-Frame-Options: DENY`, `nosniff`, and a `__Host-` session cookie with `Secure`, `HttpOnly`, and `SameSite=Strict`. Every single one of our 20 rules stays completely quiet on it—proving our precision is just as strong as our detection.
>
> Next, on Slide 15, let's look at how we validated our findings live against a real vulnerable web application."

---

## SLIDE 15 — Week 3 · Web (3 of 4)
### On-Screen Title: *Validated PoCs on our own DVWA (Kali WSL2)*

**What is visible on screen:**
- **4 Real Playwright Chromium PoC Screenshots (side by side / grid) with concise captions:**
  1. **SQL injection (UNION)** — `user hashes extracted`
  2. **Reflected XSS** — `alert fired in browser`
  3. **Command injection** — `uid=33(www-data)`
  4. **Local file inclusion** — `/etc/passwd read`
- **Bottom Banner:** *"Every AI-suggested payload passed the W5 safety gate first; all PoCs ran only against our own DVWA and were captured with Playwright."*

---

### Full Spoken Script — Slide 15

**[OPENING & CONTEXT FOR L2 LIVE VALIDATION]**

> "Slide 15 demonstrates our **L2 Lab-Executed Verification** during Week 3.
>
> Because one of our core rules in CYVEX is that an AI suggestion is never trusted until verified against reality, we deployed a completely isolated, self-owned **DVWA** instance—running Apache 2.4.68, PHP 8.4.22, and MariaDB 11.8.8 inside our Kali WSL2 environment.
>
> To make our live testing clean, ethical, and reproducible, every AI-suggested payload first passed the **`W5` safety gate** and human sign-off. And this actually caught real AI mistakes before we ever reported them: for example, `llama3.2:3b` suggested an HTML-comment-wrapped XSS payload (`<!-- <script>...</script> -->`) that never executes in a browser and invented a `username` parameter that doesn't exist in DVWA—logged as hallucination `W3-03`.
>
> Once we approved the safe payloads, we automated the live verification with Playwright in **`scripts/run_dvwa_pocs.py`**, which logs into DVWA, sets the lab to `low` security, executes the approved payloads in headless Chromium, saves the redacted raw HTTP request/response transcripts, and captures the exact full-page screenshots you see here—which became findings **`F-04` through `F-07`** in our final report."

**[POINTER CUE: Gesture across each of the 4 Playwright screenshots one by one]**

> "Walking through the four verified proofs of concept on screen:
>
> 1. **First, UNION-Based SQL Injection (`F-04`, CVSS 8.8 High):** On `/vulnerabilities/sqli/`, injecting `1' UNION SELECT user,password FROM users-- -` into the `id` parameter extracted all five database accounts and their MD5 password hashes—`admin`, `gordonb`, `1337`, `pablo`, and `smithy`. Notice it scores **8.8 High** rather than 9.8 Critical because DVWA requires authentication (`PR:L`), which our CVSS engine computes accurately.
> 2. **Second, Reflected XSS—and we also verified Stored XSS (`F-07`, CVSS 5.4 Medium):** On `/vulnerabilities/xss_r/`, submitting `qwen2.5:3b`'s approved payload `<script>alert('XSS-R')</script>` into the `name` parameter triggered a live JavaScript `alert()` dialog captured directly by Playwright's browser dialog listener—and on `/vulnerabilities/xss_s/`, we also persisted `<script>alert('XSS-S')</script>` into the MariaDB guestbook and confirmed it fired on reload. During Week 4 QA, our deterministic CVSS calculator also caught the raw AI draft mislabeling this 5.4 Medium finding as High.
> 3. **Third, OS Command Injection (`F-05`, CVSS 8.8 High):** On `/vulnerabilities/exec/`, posting `ip=127.0.0.1; id` broke out of the ping command and executed `id` in the Kali WSL shell, returning **`uid=33(www-data) gid=33(www-data)`** right in the page—proving Remote Code Execution as the web server user.
> 4. **Fourth, Local File Inclusion (`F-06`, CVSS 6.5 Medium):** On `/vulnerabilities/fi/`, passing `../../../../../../etc/passwd` to the `page` parameter escaped the web root and disclosed `/etc/passwd` starting with `root:x:0:0:root:/root:/bin/bash`. And here too, human L4 review caught a classic AI hallucination in Week 4: the raw AI draft claimed `/etc/passwd` *'contains root's password'*, which we corrected to its true risk—system account disclosure and arbitrary local file read, since hashes live in `/etc/shadow`.
>
> That proves our workflow end to end on live DVWA. Now on my final slide—Slide 16—let's see how we tested CYVEX across 12 diverse web vulnerability classes and added live local AI enrichment behind our Grounding Guard."

---

## SLIDE 16 — Week 3 · Web (4 of 4)
### On-Screen Title: *Local AI enrichment behind a grounding guard*

**What is visible on screen:**
- **Top / Stat Cards (3 KPIs):**
  - **`12 / 12`** — fixed DVWA + PortSwigger captures
  - **`2 / 2`** — AI enrichments accepted
  - **`≈ 1.7 s`** — per finding (warm model)
- **Visual (`image15.png`):** Real CYVEX workbench screenshot showing Stage 2 live SSE streaming of `qwen2.5:3b` enriching findings with accepted status and Grounding Guard checks.
- **4 Bullets:**
  - **Live in the workbench:** `qwen2.5:3b` streams improved impact and remediation text into the page.
  - **Grounding guard:** the guard rejects fields containing references that fail its checks.
  - **Challenge suite:** 6 DVWA + 6 PortSwigger captures (SQLi, XSS, CMDi, LFI, CSRF, SSRF, XXE, SSTI, IDOR, JWT) — capture-based triage.
  - **Fail-safe:** rule findings are saved before the model runs; losing Ollama loses nothing.

---

### Full Spoken Script — Slide 16

**[OPENING — POINTER CUE: Point to the `12 / 12` KPI card and Bullet 3 — Challenge suite]**

> "On Slide 16—the final slide of our Web track—we address two key questions: **coverage** beyond classic DVWA bugs, and **how we keep local AI completely safe from hallucinations inside the live workbench**.
>
> First, for coverage, we built a **12-capture challenge suite** under `lab/challenge-samples/` combining **6 DVWA captures**—UNION SQLi, Reflected XSS, Stored XSS, Command Injection, LFI, and CSRF password change with a foreign `Referer`—and **6 PortSwigger Web Security Academy patterns**:
> - **SSRF** hitting an internal admin panel via `stockApi`,
> - **XXE** leaking `/etc/passwd` inside an XML error response,
> - **SSTI** evaluating `{{7*7}}` to `49`,
> - **IDOR** exposing another user's `email` and `apiKey` via `id=carlos`,
> - **JWT `alg=none`** accepted on an Administrator Dashboard, and
> - **Error-Based Blind SQLi** inside a `TrackingId` cookie triggering a PostgreSQL `CAST` error.
>
> Across all **12 out of 12** captures, our Stage 1 rules (`burp_to_context.py`) identify the exact vulnerability with exact request and response line citations—verified continuously by our offline unit tests (`tests/test_engine_quality.py`)—and our passive `W1` evaluation on local `qwen2.5:3b` also achieved **12 out of 12** capture-based diagnoses."

**[POINTER CUE: Point to the real CYVEX screenshot (`image15.png`) and the `2 / 2` and `≈ 1.7 s` KPI cards]**

> "Now look at the real CYVEX workbench screenshot—this shows **Stage 2 Local AI Enrichment** running live on an HTTP capture (`05-fetch-preview-ssrf.http`, which triggers both AWS metadata SSRF and SSTI).
>
> Here is how Stage 2 works under the hood:
> 1. **Fail-Safe Persistence First:** Look at the last bullet—**Stage 1 rule findings are saved into SQLite *before* Ollama is ever called**. Even if Ollama is turned off, crashes, or times out, we lose nothing: every deterministic finding, `file:line` citation, and CVSS score is already safely stored and ready for review.
> 2. **Live Token Streaming:** When Ollama is running locally on `127.0.0.1:11434`, `qwen2.5:3b` enriches one grounded finding at a time over Server-Sent Events—taking roughly **1.7 seconds per finding on a warm model**—and here **2 out of 2** enrichments were accepted.
> 3. **Strict Scope for the Model:** Using a strict JSON schema (`ENRICH_SCHEMA`), the local LLM is only allowed to improve the business and technical wording of **`impact`**, **`remediation`**, and complementary **`OWASP`** tags. It can never invent new findings, never alter evidence lines, never change severity or CVSS, and never overwrite a finding an analyst has already reviewed."

**[POINTER CUE: Move to Bullet 2 — Grounding guard]**

> "And every single field the model returns must pass through our **Grounding Guard** (`validate_finding_enrichment` in `scripts/analysis_pipeline.py`) before it is accepted into the database.
>
> The guard checks the AI's output against everything Stage 1 actually observed:
> - If the model mentions **any IP address, port number, hostname, file name, line number, AD account, or CVE ID** that was never present in Stage 1's evidence, that field is **immediately rejected**.
> - If the model overclaims exploitation from a passive capture—saying *'we successfully exploited'* or *'dumped the database'*—it is **rejected**.
> - If it returns non-substantive filler or tries to replace Stage 1's deterministic CWE, it is **rejected**.
> - Whenever a field fails a check, the workbench logs the rejection visibly and **keeps Stage 1's verified deterministic text intact**. And the human analyst still makes the final decision on every finding."

**[CLOSING HANDOFF TO SLIDE 17 — MOBILE]**

> "To wrap up the Web track: CYVEX gives web pentesters grounded request/response ingestion with automatic `[REDACTED]` secret masking, 20 deterministic `HTTP-*` rules with zero false alarms on hardened traffic, live DVWA L2 proofs of concept, 12 out of 12 DVWA and PortSwigger capture triage, and fail-safe Stage 2 local AI enrichment fenced by our Grounding Guard.
>
> With the Web application tier complete, I will now hand over to my teammate to present the second half of Week 3: **Mobile Application Analysis** on Slide 17. Thank you."

---

## Quick-Reference Numbers Card (CYVEX Deck — Slides 13–16)

| Metric | Exact Value on Slide | Slide # |
|---|---|---|
| Project Name & Team | **CYVEX (v1.5)** · Team 2 (`CAI5_ISS3_S3`) | All |
| Web Prompt Templates | **`W1`** (explainer), **`W2`** (payloads), **`W5`** (safety gate) (+ `W3`, `W4`, `PS1`) | Slide 13 |
| Deterministic HTTP Rules | **`20 Rules`** (`HTTP-*` in `burp_to_context.py`) | Slide 14 |
| Confidence Calibration | **`Confirmed`** (response proof) vs. **`Review Candidate`** (needs analyst review) | Slides 13–14 |
| Hardened HTTP Control | **`0 Findings`** (`06-hardened-response.http`) | Slide 14 |
| Live DVWA PoCs Shown | **4 screenshots** (UNION SQLi, Reflected XSS, CMDi `uid=33(www-data)`, LFI `/etc/passwd`) + Stored XSS verified | Slide 15 |
| Passive Challenge Suite | **`12 / 12`** (`6 DVWA + 6 PortSwigger` fixed captures) | Slide 16 |
| Stage 2 Live Enrichment | **`2 / 2`** accepted · **`≈ 1.7 s`** per finding (warm `qwen2.5:3b`) | Slide 16 |

---

## Rapid-Fire Committee Q&A (Tailored to CYVEX v1.5)

1. **Q: "Does CYVEX send payloads to websites itself, or do you feed it captures?"**
   - *Answer:* "In the evidence-review pipeline we just showed (Slides 13–16), CYVEX is completely passive—you feed it captured HTTP requests and responses (raw `.http` or Burp XML exports), and `burp_to_context.py` correlates requests with server responses and inspects passive headers/cookies/JWTs without touching any target. In CYVEX v1.5 Active Mode (introduced on Slides 2–4), any authorized active web collection—like Katana, Arjun, Dalfox, or sqlmap—runs separately behind an explicit **Scope Guard** tied to the engagement, and its captured outputs flow right back into this exact same Stage 1 → Stage 2 → Human Review pipeline."
2. **Q: "What happens if I upload ONLY an HTTP request without a response?"**
   - *Answer:* "CYVEX never sends that request out to fetch a response. Instead, it logs a coverage warning saying response-dependent checks (headers, cookies, reflections) were not assessed, and only reports what is strictly provable from the request alone—like secrets in URLs, missing JWT `exp`, or low-confidence `Review Candidate` indicators."
3. **Q: "How do you prevent false positives on XSS and JWT?"**
   - *Answer:* "For XSS, we check both raw reflection and `html.escape()` encoded reflection; if the server properly HTML-encodes `<script>` as `&lt;script&gt;`, we raise zero XSS findings. For JWT `alg=none`, we only mark it `Confirmed` if the response proves privileged admin acceptance; otherwise—like on a normal API endpoint—we mark it `Review Candidate` so the analyst checks it."
4. **Q: "What if the local LLM (Ollama) is slow, crashes, or starts hallucinating during Stage 2?"**
   - *Answer:* "Two layers protect us: first, Stage 1 deterministic findings and `file:line` citations are saved to SQLite *before* Ollama is called, so losing Ollama loses zero findings. Second, our Grounding Guard rejects any AI field that invents an unseen IP, port, file, line, CVE, or passive exploitation claim—leaving Stage 1's verified deterministic text intact."
5. **Q: "Why did you test on DVWA and how did you keep payloads safe?"**
   - *Answer:* "DVWA ran inside our completely isolated local Kali WSL2 environment. Every AI-proposed payload went through prompt `W5` (our safety gate) plus human approval to block destructive commands like `DROP TABLE`, and then ran reproducibly via Playwright (`run_dvwa_pocs.py`) with `PHPSESSID` redacted."
