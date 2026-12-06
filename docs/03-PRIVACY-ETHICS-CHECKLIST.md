# 03 — Privacy & Ethics Checklist (mandatory)

> **This checklist is a hard gate.** It must be fully ✅ before any test in any week.
> Failure of a single item = stop testing until resolved.

---

## 1. Privacy rules (local AI and target traffic)

| # | Rule | Why |
|---|---|---|
| P1 | `VAPT_STUDIO_MODE=local` is the default: Ollama inference is restricted to loopback. Verify the mode and configured endpoint before each run. Local mode never sends analysis to OpenRouter. | Keep evidence local by default |
| P2 | `VAPT_STUDIO_MODE=openrouter-demo` is an **explicit external-disclosure mode**, not offline. Preview the exact outbound payload and provider/model/disclosure notice, review and redact it, then separately consent for that analysis. A missing consent or missing `OPENROUTER_API_KEY` must not send anything. Treat a key as permission to authenticate, **not** as consent. | Avoid unintended upload of sensitive artifacts |
| P2a | In demo mode, only the approved OpenRouter HTTPS API origin is permitted; redirects, other origins, and provider errors fail closed. No automatic fallback that silently sends data to another provider. Never enter a real key or make a live provider request during automated tests. | Prevent uncontrolled disclosure |
| P2b | The preview and actual request must use the same bounded, sanitized, evidence-grounded facts. Re-preview whenever the input changes. Provider prose cannot create findings, change citations/severity, or claim exploitation without evidence; retain deterministic output if enrichment fails. | Make review meaningful and results auditable |
| P2c | Legacy PortSwigger import/inspection and solver routes remain disabled. Active Mode (v1.5) is the only target-contact path and requires a saved scope plus explicit authorization. Do not mistake historical documentation for a live authorization. | Make current network behavior explicit |
| P3 | Historical Port Solver code remains in the repository but its GUI route is disabled in both modes. Local artifact analysis stays on saved files; Active Mode contacts only the recorded in-scope targets. | Keep target contact bounded and explicit |
| P4 | `evidence/` and `reports/` are gitignored by default; review any deliverable explicitly added to Git before pushing. | Avoid accidental data disclosure |
| P5 | Before pushing any file to GitHub: search it for usernames, IPs, hostnames, domains, screenshots. | Accidental leak prevention |
| P6 | Redact real personal data from **any** artifact that could be shared (this project uses no real data at all). | Compliance |

**Data handling matrix**

| Data type | May enter prompts? | May enter repo? | May enter evidence/ (gitignored)? |
|---|---|---|---|
| Synthetic lab configuration (no credentials) | Local: yes. Demo: only after exact payload preview and per-run consent | sanitized config only | if needed, access-controlled |
| Lab HTTP captures/screenshots | Local: minimize/redact first. Demo: do not upload raw captures; only reviewed sanitized facts if authorized | only sanitized examples | local, access-controlled |
| Real client or third-party data | Never in this project, including OpenRouter demo | never | never |
| Passwords, session cookies, API keys (even lab-generated) | Never include in OpenRouter demo; redact before local inference too | never | never; redact before logging |
| Authorized in-scope target responses (Active Mode) | Yes, parsed locally after the Scope Guard; AI enrichment follows the same local/demo rules | only sanitized examples | local, access-controlled |

---

## 1b. Active Mode gates (v1.5)

| # | Rule | Why |
|---|---|---|
| A1 | **No collection without a saved engagement scope.** Record a platform/lab and confirm explicit authorization before any Active command. Scope accepts exact IPs, CIDRs and hostnames; subdomains require `*.domain` or full DNS resolution inside an authorized CIDR. | Tie every command to a recorded permission |
| A2 | The **Scope Guard runs before every WSL execution** and fails closed. Targets outside the saved scope are blocked, and hosts discovered by subfinder never expand authorization. | Prevent accidental out-of-scope traffic |
| A3 | Only **fixed tool argument vectors** are allowed. The browser cannot submit shell strings; tools run via `wsl.exe --exec` with per-tool timeouts. | Remove arbitrary command execution |
| A4 | **Every command and import is audited** (tool, target/file, status, exit code, full command, log path) and the audit appears in the report's Rules of Engagement. Review it before releasing the report. | Make active behavior reviewable |
| A5 | Active collection is **bounded and non-destructive**: Network uses subfinder/httpx/nmap; Web uses bounded Katana/Gospider/ffuf/Arjun then Dalfox, sqlmap level 1/risk 1, Nikto and nuclei without blind OOB/interactsh. No custom payloads, autonomous exploitation, data exfiltration or scope expansion. | Keep the collection bounded |
| A6 | **Hexstrike / saved output import** is a local file path: no command executes and no MCP connection is used. It is recorded as an import and parsed by the same Stage 1 path. | Separate evidence import from target contact |
| A7 | **AD secrets are per-run only.** Never store AD passwords in engagement notes, scope, artifacts, screenshots or reports. The runner must redact them from argv display/live logs/audit, and the browser field must clear after execution. Review the final Rules of Engagement for accidental secrets. | Prevent credential disclosure |
| A8 | **AD collection cannot fan out silently.** BloodHound is restricted to DCOnly with pinned DC/GC/nameserver; Certipy uses `-dc-only`; SMBMap uses `--no-write-check`; DNSRecon uses standard records only. Do not enable whole-domain computer collection unless every computer is separately in scope. | Keep AD traffic on the authorized host |
| A9 | **Discovery output is not authorization.** Katana/Gospider stay on the target FQDN without redirects; Arjun uses a small wordlist and only valid non-credential parameters reach Dalfox/sqlmap/nuclei. Gospider requires an FQDN and is skipped for IP/localhost. | Prevent crawler and injection scope creep |

---

## 2. Ethics rules (authorized testing only)

| # | Rule |
|---|---|
| E1 | **Test only machines you own or have explicit written authorization to test.** Record the platform/lab and save the exact scope + authorization before any Active Mode command. |
| E2 | No scanning, probing or testing of any third-party/public system outside a recorded authorization — including "just to try". No client or unrelated internet host is an acceptable target. |
| E3 | If the workflow is ever reused on a real engagement: written authorization, defined scope, defined time window, and a contact for incident escalation are **prerequisites**. |
| E4 | AI is an assistant, not the operator. **Every** action (command, script, payload) is reviewed by a human before execution. |
| E5 | AI-generated scripts are never run with elevated privileges on first run; they run in the lab, read-only first. |
| E6 | Non-destructive testing only in this project: no data destruction, no persistence mechanisms, no denial-of-service. |
| E7 | AI assistance is **disclosed** in the report methodology ("AI-assisted with human validation — see SOP"). |
| E8 | Findings and severity are owned by the human analyst. AI drafts are inputs, not conclusions. |
| E9 | Active Mode uses fixed, bounded collection and vulnerability validation only: no arbitrary shell, autonomous exploitation, data exfiltration or scope expansion from discovery. Stop if the target behaves unexpectedly or falls outside the recorded authorization. |

---

## 3. Pre-session checklist (tick each working session)

```
[ ] P1 — confirm `VAPT_STUDIO_MODE`; in local mode Ollama URL is loopback and no external inference is selected
[ ] P2 — if demo mode: use only synthetic data, inspect `/api/analysis-preview` before every changed input, verify sanitization/provider/model, and explicitly consent for this run; key is present only in environment, never browser/logs/screenshots
[ ] P2a — if demo mode: understand OpenRouter receives the reviewed payload and may process/store it under its terms; do not use it for real client/third-party data
[ ] P3 — legacy solver routes remain disabled; only Active Mode may contact targets, and only after A1–A2 below
[ ] P4 — `git status` reviewed; staged files contain no secrets or unrelated lab data
[ ] A1 — Active Mode: platform/lab recorded, exact scope saved, explicit authorization confirmed
[ ] A2 — Active Mode: target and discovered hosts match the saved scope; subdomains require an explicit `*.domain` or full DNS resolution inside an authorized CIDR
[ ] A3 — Active Mode: only the fixed tool list/argument vectors are used; no shell input
[ ] A4 — command/import audit has no unexpected target, command, or secret
[ ] A7 — AD username/password are supplied only for this run and verified as [REDACTED] in command display, logs and report
[ ] A8 — BloodHound=DCOnly, Certipy=-dc-only, SMBMap=--no-write-check, DNSRecon=standard; no whole-domain fan-out
[ ] A9 — Web crawlers are FQDN-pinned and Arjun forwarding excludes session/token/password/auth parameters
[ ] E1 — every active target is an authorized training instance or self-owned lab
[ ] E4 — inspect the proposed action and evidence; use consent only for this lab run
```

## 4. Pre-push checklist (before `git push`)

```
[ ] git status — only intended files staged
[ ] grep for lab hostnames/IPs in files that will be pushed (configs belong in templates, not outputs)
[ ] No screenshots in the repo (including `tests/screenshots/`; keep them local or remove them before staging)
[ ] No model outputs, previews, or request logs containing credentials pushed
[ ] No `OPENROUTER_API_KEY` or other provider secrets in source, `.env`, test fixtures, terminal captures, or Git history
[ ] Rules of Engagement / command audit reviewed: only the authorized scope and intended commands appear, and no secret or third-party host is embedded in command text or log paths
```

## 5. Incident rule

If anything unintended leaves the machine (accidental push of sensitive data, testing outside lab scope): **stop immediately**, document what happened in a note, and fix/rotate/remove. Transparency first.
