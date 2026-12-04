# 03 — Privacy & Ethics Checklist (mandatory)

> **This checklist is a hard gate.** It must be fully ✅ before any test in any week.
> Failure of a single item = stop testing until resolved.

---

## 1. Privacy rules (local AI)

| # | Rule | Why |
|---|---|---|
| P1 | `VAPT_STUDIO_MODE=local` is the default: Ollama inference is restricted to loopback. Verify the mode and configured endpoint before each run. Local mode never sends analysis to OpenRouter. | Keep evidence local by default |
| P2 | `VAPT_STUDIO_MODE=openrouter-demo` is an **explicit external-disclosure mode**, not offline. Preview the exact outbound payload and provider/model/disclosure notice, review and redact it, then separately consent for that analysis. A missing consent or missing `OPENROUTER_API_KEY` must not send anything. Treat a key as permission to authenticate, **not** as consent. | Avoid unintended upload of sensitive artifacts |
| P2a | In demo mode, only the approved OpenRouter HTTPS API origin is permitted; redirects, other origins, and provider errors fail closed. No automatic fallback that silently sends data to another provider. Never enter a real key or make a live provider request during automated tests. | Prevent uncontrolled disclosure |
| P2b | The preview and actual request must use the same bounded, sanitized, evidence-grounded facts. Re-preview whenever the input changes. Provider prose cannot create findings, change citations/severity, or claim exploitation without evidence; retain deterministic output if enrichment fails. | Make review meaningful and results auditable |
| P2c | Deprecated PortSwigger import/inspection and active solver routes are disabled in the current offline workbench. Do not mistake historical documentation for a live authorization. | Make current network behavior explicit |
| P3 | Historical Port Solver code remains in the repository but its GUI route is disabled in both modes; analysis operates on local artifacts only. | Keep target contact out of this workbench |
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

---

## 2. Ethics rules (authorized testing only)

| # | Rule |
|---|---|
| E1 | **Test only machines you own or have explicit written authorization to test.** This project's scope is the self-built lab only. |
| E2 | No scanning, probing or testing of any third-party/public system — including "just to try". |
| E3 | If the workflow is ever reused on a real engagement: written authorization, defined scope, defined time window, and a contact for incident escalation are **prerequisites**. |
| E4 | AI is an assistant, not the operator. **Every** action (command, script, payload) is reviewed by a human before execution. |
| E5 | AI-generated scripts are never run with elevated privileges on first run; they run in the lab, read-only first. |
| E6 | Non-destructive testing only in this project: no data destruction, no persistence mechanisms, no denial-of-service. |
| E7 | AI assistance is **disclosed** in the report methodology ("AI-assisted with human validation — see SOP"). |
| E8 | Findings and severity are owned by the human analyst. AI drafts are inputs, not conclusions. |

---

## 3. Pre-session checklist (tick each working session)

```
[ ] P1 — confirm `VAPT_STUDIO_MODE`; in local mode Ollama URL is loopback and no external inference is selected
[ ] P2 — if demo mode: use only synthetic data, inspect `/api/analysis-preview` before every changed input, verify sanitization/provider/model, and explicitly consent for this run; key is present only in environment, never browser/logs/screenshots
[ ] P2a — if demo mode: understand OpenRouter receives the reviewed payload and may process/store it under its terms; do not use it for real client/third-party data
[ ] P3 — historical solver routes are disabled; if a future authorized active mode is introduced, separately verify written scope and state-change consent
[ ] P4 — `git status` reviewed; staged files contain no secrets or unrelated lab data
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
```

## 5. Incident rule

If anything unintended leaves the machine (accidental push of sensitive data, testing outside lab scope): **stop immediately**, document what happened in a note, and fix/rotate/remove. Transparency first.
