#!/usr/bin/env python3
"""Localhost-only FastAPI backend for the AI-Assisted VAPT Automation Web GUI."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import struct
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import requests
from fastapi import FastAPI, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, SecretStr

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))
sys.path.insert(0, str(SCRIPTS_DIR / "ingest"))
sys.path.insert(0, str(SCRIPTS_DIR / "reporting"))

from analysis_pipeline import analyze as analyze_artifact, detect_type, enrich_stream, extract as extract_artifact, external_preview  # noqa: E402
from finding_common import cvss31  # noqa: E402
from apk_static import MAX_APK_BYTES, apk_to_files  # noqa: E402
from engagement_report import build_markdown as build_engagement_markdown  # noqa: E402
from app import db as store  # noqa: E402
from app.scope_guard import ScopeGuard, ScopeViolation  # noqa: E402
from app.active_scan import TOOL_ORDER, ActiveScanner, WSLRunner  # noqa: E402
from vapt_ai import OPENROUTER_DEMO_MODEL  # noqa: E402
from vapt_ai import (  # noqa: E402
    DEFAULT_OLLAMA_URL,
    call_ollama,
    find_template,
    parse_prompt_template,
    render_prompt,
    validate_local_url,
)
from nmap_to_context import format_context as format_nmap_ctx, parse_nmap_xml  # noqa: E402
from enum_to_context import format_enum_context  # noqa: E402
from bloodhound_to_context import (  # noqa: E402
    compute_ground_truth,
    format_edges_context,
    load_bloodhound,
)
from burp_to_context import format_http_context  # noqa: E402
from mobile_to_context import format_mobile_context  # noqa: E402
from calc_cvss import score_vector  # noqa: E402
from diff_draft import analyze_diff  # noqa: E402

MAX_ANALYZE_BYTES = 2 * 1024 * 1024
APP_MODE = os.environ.get("VAPT_STUDIO_MODE", "local")
if APP_MODE not in {"local", "openrouter-demo"}:
    raise RuntimeError("VAPT_STUDIO_MODE must be local or openrouter-demo")
APP_PORT = os.environ.get("VAPT_STUDIO_PORT", "8002" if APP_MODE == "openrouter-demo" else "8000")
if APP_PORT not in {"8000", "8001", "8002", "8003"}:
    raise RuntimeError("Unsupported local GUI port")

STATIC_DIR = ROOT / "app" / "static"
DELIVERABLES_DIR = ROOT / "deliverables"
PROMPTS_DIR = ROOT / "prompts"
VALIDATION_LOG = DELIVERABLES_DIR / "validation-log.md"
EVIDENCE_LOG = ROOT / "evidence" / "validation-log.md"
BENCHMARKS_MD = ROOT / "lab" / "model-benchmarks.md"
CHALLENGE_EVAL_JSON = DELIVERABLES_DIR / "challenge-evaluation.json"
BH_LAB_JSON = ROOT / "lab" / "ad-lab-dataset" / "bloodhound_lab.json"
PREVIEW_TTL_SECONDS = 300
_PREVIEW_TICKETS: Dict[str, tuple[str, float]] = {}
_PREVIEW_LOCK = threading.Lock()


def _preview_commitment(payload: Dict[str, Any], raw_text: str, files: Optional[Dict[str, str]]) -> str:
    hasher = hashlib.sha256()
    hasher.update(json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode())
    hasher.update(raw_text.encode("utf-8"))
    for path, content in sorted((files or {}).items()):
        hasher.update(path.encode("utf-8"))
        hasher.update(content.encode("utf-8"))
    return hasher.hexdigest()


def _issue_preview_ticket(preview: Dict[str, Any], raw_text: str, files: Optional[Dict[str, str]]) -> str:
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _PREVIEW_LOCK:
        for ticket, (_, issued) in list(_PREVIEW_TICKETS.items()):
            if now - issued > PREVIEW_TTL_SECONDS:
                del _PREVIEW_TICKETS[ticket]
        _PREVIEW_TICKETS[token] = (_preview_commitment(preview, raw_text, files), now)
    return token


def _claim_preview_ticket(token: str, preview: Dict[str, Any], raw_text: str, files: Optional[Dict[str, str]]) -> bool:
    if not isinstance(token, str) or not token:
        return False
    with _PREVIEW_LOCK:
        record = _PREVIEW_TICKETS.pop(token, None)
    return bool(record and time.monotonic() - record[1] <= PREVIEW_TTL_SECONDS
                and hmac.compare_digest(record[0], _preview_commitment(preview, raw_text, files)))

app = FastAPI(
    title="AI-Assisted VAPT Automation Studio",
    description="Localhost-only, scope-guarded VAPT analysis, validation, and reporting dashboard",
    version="1.5.0",
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
if DELIVERABLES_DIR.exists():
    app.mount("/deliverables", StaticFiles(directory=str(DELIVERABLES_DIR)), name="deliverables")


CHALLENGE_CATALOG: List[Dict[str, str]] = [
    {"id": "dvwa-01", "suite": "DVWA", "name": "SQL Injection (UNION)", "path": "lab/challenge-samples/dvwa/dvwa-01-sqli-union.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "id", "expected_vuln": "SQL Injection"},
    {"id": "dvwa-02", "suite": "DVWA", "name": "Reflected XSS", "path": "lab/challenge-samples/dvwa/dvwa-02-xss-reflected.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "name", "expected_vuln": "Cross-Site Scripting"},
    {"id": "dvwa-03", "suite": "DVWA", "name": "Stored XSS", "path": "lab/challenge-samples/dvwa/dvwa-03-xss-stored.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "mtxMessage", "expected_vuln": "Cross-Site Scripting"},
    {"id": "dvwa-04", "suite": "DVWA", "name": "OS Command Injection", "path": "lab/challenge-samples/dvwa/dvwa-04-cmdi-ping.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "ip", "expected_vuln": "Command Injection"},
    {"id": "dvwa-05", "suite": "DVWA", "name": "Local File Inclusion", "path": "lab/challenge-samples/dvwa/dvwa-05-lfi-traversal.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "page", "expected_vuln": "Path Traversal / File Inclusion"},
    {"id": "dvwa-06", "suite": "DVWA", "name": "CSRF Password Change", "path": "lab/challenge-samples/dvwa/dvwa-06-csrf-password.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "password_new", "expected_vuln": "Cross-Site Request Forgery"},
    {"id": "ps-01", "suite": "PortSwigger", "name": "SSRF Stock Check", "path": "lab/challenge-samples/portswigger/ps-01-ssrf-stock-check.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "stockApi", "expected_vuln": "Server-Side Request Forgery (SSRF)"},
    {"id": "ps-02", "suite": "PortSwigger", "name": "XXE External Entity", "path": "lab/challenge-samples/portswigger/ps-02-xxe-product-xml.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "productId", "expected_vuln": "XML External Entity (XXE)"},
    {"id": "ps-03", "suite": "PortSwigger", "name": "SSTI Template Injection", "path": "lab/challenge-samples/portswigger/ps-03-ssti-greeting.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "message", "expected_vuln": "Server-Side Template Injection (SSTI)"},
    {"id": "ps-04", "suite": "PortSwigger", "name": "IDOR Account Exposure", "path": "lab/challenge-samples/portswigger/ps-04-idor-account-export.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "id", "expected_vuln": "Insecure Direct Object Reference (IDOR)"},
    {"id": "ps-05", "suite": "PortSwigger", "name": "JWT Unverified Signature (alg=none)", "path": "lab/challenge-samples/portswigger/ps-05-jwt-unverified-signature.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "session", "expected_vuln": "Broken Authentication / JWT Flaw"},
    {"id": "ps-06", "suite": "PortSwigger", "name": "Error-Based SQLi in Cookie", "path": "lab/challenge-samples/portswigger/ps-06-sqli-blind-tracking-cookie.http", "artifact_type": "http", "recommended_template": "W1", "target_param": "TrackingId", "expected_vuln": "SQL Injection"},
]

EXTRA_SAMPLES: List[Dict[str, str]] = [
    {"id": "lab-nmap", "suite": "Lab Recon", "name": "Kali WSL Nmap Scan (XML)", "path": "evidence/week2/nmap-lab.xml", "artifact_type": "nmap", "recommended_template": "R1"},
    {"id": "lab-enum", "suite": "Lab AD", "name": "AD enum4linux-ng Output", "path": "lab/ad-lab-dataset/enum4linux_lab.txt", "artifact_type": "enum", "recommended_template": "AD4"},
    {"id": "lab-bh", "suite": "Lab AD", "name": "BloodHound LAB.LOCAL Graph (JSON)", "path": "lab/ad-lab-dataset/bloodhound_lab.json", "artifact_type": "bloodhound", "recommended_template": "AD1"},
    {"id": "lab-acl", "suite": "Lab AD", "name": "AD ACL Dump", "path": "lab/ad-lab-dataset/acl_dump.txt", "artifact_type": "raw", "recommended_template": "AD2"},
    {"id": "lab-diva-java", "suite": "Mobile DIVA", "name": "DIVA HardcodeActivity.java", "path": "evidence/week3/diva-src/sources/jakhar/aseem/diva/HardcodeActivity.java", "artifact_type": "mobile", "recommended_template": "M1"},
    {"id": "lab-diva-manifest", "suite": "Mobile DIVA", "name": "DIVA AndroidManifest.xml", "path": "evidence/week3/diva-src/resources/AndroidManifest.xml", "artifact_type": "mobile", "recommended_template": "M3"},
    {"id": "lab-diva-source", "suite": "Mobile DIVA", "name": "DIVA extracted source directory", "path": "evidence/week3/diva-src", "artifact_type": "mobile", "recommended_template": "M1"},
]


def _all_samples_map() -> Dict[str, Dict[str, str]]:
    return {item["id"]: item for item in (CHALLENGE_CATALOG + EXTRA_SAMPLES)}


def _available_samples() -> List[Dict[str, Any]]:
    """Return catalog rows with availability; optional evidence is never assumed in a fresh clone."""
    rows = []
    for item in CHALLENGE_CATALOG + EXTRA_SAMPLES:
        path = (ROOT / item["path"]).resolve()
        row = dict(item)
        row["exists"] = path.is_relative_to(ROOT.resolve()) and (path.is_file() or (item["id"] == "lab-diva-source" and path.is_dir()))
        rows.append(row)
    return rows


def _count_report_findings() -> int:
    report = DELIVERABLES_DIR / "vapt-report-human-edited.md"
    if not report.exists():
        return 0
    text = report.read_text(encoding="utf-8", errors="replace")
    return len(re.findall(r"(?im)^#{1,3}\s+(?:Finding\s+)?[A-Z]{1,4}-\d+\b", text))


def _parse_validation_log() -> Dict[str, Any]:
    path = VALIDATION_LOG if VALIDATION_LOG.exists() else EVIDENCE_LOG
    entries: List[Dict[str, str]] = []
    verified = 0
    partial = 0
    hallucinated = 0
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.startswith("|"):
                continue
            cols = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cols) < 8 or cols[0] in ("ID", "---") or set(cols[0]) <= {"-"}:
                continue
            verdict = cols[7]
            low = verdict.lower()
            if "❌" in verdict or "hallucin" in low or "reject" in low:
                hallucinated += 1
                norm = "Hallucination"
            elif "⚠️" in verdict or "partial" in low or "correct" in low:
                partial += 1
                norm = "Corrected"
            elif "✅" in verdict or "verif" in low:
                verified += 1
                norm = "Verified"
            else:
                partial += 1
                norm = "Corrected"
            entries.append({
                "id": cols[0],
                "phase": cols[1],
                "claim": cols[2],
                "model": cols[3],
                "source": cols[4],
                "check": cols[5],
                "result": cols[6],
                "verdict": verdict,
                "status": norm,
            })
    total = len(entries)
    acc_pct = round((verified / total) * 100, 1) if total else 0.0
    usable_pct = round(((verified + partial) / total) * 100, 1) if total else 0.0
    hall_pct = round((hallucinated / total) * 100, 1) if total else 0.0
    return {
        "total": total,
        "verified": verified,
        "corrected": partial,
        "hallucinated": hallucinated,
        "accuracy_pct": acc_pct,
        "usable_pct": usable_pct,
        "hallucination_pct": hall_pct,
        "entries": entries,
    }


def _ingest_artifact(raw_text: str, filename: str, artifact_type: str) -> str:
    atype = (artifact_type or "auto").lower()
    fname = (filename or "artifact.txt").lower()
    if atype == "auto":
        if fname.endswith(".xml") and "androidmanifest" not in fname:
            atype = "nmap"
        elif fname.endswith(".json"):
            atype = "bloodhound"
        elif fname.endswith(".java") or "manifest" in fname:
            atype = "mobile"
        elif fname.endswith(".http") or raw_text.lstrip().startswith(("GET ", "POST ", "PUT ", "DELETE ", "HTTP/")):
            atype = "http"
        else:
            atype = "enum"

    if atype == "nmap":
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-8") as tmp:
            tmp.write(raw_text)
            tmp_path = Path(tmp.name)
        try:
            return format_nmap_ctx(parse_nmap_xml(tmp_path))
        finally:
            tmp_path.unlink(missing_ok=True)
    if atype == "bloodhound":
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            tmp.write(raw_text)
            tmp_path = Path(tmp.name)
        try:
            return format_edges_context(load_bloodhound(tmp_path))
        finally:
            tmp_path.unlink(missing_ok=True)
    if atype == "http":
        return format_http_context(raw_text)
    if atype == "mobile":
        suffix = Path(filename or "Source.java").name
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / suffix
            fp.write_text(raw_text, encoding="utf-8")
            return format_mobile_context(fp)
    if atype == "enum":
        return format_enum_context(raw_text)
    return raw_text


def _build_template_vars(tpl_text: str, ingested: str, extra_vars: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    placeholders = re.findall(r"\{\{([^}]+)\}\}", tpl_text)
    defaults = {
        "target_user": "m.ali@LAB.LOCAL and j.smith@LAB.LOCAL",
        "objective": "Audit read-only security posture",
        "domain": "LAB.LOCAL",
        "language": "PowerShell",
        "spn_list": ingested,
        "asrep_list": ingested,
        "vuln_class": "Input Validation / Injection",
        "constraints": "Non-destructive lab PoC only, <= 60 chars",
        "class_purpose": "Decompiled Android security review",
        "bypass_goal": "Inspect or bypass security check in lab",
        "app_package": "jakhar.aseem.diva",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "engagement_context": "Isolated DEPI Project 5 Lab Environment",
        "all_findings_table": ingested,
        "findings_with_cvss": ingested,
    }
    variables: Dict[str, str] = {}
    for ph in placeholders:
        k = ph.strip()
        if extra_vars and k in extra_vars and extra_vars[k]:
            variables[k] = extra_vars[k]
        elif k in defaults and k not in (
            "nmap_xml_summary", "service_banner_block", "all_recon_outputs", "recon_findings_json",
            "bloodhound_edges_json", "acl_dump", "enum4linux_output", "http_request", "request_context",
            "http_response", "validated_poc_notes", "candidate_payloads", "java_source_block",
            "target_class_context", "android_manifest_xml", "suspected_issue", "validated_finding_notes",
            "finding_summary",
        ):
            variables[k] = defaults[k]
        else:
            variables[k] = ingested
    return variables


@app.middleware("http")
async def protect_local_mutations(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        local_port = APP_PORT
        origin = request.headers.get("origin")
        if origin and origin not in {f"http://127.0.0.1:{local_port}", f"http://localhost:{local_port}"}:
            return JSONResponse({"detail": "Cross-origin request blocked"}, status_code=403)
        host = request.headers.get("host", "").lower()
        if host not in {f"127.0.0.1:{local_port}", f"localhost:{local_port}"}:
            return JSONResponse({"detail": "Invalid Host header"}, status_code=403)
        token = os.environ.get("VAPT_STUDIO_SESSION_TOKEN")
        if token:
            supplied = request.headers.get("x-vapt-session", "")
            if not hmac.compare_digest(supplied, token):
                return JSONResponse({"detail": "Missing/invalid local session token; launch with run_gui.py"}, status_code=403)
    return await call_next(request)


@app.get("/")
def serve_index() -> HTMLResponse:
    html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    token = os.environ.get("VAPT_STUDIO_SESSION_TOKEN", "")
    html = html.replace("<!--VAPT_SESSION_TOKEN-->", f'<meta name="vapt-session" content="{token}">')
    # The page embeds this launch's session token, so a cached copy would show an old UI and fail every API call.
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@app.get("/api/health")
def api_health() -> Dict[str, Any]:
    url = validate_local_url(DEFAULT_OLLAMA_URL)
    ollama_ok = False
    models: List[str] = []
    err = None
    if APP_MODE == "local":
        try:
            r = requests.get(f"{url}/api/tags", timeout=3, allow_redirects=False)
            if 300 <= r.status_code < 400:
                raise ValueError("Local Ollama redirect blocked")
            r.raise_for_status()
            models = [m.get("name", "") for m in r.json().get("models", [])]
            ollama_ok = True
        except Exception as exc:
            err = type(exc).__name__

    vstats = _parse_validation_log()
    prompt_files = [p for p in PROMPTS_DIR.rglob("*.md") if p.name != ".gitkeep"]
    return {
        "status": "ok",
        "privacy_mode": "local-ui-loopback-inference-scope-guarded-active" if APP_MODE == "local" else "local-ui-external-inference-with-consent",
        "mode": APP_MODE,
        "provider_ready": bool(os.environ.get("OPENROUTER_API_KEY")) if APP_MODE == "openrouter-demo" else ollama_ok,
        "provider_model": OPENROUTER_DEMO_MODEL if APP_MODE == "openrouter-demo" else "qwen2.5:3b",
        "ollama_url": url,
        "ollama_connected": ollama_ok,
        "ollama_error": err,
        "installed_models": models,
        "core_models_ready": {
            "qwen2.5:3b": any(m.startswith("qwen2.5:3b") for m in models),
            "llama3.2:3b": any(m.startswith("llama3.2:3b") for m in models),
        },
        "stats": {
            "total_prompts": len(prompt_files),
            "total_challenges": len(CHALLENGE_CATALOG),
            "total_findings": _count_report_findings(),
            "validation": {k: v for k, v in vstats.items() if k != "entries"},
        },
    }


@app.get("/api/benchmarks")
def api_benchmarks() -> Dict[str, Any]:
    if not BENCHMARKS_MD.exists():
        raise HTTPException(status_code=404, detail="lab/model-benchmarks.md not found")
    text = BENCHMARKS_MD.read_text(encoding="utf-8")
    summary = []
    tasks = []
    section = ""
    for line in text.splitlines():
        if line.startswith("## 1."):
            section = "summary"
            continue
        if line.startswith("## 2."):
            section = "tasks"
            continue
        if line.startswith("## 3."):
            section = ""
            continue
        if not line.startswith("|"):
            continue
        cols = [c.strip().strip("*`") for c in line.strip().strip("|").split("|")]
        if not cols or cols[0] in ("Model", "Task ID") or set(cols[0]) <= {"-"}:
            continue
        if section == "summary" and len(cols) >= 7:
            summary.append({
                "model": cols[0],
                "family": cols[1],
                "size": cols[2],
                "avg_prompt_tps": cols[3],
                "avg_gen_tps": cols[4],
                "avg_score": cols[5],
                "role": cols[6],
            })
        elif section == "tasks" and len(cols) >= 9:
            def _num(s: str) -> float:
                m = re.search(r"[\d.]+", s)
                return float(m.group(0)) if m else 0.0
            tasks.append({
                "task_id": cols[0],
                "task_name": cols[1],
                "llama_prompt_tps": _num(cols[2]),
                "llama_gen_tps": _num(cols[3]),
                "llama_score": _num(cols[4].split("/")[0]),
                "qwen_prompt_tps": _num(cols[5]),
                "qwen_gen_tps": _num(cols[6]),
                "qwen_score": _num(cols[7].split("/")[0]),
                "winner": cols[8],
            })
    return {"summary": summary, "tasks": tasks}


@app.get("/api/prompts")
def api_prompts() -> Dict[str, Any]:
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    all_items: List[Dict[str, Any]] = []
    for path in sorted(PROMPTS_DIR.rglob("*.md")):
        sec = parse_prompt_template(path)
        phase = sec.get("phase", path.parent.name).strip()
        tid = path.stem.split("-", 1)[0]
        vars_raw = sec.get("variables", "")
        variables = re.findall(r"\{\{([^}]+)\}\}", vars_raw or sec.get("template", ""))
        item = {
            "id": tid,
            "stem": path.stem,
            "title": sec.get("_title", path.stem),
            "phase": phase,
            "path": path.relative_to(ROOT).as_posix(),
            "variables": list(dict.fromkeys(v.strip() for v in variables)),
            "validation_hook": sec.get("validation hook", ""),
        }
        grouped.setdefault(phase, []).append(item)
        all_items.append(item)
    return {"total": len(all_items), "grouped": grouped, "items": all_items}


@app.get("/api/samples")
def api_samples() -> Dict[str, Any]:
    return {"samples": _available_samples()}


@app.get("/api/challenges")
def api_challenges() -> Dict[str, Any]:
    eval_map: Dict[str, Any] = {}
    summary = {}
    if CHALLENGE_EVAL_JSON.exists():
        try:
            data = json.loads(CHALLENGE_EVAL_JSON.read_text(encoding="utf-8"))
            summary = data.get("summary", {}) if isinstance(data, dict) else {}
            for row in data.get("results", []) if isinstance(data, dict) else []:
                if isinstance(row, dict) and row.get("id"):
                    eval_map[row["id"]] = row
        except (OSError, json.JSONDecodeError):
            summary = {"status": "unavailable", "reason": "Challenge evaluation data is missing or invalid."}
    items = []
    for c in CHALLENGE_CATALOG:
        items.append({**c, "evaluation": eval_map.get(c["id"])})
    return {"summary": summary, "challenges": items}


def _read_local_source_directory(directory: Path) -> Dict[str, str]:
    """Read only the bundled, reviewed extracted DIVA source tree."""
    if directory.resolve() != (ROOT / "evidence" / "week3" / "diva-src").resolve():
        raise ValueError("Directory is not a bundled analysis sample")
    files: Dict[str, str] = {}
    total = 0
    root = directory.resolve()
    for path in sorted(directory.rglob("*")):
        if not path.is_file() or not path.resolve().is_relative_to(root):
            continue
        if path.name.lower() != "androidmanifest.xml" and path.suffix.lower() not in {".java", ".kt"}:
            continue
        if len(files) >= 1000:
            raise ValueError("Bundled source directory has too many files")
        total += path.stat().st_size
        if total > 8 * MAX_ANALYZE_BYTES:
            raise ValueError("Bundled source directory exceeds 16 MiB")
        files[path.relative_to(directory).as_posix()] = path.read_text(encoding="utf-8", errors="replace")
    if not files:
        raise ValueError("Bundled source directory has no reviewable files")
    return files


def _read_source_zip(raw_bytes: bytes) -> Dict[str, str]:
    """Read bounded extracted Android source bundles without extracting to disk."""
    files: Dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as archive:
        members = archive.infolist()
        if len(members) > 500:
            raise ValueError("Source ZIP contains too many entries (max 500)")
        total = 0
        for member in members:
            path = Path(member.filename.replace("\\", "/"))
            if member.is_dir():
                continue
            if path.is_absolute() or ".." in path.parts or len(path.parts) > 12:
                raise ValueError("Unsafe source ZIP path")
            if path.suffix.lower() not in {".java", ".kt", ".xml"}:
                continue
            total += member.file_size
            if total > MAX_ANALYZE_BYTES or member.file_size > MAX_ANALYZE_BYTES:
                raise ValueError("Source ZIP exceeds expanded-size limit")
            if not (member.filename.lower().endswith("androidmanifest.xml") or path.suffix.lower() in {".java", ".kt"}):
                continue
            content = archive.read(member)
            if b"\x00" in content:
                raise ValueError("Binary content in source ZIP")
            files[path.as_posix()] = content.decode("utf-8", errors="replace")
    if not files:
        raise ValueError("Source ZIP contains no AndroidManifest.xml, Java, or Kotlin files")
    return files


async def _extract_analyze_payload(request: Request) -> Dict[str, Any]:
    ct = (request.headers.get("content-type") or "").lower()
    if "application/json" in ct:
        body = await request.json()
        raw_text = body.get("raw_text") or ""
        if len(str(raw_text).encode("utf-8")) > MAX_ANALYZE_BYTES:
            raise HTTPException(status_code=413, detail="Analysis input exceeds the 2 MiB limit.")
        return {
            "sample_id": body.get("sample_id"),
            "raw_text": raw_text,
            "files": None,
            "filename": body.get("filename") or "input.txt",
            "artifact_type": body.get("artifact_type") or "auto",
            "template_id": body.get("template_id") or "W1",
            "model": body.get("model") or "qwen2.5:3b",
            "extra_vars": body.get("extra_vars") or {},
            "cloud_consent": body.get("cloud_consent") is True,
            "preview_ticket": body.get("preview_ticket") or "",
            "stream": body.get("stream") is True,
        }
    form = await request.form()
    raw_text = str(form.get("raw_text") or "")
    filename = str(form.get("filename") or "input.txt")
    files = None
    up = form.get("file")
    if up is not None and hasattr(up, "read") and getattr(up, "filename", None):
        filename = Path(up.filename).name
        is_apk = filename.lower().endswith(".apk")
        limit = MAX_APK_BYTES if is_apk else MAX_ANALYZE_BYTES
        raw_bytes = await up.read(limit + 1)
        await up.close()
        if len(raw_bytes) > limit:
            raise HTTPException(status_code=413, detail=f"Uploaded artifact exceeds the {limit // (1024 * 1024)} MiB limit.")
        if is_apk:
            try:
                files, apk_facts = apk_to_files(raw_bytes, filename)
            except (ValueError, zipfile.BadZipFile, struct.error, IndexError) as exc:
                raise HTTPException(status_code=400, detail=f"Could not read APK: {exc}") from exc
            raw_text = "\n".join(files.values())
        elif filename.lower().endswith(".zip"):
            try:
                files = _read_source_zip(raw_bytes)
            except (ValueError, zipfile.BadZipFile) as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            raw_text = "\n".join(files.values())
        else:
            if b"\x00" in raw_bytes:
                raise HTTPException(status_code=400, detail="Binary file is not a supported text artifact")
            raw_text = raw_bytes.decode("utf-8", errors="replace")
    extra_vars = {}
    if form.get("extra_vars"):
        try:
            extra_vars = json.loads(str(form.get("extra_vars")))
        except json.JSONDecodeError:
            extra_vars = {}
    return {
        "sample_id": form.get("sample_id"),
        "raw_text": raw_text,
        "files": files,
        "filename": filename,
        "artifact_type": str(form.get("artifact_type") or "auto"),
        "template_id": str(form.get("template_id") or "W1"),
        "model": str(form.get("model") or "qwen2.5:3b"),
        "extra_vars": extra_vars,
        "cloud_consent": str(form.get("cloud_consent") or "").lower() == "true",
        "preview_ticket": str(form.get("preview_ticket") or ""),
        "stream": str(form.get("stream") or "").lower() == "true",
    }


def _resolve_input(payload: Dict[str, Any]) -> tuple[str, str, str]:
    raw_text = payload["raw_text"]
    filename = payload["filename"]
    atype = payload["artifact_type"]
    sample_id = payload.get("sample_id")
    if sample_id and not raw_text.strip():
        smap = _all_samples_map()
        if sample_id not in smap:
            raise HTTPException(status_code=404, detail=f"Sample not found: {sample_id}")
        sp = (ROOT / smap[sample_id]["path"]).resolve()
        if not sp.is_relative_to(ROOT.resolve()):
            raise HTTPException(status_code=400, detail="Sample path escapes repository root")
        if not sp.exists():
            raise HTTPException(status_code=404, detail=f"Optional sample unavailable in this checkout: {smap[sample_id]['name']}")
        if sp.is_dir():
            if sample_id != "lab-diva-source":
                raise HTTPException(status_code=400, detail="Directory sample not supported")
            files = _read_local_source_directory(sp)
            payload["files"] = files
            raw_text = "Android extracted source directory (structured file set)"
            filename = sp.name
            atype = "mobile"
        else:
            raw_text = sp.read_text(encoding="utf-8", errors="replace")
            filename = sp.name
            if atype == "auto":
                atype = smap[sample_id]["artifact_type"]
    if not raw_text.strip():
        raise HTTPException(status_code=400, detail="Provide a file, sample_id, or raw_text.")
    if len(raw_text.encode("utf-8")) > MAX_ANALYZE_BYTES:
        raise HTTPException(status_code=413, detail="Analysis input exceeds the 2 MiB limit.")
    return raw_text, filename, atype


def _run_offline_analysis(payload: Dict[str, Any], model: str, provider: str = "ollama") -> Dict[str, Any]:
    raw_text, filename, atype = _resolve_input(payload)
    files = payload.get("files")
    if files:
        atype = "mobile"
    elif payload.get("sample_id") and atype == "auto":
        atype = detect_type(raw_text, filename)
    if provider == "openrouter" and payload.get("cloud_consent"):
        try:
            preview = external_preview(extract_artifact(raw_text, filename, atype, files=files))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not _claim_preview_ticket(payload.get("preview_ticket", ""), preview, raw_text, files):
            raise HTTPException(status_code=409, detail="Preview expired, changed, or already used; review a fresh preview")
    if provider == "openrouter" and payload.get("cloud_consent") and not os.environ.get("OPENROUTER_API_KEY", "").strip():
        payload["cloud_consent"] = False
        missing_key = True
    else:
        missing_key = False
    try:
        result = analyze_artifact(raw_text, filename, atype, model=model, files=files,
                                  provider=provider, cloud_consent=APP_MODE == "openrouter-demo" and payload.get("cloud_consent") is True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if missing_key:
        result["warnings"] = ["OpenRouter API key missing; deterministic results retained.", *[w for w in result["warnings"] if "External inference not authorized" not in w]]
        result["provider_status"] = "unavailable"
    result.update({"filename": filename, "template_id": payload["template_id"],
                   "template_title": "Offline evidence-grounded review", "ingested_context": "Structured facts only"})
    return result


@app.post("/api/analyze")
async def api_analyze(request: Request) -> Dict[str, Any]:
    payload = await _extract_analyze_payload(request)
    if APP_MODE == "local" and payload.get("cloud_consent"):
        raise HTTPException(status_code=403, detail="External inference is unavailable in local mode")
    provider = "openrouter" if APP_MODE == "openrouter-demo" else "ollama"
    return _run_offline_analysis(payload, OPENROUTER_DEMO_MODEL if provider == "openrouter" else payload["model"], provider)


@app.post("/api/analysis-preview")
async def api_analysis_preview(request: Request) -> Dict[str, Any]:
    if APP_MODE != "openrouter-demo":
        raise HTTPException(status_code=403, detail="External preview unavailable in local mode")
    payload = await _extract_analyze_payload(request)
    raw_text, filename, atype = _resolve_input(payload)
    files = payload.get("files")
    try:
        extracted = extract_artifact(raw_text, filename, "mobile" if files else atype, files=files)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    preview = external_preview(extracted)
    return {"mode": APP_MODE, "provider": "openrouter", "model": OPENROUTER_DEMO_MODEL,
            "payload": preview, "preview_ticket": _issue_preview_ticket(preview, raw_text, files),
            "disclosure": "If you confirm, only this minimized payload is sent to OpenRouter over HTTPS. No raw artifact, snippets, API key, or source line content is sent. Network inference is external."}


@app.post("/api/cross-check")
async def api_cross_check(request: Request) -> Dict[str, Any]:
    payload = await _extract_analyze_payload(request)
    if APP_MODE == "openrouter-demo":
        baseline = _run_offline_analysis(payload, "deterministic", "none")
        cloud = _run_offline_analysis(payload, OPENROUTER_DEMO_MODEL, "openrouter")
        result = dict(cloud)
        result["model_comparison"] = {"deterministic": baseline, "openrouter": cloud}
        return result
    if payload.get("cloud_consent"):
        raise HTTPException(status_code=403, detail="External inference is unavailable in local mode")
    qwen = _run_offline_analysis(payload, "qwen2.5:3b")
    llama = _run_offline_analysis(payload, "llama3.2:3b")
    result = dict(qwen)
    result["qwen"] = {"response": qwen["markdown"], **qwen["telemetry"]}
    result["llama"] = {"response": llama["markdown"], **llama["telemetry"]}
    result["model_comparison"] = {"qwen2.5:3b": qwen, "llama3.2:3b": llama}
    return result


class ValidationEntryReq(BaseModel):
    phase: str
    claim: str
    model: str
    source: str = "GUI Arena"
    check: str = "Human Analyst Review"
    result: str
    verdict: str  # Verified | Corrected | Hallucination


@app.get("/api/validation-log")
def api_get_validation_log() -> Dict[str, Any]:
    return _parse_validation_log()


@app.post("/api/validation-log")
def api_post_validation_log(entry: ValidationEntryReq) -> Dict[str, Any]:
    verdict_map = {
        "verified": "✅ Verified (L1/L3)",
        "corrected": "⚠️ Corrected (Partial)",
        "hallucination": "❌ Hallucination",
    }
    badge = verdict_map.get(entry.verdict.strip().lower(), entry.verdict)
    stats_before = _parse_validation_log()
    new_id = f"GUI-{stats_before['total'] + 1:03d}"

    def _clean(val: str) -> str:
        return " ".join(val.replace("|", "/").splitlines()).strip()[:180]

    row = (
        f"| {new_id} | {_clean(entry.phase)} | {_clean(entry.claim)} | {_clean(entry.model)} | "
        f"{_clean(entry.source)} | {_clean(entry.check)} | {_clean(entry.result)} | {badge} |\n"
    )
    VALIDATION_LOG.parent.mkdir(parents=True, exist_ok=True)
    if not VALIDATION_LOG.exists():
        VALIDATION_LOG.write_text(
            "# Validation Log\n\n## Interactive GUI Validation Log\n\n| ID | Phase / Template | AI Claim / Output Summary | Model | Source Cited | Ground Truth Check | Result | Verdict |\n|---|---|---|---|---|---|---|---|\n",
            encoding="utf-8",
        )
    with VALIDATION_LOG.open("a", encoding="utf-8") as f:
        f.write(row)
    if EVIDENCE_LOG.exists():
        with EVIDENCE_LOG.open("a", encoding="utf-8") as f:
            f.write(row)

    updated = _parse_validation_log()
    return {"added_id": new_id, **updated}


@app.get("/api/ad-graph")
def api_ad_graph() -> Dict[str, Any]:
    if not BH_LAB_JSON.exists():
        raise HTTPException(status_code=404, detail="BloodHound lab JSON not found")
    from bloodhound_to_context import analyze_bloodhound
    assessment = analyze_bloodhound(BH_LAB_JSON.read_text(encoding="utf-8"), BH_LAB_JSON.name)
    data = assessment["facts"]
    gt = compute_ground_truth({"domain": data.get("domain"), "nodes": data.get("nodes", []), "edges": data.get("edges", [])})

    path_edge_ids = set()
    path_node_ids = set()
    for principal, edges in gt["paths_to_highvalue"].items():
        if edges:
            path_node_ids.add(principal)
            for e in edges:
                path_edge_ids.add(e["id"])
                path_edge_ids.update(p["id"] for p in e.get("prerequisites", []))
                path_node_ids.add(e["source"])
                path_node_ids.add(e["target"])

    return {
        "domain": data.get("domain", "LAB.LOCAL"),
        "source": "Bundled LAB.LOCAL fixture (offline, not live AD confirmation)",
        "nodes": data.get("nodes", []),
        "edges": data.get("edges", []),
        "findings": assessment["findings"],
        "warnings": assessment["warnings"],
        "ground_truth": gt,
        "highlighted_nodes": sorted(path_node_ids),
        "highlighted_edges": sorted(path_edge_ids),
    }


class CvssReq(BaseModel):
    vector: str


@app.post("/api/cvss")
def api_cvss(req: CvssReq) -> Dict[str, Any]:
    try:
        _, _, detail = score_vector(req.vector)
        return detail
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/report/diff")
def api_report_diff() -> Dict[str, Any]:
    ai_p = DELIVERABLES_DIR / "vapt-report-ai-draft.md"
    hu_p = DELIVERABLES_DIR / "vapt-report-human-edited.md"
    if not ai_p.exists() or not hu_p.exists():
        raise HTTPException(status_code=404, detail="Report markdown files not found")
    ai_text = ai_p.read_text(encoding="utf-8")
    hu_text = hu_p.read_text(encoding="utf-8")
    stats = analyze_diff(ai_text, hu_text)

    assets_dir = DELIVERABLES_DIR / "assets"
    pocs = []
    if assets_dir.exists():
        for img in sorted(assets_dir.glob("poc-*.png")):
            pocs.append({"name": img.name, "url": f"/deliverables/assets/{img.name}"})

    return {
        "stats": {k: v for k, v in stats.items() if k != "unified_diff"},
        "unified_diff_lines": stats["unified_diff"].splitlines()[:180],
        "ai_draft_preview": ai_text[:5000],
        "human_edited_preview": hu_text[:5000],
        "pocs": pocs,
    }


class ExportReq(BaseModel):
    target: str = "human_report"  # human_report | ai_draft | sop | presentation


@app.post("/api/report/export")
def api_report_export(req: ExportReq) -> Dict[str, Any]:
    target = req.target.lower()
    if target == "report":
        target = "human_report"
    generated: List[Dict[str, Any]] = []

    if target == "human_report":
        pdf = DELIVERABLES_DIR / "VAPT-Report-Human-Edited.pdf"
        docx = DELIVERABLES_DIR / "VAPT-Report-Human-Edited.docx"
        cmd = [
            sys.executable,
            str(SCRIPTS_DIR / "reporting" / "build_vapt_report.py"),
            str(DELIVERABLES_DIR / "vapt-report-human-edited.md"),
            "--pdf", str(pdf),
            "--docx", str(docx),
            "--title", "VAPT Assessment Report — Human-Edited Final",
            "--subtitle", "Verified findings, calc_cvss.py scores, and live lab PoC evidence",
            "--doc-type", "Week 4 Deliverable — Human-Edited Final Report",
        ]
        subprocess.run(cmd, check=True)
        generated = [
            {"label": "Human-Edited Report (PDF)", "url": "/deliverables/VAPT-Report-Human-Edited.pdf", "bytes": pdf.stat().st_size},
            {"label": "Human-Edited Report (DOCX)", "url": "/deliverables/VAPT-Report-Human-Edited.docx", "bytes": docx.stat().st_size},
        ]
    elif target == "ai_draft":
        pdf = DELIVERABLES_DIR / "VAPT-Report-AI-Draft.pdf"
        cmd = [
            sys.executable,
            str(SCRIPTS_DIR / "reporting" / "build_vapt_report.py"),
            str(DELIVERABLES_DIR / "vapt-report-ai-draft.md"),
            "--pdf", str(pdf),
            "--title", "VAPT Assessment Report — Raw AI Draft",
            "--subtitle", "Unedited local LLM output prior to human QA and CVSS verification",
            "--doc-type", "Week 4 Deliverable — Raw AI Draft",
        ]
        subprocess.run(cmd, check=True)
        generated = [
            {"label": "Raw AI Draft Report (PDF)", "url": "/deliverables/VAPT-Report-AI-Draft.pdf", "bytes": pdf.stat().st_size},
        ]
    elif target == "sop":
        pdf = DELIVERABLES_DIR / "REUSABLE-VAPT-AI-SOP.pdf"
        docx = DELIVERABLES_DIR / "REUSABLE-VAPT-AI-SOP.docx"
        cmd = [
            sys.executable,
            str(SCRIPTS_DIR / "reporting" / "build_vapt_report.py"),
            str(DELIVERABLES_DIR / "REUSABLE-VAPT-AI-SOP.md"),
            "--pdf", str(pdf),
            "--docx", str(docx),
            "--title", "Reusable AI-Assisted VAPT Workflow SOP",
            "--subtitle", "Standard Operating Procedure for Privacy-First Local LLM Penetration Testing & QA",
            "--doc-type", "Standard Operating Procedure (SOP-VAPT-AI-01)",
        ]
        subprocess.run(cmd, check=True)
        generated = [
            {"label": "Reusable VAPT SOP (PDF)", "url": "/deliverables/REUSABLE-VAPT-AI-SOP.pdf", "bytes": pdf.stat().st_size},
            {"label": "Reusable VAPT SOP (DOCX)", "url": "/deliverables/REUSABLE-VAPT-AI-SOP.docx", "bytes": docx.stat().st_size},
        ]
    elif target == "presentation":
        pptx = DELIVERABLES_DIR / "DEPI-Project5-Presentation.pptx"
        cmd = [
            sys.executable,
            str(SCRIPTS_DIR / "reporting" / "build_presentation.py"),
            "--stats", str(ROOT / "evidence" / "week4" / "presentation-stats.json"),
            "--bench", str(ROOT / "evidence" / "week1" / "benchmark-raw.json"),
            "--out", str(pptx),
        ]
        subprocess.run(cmd, check=True)
        generated = [
            {"label": "DEPI Project 5 Defense Deck (PPTX)", "url": "/deliverables/DEPI-Project5-Presentation.pptx", "bytes": pptx.stat().st_size},
        ]
    else:
        raise HTTPException(status_code=400, detail=f"Unknown export target: {target}")

    return {"status": "ok", "target": target, "files": generated}


# ---------------------------------------------------------------------------
# Persistent engagements (SQLite) — Stage 1 persisted immediately, Stage 2 over SSE
# ---------------------------------------------------------------------------
ENGAGEMENT_REPORTS_DIR = ROOT / "reports" / "engagements"
EXPORT_NAME = re.compile(r"^AEG-\d{4}-report-\d{8}-\d{6}\.(?:pdf|docx|md)$")
MODEL_NAME = re.compile(r"^[\w.:/-]{1,80}$")


class EngagementCreateReq(BaseModel):
    name: str
    client_or_lab: str = ""
    notes: str = ""


class EngagementExportReq(BaseModel):
    analyst: Optional[str] = None
    title: Optional[str] = None


class ActiveScopeReq(BaseModel):
    scope_text: str
    platform: str = "Private lab"
    authorized: bool = False


class ActiveScanReq(BaseModel):
    target: str
    web_url: Optional[str] = None
    tools: List[str]
    model: str = "qwen2.5:3b"
    max_ai: int = 0
    ad_domain: Optional[str] = None
    ad_username: Optional[str] = None
    ad_password: Optional[SecretStr] = None


_ACTIVE_SCANS: set[int] = set()
_ACTIVE_SCANS_LOCK = threading.Lock()


def _sse(event: str, data: Dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False, default=str)}\n\n"


def _engagement_or_404(engagement_id: int) -> Dict[str, Any]:
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return engagement


def _artifact_digest(raw_text: str, files: Optional[Dict[str, str]]) -> str:
    h = hashlib.sha256(raw_text.encode("utf-8", errors="replace"))
    for name in sorted(files or {}):
        h.update(b"\0" + name.encode() + b"\0" + files[name].encode("utf-8", errors="replace"))
    return h.hexdigest()


def _active_guard(engagement: Dict[str, Any]) -> ScopeGuard:
    if not engagement.get("active_authorized") or not engagement.get("authorization_at"):
        raise HTTPException(status_code=409, detail="Confirm authorization and save the engagement scope first")
    try:
        return ScopeGuard(engagement.get("scope_text") or "")
    except ScopeViolation as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _persist_active_artifact(engagement_id: int, filename: str, raw_text: str,
                             artifact_type: str = "auto", files: Optional[Dict[str, str]] = None,
                             ) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Run generated/imported tool output through the unchanged Stage 1 persistence path."""
    total_bytes = len(raw_text.encode("utf-8")) + sum(len(v.encode("utf-8")) for v in (files or {}).values())
    if total_bytes > MAX_ANALYZE_BYTES * 4:
        raise ValueError("Active output bundle exceeds the 8 MiB artifact limit")
    if not files and len(raw_text.encode("utf-8")) > MAX_ANALYZE_BYTES:
        raise ValueError("Active output exceeds the 2 MiB artifact limit")
    extracted = extract_artifact(raw_text, filename, artifact_type, files=files)
    for finding in extracted["findings"]:
        finding["collection_type"] = "Active"
        finding["source_type"] = "Deterministic"
    artifact, created = store.add_artifact(engagement_id, filename, extracted["artifact_type"], raw_text,
                                           _artifact_digest(raw_text, files), files)
    findings = store.save_stage1(artifact["id"], extracted)
    body = {"engagement_id": engagement_id, "artifact": store.get_artifact(artifact["id"]),
            "duplicate": not created, "artifact_type": extracted["artifact_type"],
            "stage1_ms": extracted.get("stage1_ms"), "findings": findings, "warnings": extracted["warnings"]}
    return body, extracted


def _stage2_events(artifact_id: int, extracted: Dict[str, Any], model: str, max_ai: int = 12):
    """Run Stage 2 per finding and persist accepted (guard-validated) enrichments."""
    if not MODEL_NAME.match(model or ""):
        yield _sse("error", {"reason": "Invalid model name"})
        return
    for event in enrich_stream(extracted, model=model, max_findings=max(1, min(int(max_ai), 40))):
        if event["event"] == "result":
            if event["accepted_fields"]:
                event = {**event, "finding": store.save_enrichment(artifact_id, event["finding_id"], event["finding"])}
            else:
                event = {k: v for k, v in event.items() if k != "finding"}
        yield _sse(event["event"], event)


@app.get("/api/engagements")
def api_list_engagements() -> Dict[str, Any]:
    return {"engagements": store.list_engagements(), "db_path": str(store.db_path().relative_to(ROOT))
            if store.db_path().is_relative_to(ROOT) else store.db_path().name,
            "demo": os.environ.get("VAPT_STUDIO_DEMO") == "1"}


@app.post("/api/engagements", status_code=201)
def api_create_engagement(req: EngagementCreateReq) -> Dict[str, Any]:
    try:
        return store.create_engagement(req.name, req.client_or_lab, req.notes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/engagements/{engagement_id}")
def api_get_engagement(engagement_id: int) -> Dict[str, Any]:
    engagement = store.get_engagement(engagement_id, with_children=True)
    if engagement is None:
        raise HTTPException(status_code=404, detail="Engagement not found")
    return engagement


@app.delete("/api/engagements/{engagement_id}")
def api_delete_engagement(engagement_id: int) -> Dict[str, Any]:
    if not store.delete_engagement(engagement_id):
        raise HTTPException(status_code=404, detail="Engagement not found")
    return {"status": "deleted", "id": engagement_id}


@app.get("/api/active/tools")
def api_active_tools() -> Dict[str, Any]:
    runner = WSLRunner()
    return {"runner": "WSL (direct argument vectors; no shell command input)",
            "tools": {tool: {"installed": runner.available(tool)} for tool in TOOL_ORDER}}


@app.put("/api/engagements/{engagement_id}/active/scope")
def api_active_scope(engagement_id: int, req: ActiveScopeReq) -> Dict[str, Any]:
    _engagement_or_404(engagement_id)
    if req.authorized is not True:
        raise HTTPException(status_code=400, detail="Explicit authorization confirmation is required")
    if not req.platform.strip() or len(req.platform.strip()) > 80:
        raise HTTPException(status_code=400, detail="Platform / lab is required (1-80 characters)")
    try:
        guard = ScopeGuard(req.scope_text)
        store.save_active_authorization(engagement_id, guard.scope_text, req.platform)
    except ScopeViolation as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return store.get_engagement(engagement_id, with_children=True)


@app.get("/api/engagements/{engagement_id}/active/commands")
def api_active_commands(engagement_id: int) -> Dict[str, Any]:
    _engagement_or_404(engagement_id)
    return {"commands": store.list_active_commands(engagement_id)}


@app.post("/api/engagements/{engagement_id}/active/import")
async def api_active_import(engagement_id: int, request: Request, stream: bool = False, max_ai: int = 0):
    """Import Hexstrike or other saved tool output as Active evidence; no target contact occurs."""
    engagement = _engagement_or_404(engagement_id)
    _active_guard(engagement)
    payload = await _extract_analyze_payload(request)
    raw_text, filename, atype = _resolve_input(payload)
    filename = Path(filename).name
    if not filename or len(filename) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in filename):
        raise HTTPException(status_code=400, detail="Invalid Active import filename")
    run_id = "import-" + uuid.uuid4().hex[:12]
    command_id = store.start_active_command(
        engagement_id, run_id, "hexstrike-import", filename,
        f"local Active/Hexstrike output import: {filename} (no command executed)", status="Running")
    try:
        body, extracted = _persist_active_artifact(engagement_id, filename, raw_text, atype)
    except Exception as exc:
        store.finish_active_command(command_id, "Failed", error=str(exc))
        if isinstance(exc, ValueError):
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        raise
    store.finish_active_command(command_id, "Imported", 0, error=None)
    if not (stream or payload.get("stream")):
        return body
    model = payload.get("model") or "qwen2.5:3b"

    def events():
        yield _sse("stage1", body)
        if max_ai > 0:
            yield from _stage2_events(body["artifact"]["id"], extracted, model, max_ai)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/engagements/{engagement_id}/active/scan")
def api_active_scan(engagement_id: int, req: ActiveScanReq):
    """Execute a fixed WSL tool plan, streaming commands/output and cited Stage 1 results."""
    engagement = _engagement_or_404(engagement_id)
    guard = _active_guard(engagement)
    unknown = set(req.tools) - set(TOOL_ORDER)
    if unknown:
        raise HTTPException(status_code=400, detail=f"Unsupported active tool(s): {', '.join(sorted(unknown))}")
    if not req.tools:
        raise HTTPException(status_code=400, detail="Select at least one active tool")
    if not MODEL_NAME.match(req.model or ""):
        raise HTTPException(status_code=400, detail="Invalid model name")
    try:
        raw_target = req.target.strip()
        if "://" in raw_target:
            normalized = guard.require_url(raw_target)
            target = guard.require(urlsplit(normalized).hostname or "")
            default_web_url = normalized
        else:
            target = guard.require(raw_target)
            host_for_url = f"[{target}]" if ":" in target and "/" not in target else target
            default_web_url = guard.require_url(f"http://{host_for_url}/")
        web_url = guard.require_url(req.web_url) if req.web_url else default_web_url
        if "/" in target and not req.web_url:
            raise ScopeViolation("A CIDR scan requires an explicit in-scope web_url for web tools")
    except ScopeViolation as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    with _ACTIVE_SCANS_LOCK:
        if engagement_id in _ACTIVE_SCANS:
            raise HTTPException(status_code=409, detail="Another active scan is already running for this engagement")
        _ACTIVE_SCANS.add(engagement_id)
    run_id = uuid.uuid4().hex
    extracted_by_artifact: Dict[int, Dict[str, Any]] = {}

    def persist(filename: str, raw_text: str, artifact_type: str,
                files: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        body, extracted = _persist_active_artifact(engagement_id, filename, raw_text, artifact_type, files=files)
        extracted_by_artifact[body["artifact"]["id"]] = extracted
        return body

    ad_auth = {"domain": req.ad_domain or "", "username": req.ad_username or "",
               "password": req.ad_password.get_secret_value() if req.ad_password else ""}
    try:
        scanner = ActiveScanner(engagement_id, run_id, guard, target, web_url, req.tools,
                                WSLRunner(), persist, ad_auth=ad_auth)
    except (ValueError, OSError, ScopeViolation) as exc:
        with _ACTIVE_SCANS_LOCK:
            _ACTIVE_SCANS.discard(engagement_id)
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    def events():
        try:
            for event in scanner.run():
                yield _sse(event["event"], event)
                if event["event"] == "stage1" and req.max_ai > 0:
                    artifact_id = event["artifact"]["id"]
                    extracted = extracted_by_artifact.pop(artifact_id, None)
                    if extracted is not None:
                        yield from _stage2_events(artifact_id, extracted, req.model, req.max_ai)
        finally:
            extracted_by_artifact.clear()
            with _ACTIVE_SCANS_LOCK:
                _ACTIVE_SCANS.discard(engagement_id)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/engagements/{engagement_id}/analyze")
async def api_engagement_analyze(engagement_id: int, request: Request, stream: bool = False, max_ai: int = 12):
    """Stage 1 runs synchronously and is persisted before any model call.

    With ``?stream=true`` (or ``"stream": true`` in the body) the response is an
    SSE stream: ``stage1`` first, then per-finding Stage 2 events from the local model.
    """
    _engagement_or_404(engagement_id)
    payload = await _extract_analyze_payload(request)
    raw_text, filename, atype = _resolve_input(payload)
    files = payload.get("files")
    if files:
        atype = "mobile"
    elif payload.get("sample_id") and atype == "auto":
        atype = detect_type(raw_text, filename)
    try:
        extracted = extract_artifact(raw_text, filename, atype, files=files)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        artifact, created = store.add_artifact(engagement_id, filename, extracted["artifact_type"], raw_text,
                                               _artifact_digest(raw_text, files), files)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    findings = store.save_stage1(artifact["id"], extracted)
    body = {"engagement_id": engagement_id, "artifact": store.get_artifact(artifact["id"]),
            "duplicate": not created, "artifact_type": extracted["artifact_type"],
            "stage1_ms": extracted.get("stage1_ms"), "findings": findings, "warnings": extracted["warnings"]}
    if not (stream or payload.get("stream")):
        return body
    model = payload.get("model") or "qwen2.5:3b"

    def events():
        yield _sse("stage1", body)
        yield from _stage2_events(artifact["id"], extracted, model, max_ai)

    return StreamingResponse(events(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.post("/api/artifacts/{artifact_id}/enrich")
def api_artifact_enrich(artifact_id: int, model: str = "qwen2.5:3b", max_ai: int = 12):
    """Re-run Stage 2 for a stored artifact (deterministic re-extraction keeps finding keys stable)."""
    artifact = store.get_artifact(artifact_id, include_raw=True)
    if artifact is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    try:
        extracted = extract_artifact(artifact["raw_content"], artifact["filename"], artifact["artifact_type"],
                                     files=artifact.get("files"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return StreamingResponse(_stage2_events(artifact_id, extracted, model, max_ai), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.patch("/api/findings/{finding_id}")
async def api_patch_finding(finding_id: int, request: Request) -> Dict[str, Any]:
    try:
        changes = await request.json()
    except (json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="JSON body required") from exc
    if not isinstance(changes, dict):
        raise HTTPException(status_code=400, detail="JSON object required")
    changes.pop("cvss_score", None)  # derived from the vector, never set directly
    if "cvss_vector" in changes:
        vector_text = (changes["cvss_vector"] or "").strip()
        if vector_text:
            try:
                score, rating = cvss31(vector_text)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            changes.update({"cvss_vector": vector_text, "cvss_score": score})
            changes.setdefault("severity", rating)
        else:
            changes.update({"cvss_vector": None, "cvss_score": None})
    try:
        finding = store.update_finding(finding_id, changes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


class SourceWindow(BaseModel):
    file: str = ""
    line: int = 1
    line_end: Optional[int] = None
    context: int = 8


@app.post("/api/artifacts/{artifact_id}/source")
def api_artifact_source(artifact_id: int, body: SourceWindow) -> Dict[str, Any]:
    """Return a numbered window of the stored artifact around a cited evidence span (read-only)."""
    artifact = store.get_artifact(artifact_id, include_raw=True)
    if artifact is None:
        raise HTTPException(status_code=404, detail="Artifact not found")
    files = artifact.get("files") or {}
    name = body.file or artifact["filename"]
    if files:
        text = files.get(name)
        if text is None:
            norm = name.replace("\\", "/")
            text = next((t for p, t in files.items() if p.replace("\\", "/") == norm or p.replace("\\", "/").endswith("/" + norm)), None)
        if text is None:
            raise HTTPException(status_code=404, detail="Cited file is not part of this artifact")
    else:
        text = artifact.get("raw_content") or ""
    lines = text.splitlines()
    total = len(lines)
    line = max(1, min(int(body.line or 1), max(total, 1)))
    end = max(line, min(int(body.line_end or line), total or line))
    ctx = max(0, min(int(body.context), 30))
    start, stop = max(1, line - ctx), min(total, end + ctx)
    return {"artifact_id": artifact_id, "file": name, "total_lines": total, "line": line, "line_end": end,
            "start": start, "lines": [{"n": n, "text": lines[n - 1][:400]} for n in range(start, stop + 1)]}


@app.get("/api/engagements/{engagement_id}/ad-graph")
def api_engagement_ad_graph(engagement_id: int, artifact_id: Optional[int] = None) -> Dict[str, Any]:
    """Graph data scoped to this engagement's BloodHound artifacts (never the global fixture)."""
    _engagement_or_404(engagement_id)
    graphs = []
    for art in store.list_artifacts(engagement_id, artifact_type="bloodhound"):
        if artifact_id is not None and art["id"] != artifact_id:
            continue
        facts = art.get("extracted_facts") or {}
        tier0 = set(facts.get("tier0_nodes", []))
        graphs.append({
            "artifact_id": art["id"], "filename": art["filename"], "domain": facts.get("domain"),
            "nodes": [{"id": n["id"], "type": n.get("type"), "tier0": n["id"] in tier0,
                       "kerberoastable": n.get("kerberoastable", False), "asrep_roastable": n.get("asrep_roastable", False),
                       "unconstrained_delegation": n.get("unconstrained_delegation", False), "enabled": n.get("enabled", True)}
                      for n in facts.get("nodes", [])],
            "edges": [{"id": e["id"], "source": e["source"], "target": e["target"], "right": e["right"],
                       "is_acl": e.get("is_acl", False)} for e in facts.get("edges", [])],
            "paths": facts.get("attack_paths", []), "summary": facts.get("summary", {})})
    if artifact_id is not None and not graphs:
        raise HTTPException(status_code=404, detail="BloodHound artifact not found in this engagement")
    return {"engagement_id": engagement_id, "graphs": graphs}


@app.post("/api/engagements/{engagement_id}/export")
def api_engagement_export(engagement_id: int, req: Optional[EngagementExportReq] = None) -> Dict[str, Any]:
    """Build a fresh PDF + DOCX from Verified findings only (written under reports/, never deliverables/)."""
    req = req or EngagementExportReq()
    engagement = _engagement_or_404(engagement_id)
    verified = store.list_findings(engagement_id, review_status="Verified")
    if not verified:
        raise HTTPException(status_code=400, detail="No Verified findings to export; review findings first.")
    artifacts = store.list_artifacts(engagement_id)
    analyst = (req.analyst or "").strip()[:120] or None
    active_commands = store.list_active_commands(engagement_id)
    markdown_text = build_engagement_markdown(engagement, artifacts, verified, store.review_stats(engagement_id), analyst,
                                              active_commands=active_commands)
    out_dir = ENGAGEMENT_REPORTS_DIR / str(engagement_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    base = f"AEG-{engagement_id:04d}-report-{time.strftime('%Y%m%d-%H%M%S')}"
    md_path, pdf_path, docx_path = (out_dir / f"{base}.{ext}" for ext in ("md", "pdf", "docx"))
    md_path.write_text(markdown_text, encoding="utf-8")
    data_path = out_dir / f"{base}.json"
    data_path.write_text(json.dumps({
        "engagement": engagement, "artifacts": [{k: a.get(k) for k in ("id", "filename", "artifact_type", "sha256", "size_bytes")}
                                                for a in artifacts],
        "verified": verified, "stats": store.review_stats(engagement_id), "analyst": analyst,
        "active_commands": active_commands,
        "title": (req.title or "").strip()[:160] or None}, default=str), encoding="utf-8")
    cmd = [sys.executable, str(SCRIPTS_DIR / "reporting" / "engagement_report_pdf.py"), str(data_path),
           "--pdf", str(pdf_path), "--md", str(md_path), "--docx", str(docx_path)]
    try:
        subprocess.run(cmd, check=True, timeout=240, capture_output=True, text=True)
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "")[-600:]
        raise HTTPException(status_code=500, detail=f"Report build failed: {detail}") from exc
    except subprocess.TimeoutExpired as exc:
        raise HTTPException(status_code=504, detail="Report build timed out") from exc
    finally:
        data_path.unlink(missing_ok=True)
    files = []
    for label, path in (("Report (PDF)", pdf_path), ("Report (DOCX)", docx_path), ("Report source (Markdown)", md_path)):
        if path.exists():
            files.append({"label": label, "name": path.name, "bytes": path.stat().st_size,
                          "url": f"/api/engagements/{engagement_id}/exports/{path.name}"})
    return {"status": "ok", "engagement_id": engagement_id, "verified_findings": len(verified), "files": files}


@app.get("/api/engagements/{engagement_id}/exports/{name}")
def api_engagement_export_download(engagement_id: int, name: str):
    if not EXPORT_NAME.match(name):
        raise HTTPException(status_code=400, detail="Invalid export name")
    path = (ENGAGEMENT_REPORTS_DIR / str(engagement_id) / name).resolve()
    if not path.is_relative_to(ENGAGEMENT_REPORTS_DIR.resolve()) or not path.is_file():
        raise HTTPException(status_code=404, detail="Export not found")
    return FileResponse(path, filename=name)


# Historical URL-based lab routes remain as explicit offline-mode rejections.
class LabImportReq(BaseModel):
    url: str


@app.post("/api/lab/import")
def api_lab_import(req: LabImportReq) -> Dict[str, Any]:
    """Reject network-dependent legacy imports before any I/O."""
    raise HTTPException(status_code=403, detail="Offline mode: analyze a saved local HTTP capture instead.")


class LabInspectReq(BaseModel):
    url: str


@app.post("/api/lab/inspect")
def api_lab_inspect(req: LabInspectReq) -> Dict[str, Any]:
    """Reject network-dependent legacy inspection before any I/O."""
    raise HTTPException(status_code=403, detail="Offline mode: analyze a saved local HTTP capture instead.")


class PortSolveReq(BaseModel):
    url: str
    description: str = ""
    allow_state_changes: bool = False


@app.post("/api/port-solver/solve")
def api_port_solve(req: PortSolveReq) -> Dict[str, Any]:
    """Reject network-dependent legacy solving before any I/O."""
    raise HTTPException(status_code=403, detail="Offline mode: active PortSwigger solver is disabled.")
