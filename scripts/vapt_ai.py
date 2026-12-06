#!/usr/bin/env python3
"""Local-only Ollama runner for the AI-Assisted VAPT Automation Workflow.

Enforces Privacy Rule P1: refuses any non-local Ollama URL so test/lab data
never leaves the machine. Loads 7-field prompt templates from `prompts/`,
substitutes {{variables}}, executes inference on local models, and writes
structured markdown + raw telemetry JSON outputs.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

import requests

ROOT = Path(__file__).resolve().parents[1]
PROMPTS_DIR = ROOT / "prompts"
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_DEMO_MODEL = "baidu/ernie-5.5-flash-preview:free"
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}


def validate_local_url(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise SystemExit(
            f"[PRIVACY GATE P1 BLOCKED] Refusing non-local Ollama host: {url!r}. "
            "Only 127.0.0.1 / localhost is permitted."
        )
    return url.rstrip("/")


def parse_prompt_template(path: Path) -> Dict[str, str]:
    text = path.read_text(encoding="utf-8")
    sections: Dict[str, str] = {"_raw": text, "_title": path.stem}
    current_key: Optional[str] = None
    buf: List[str] = []

    for line in text.splitlines():
        if line.startswith("# ") and sections["_title"] == path.stem:
            sections["_title"] = line[2:].strip()
            continue
        if line.startswith("## "):
            if current_key is not None:
                sections[current_key] = "\n".join(buf).strip()
            current_key = line[3:].strip().lower()
            buf = []
        else:
            if current_key is not None:
                buf.append(line)
    if current_key is not None:
        sections[current_key] = "\n".join(buf).strip()
    return sections


def find_template(identifier: str) -> Path:
    """Resolve a prompt by ID/name only; callers cannot pass arbitrary file paths."""
    candidates = sorted(PROMPTS_DIR.rglob("*.md"))
    ident_low = Path(identifier.strip()).name.lower()
    for c in candidates:
        resolved = c.resolve()
        if not resolved.is_relative_to(PROMPTS_DIR.resolve()):
            continue
        if c.stem.lower() == ident_low or c.stem.lower().startswith(ident_low + "-"):
            return resolved
    raise FileNotFoundError(f"Prompt template not found for identifier: {identifier!r}")


def render_prompt(sections: Dict[str, str], variables: Dict[str, str]) -> tuple[str, str]:
    role = sections.get("role", "You are a penetration testing assistant.")
    anti_hall = sections.get("anti-hallucination rules", "")
    system_prompt = f"{role}\n\n{anti_hall}".strip()

    template_body = sections.get("template", "")
    if not template_body:
        raise ValueError("Template file has no '## Template' section.")

    def _replace(match: re.Match) -> str:
        key = match.group(1).strip()
        if key not in variables:
            raise ValueError(f"Missing required template variable: {{{{{key}}}}}")
        return variables[key]

    rendered = re.sub(r"\{\{([^}]+)\}\}", _replace, template_body)
    fmt = sections.get("expected output format", "")
    if fmt:
        rendered = f"{rendered}\n\nExpected output format:\n{fmt}"
    return system_prompt, rendered


def call_ollama(
    model: str,
    prompt: str,
    system_prompt: str = "",
    base_url: str = DEFAULT_OLLAMA_URL,
    temperature: float = 0.15,
    num_ctx: int = 6144,
    num_predict: int = 2048,
    timeout: int = 240,
    response_format: str | Dict | None = None,
) -> Dict:
    url = validate_local_url(base_url)
    payload = {
        "model": model,
        "prompt": prompt,
        "system": system_prompt,
        "stream": False,
        "options": {
            "temperature": temperature,
            "num_ctx": num_ctx,
            "num_predict": num_predict,
        },
    }
    if response_format:
        payload["format"] = response_format
    t0 = time.perf_counter()
    resp = requests.post(f"{url}/api/generate", json=payload, timeout=timeout, allow_redirects=False)
    if 300 <= resp.status_code < 400:
        raise ValueError("Local Ollama redirect blocked")
    resp.raise_for_status()
    wall_s = time.perf_counter() - t0
    data = resp.json()

    prompt_eval_count = data.get("prompt_eval_count", 0) or 0
    prompt_eval_ns = data.get("prompt_eval_duration", 0) or 0
    eval_count = data.get("eval_count", 0) or 0
    eval_ns = data.get("eval_duration", 0) or 0
    load_ns = data.get("load_duration", 0) or 0
    total_ns = data.get("total_duration", 0) or 0

    return {
        "model": model,
        "response": (data.get("response") or "").strip(),
        "prompt_eval_count": prompt_eval_count,
        "prompt_eval_tok_s": round(prompt_eval_count / (prompt_eval_ns / 1e9), 2) if prompt_eval_ns else 0.0,
        "eval_count": eval_count,
        "eval_tok_s": round(eval_count / (eval_ns / 1e9), 2) if eval_ns else 0.0,
        "load_s": round(load_ns / 1e9, 2),
        "total_s": round(total_ns / 1e9, 2) if total_ns else round(wall_s, 2),
        "wall_s": round(wall_s, 2),
    }


def stream_ollama(model: str, prompt: str, system_prompt: str = "", base_url: str = DEFAULT_OLLAMA_URL,
                  temperature: float = 0.15, num_ctx: int = 4096, num_predict: int = 700,
                  response_format: str | Dict | None = "json", read_timeout: float = 45.0,
                  deadline_s: float = 90.0):
    """Stream tokens from the local Ollama /api/generate endpoint.

    Yields ``{"token": str}`` chunks and finally ``{"done": True, "response": full_text, **stats}``.
    ``read_timeout`` bounds the wait for any single chunk (first-token latency
    included); ``deadline_s`` bounds the whole generation. Raises TimeoutError
    when either is exceeded so callers can degrade gracefully.
    """
    url = validate_local_url(base_url)
    payload = {"model": model, "prompt": prompt, "system": system_prompt, "stream": True,
               "options": {"temperature": temperature, "num_ctx": num_ctx, "num_predict": num_predict}}
    if response_format:
        payload["format"] = response_format
    t0 = time.perf_counter()
    try:
        resp = requests.post(f"{url}/api/generate", json=payload, stream=True,
                             timeout=(5, read_timeout), allow_redirects=False)
    except requests.exceptions.Timeout as exc:
        raise TimeoutError("Local model did not start responding in time") from exc
    if 300 <= resp.status_code < 400:
        raise ValueError("Local Ollama redirect blocked")
    resp.raise_for_status()
    parts: List[str] = []
    first_token_s = None
    try:
        for raw in resp.iter_lines():
            if time.perf_counter() - t0 > deadline_s:
                raise TimeoutError(f"Local model exceeded the {deadline_s:.0f}s generation budget")
            if not raw:
                continue
            chunk = json.loads(raw)
            token = chunk.get("response", "")
            if token:
                if first_token_s is None:
                    first_token_s = time.perf_counter() - t0
                parts.append(token)
                yield {"token": token}
            if chunk.get("done"):
                eval_count = chunk.get("eval_count", 0) or 0
                eval_ns = chunk.get("eval_duration", 0) or 0
                yield {"done": True, "response": "".join(parts).strip(), "model": model,
                       "eval_count": eval_count,
                       "eval_tok_s": round(eval_count / (eval_ns / 1e9), 2) if eval_ns else 0.0,
                       "first_token_s": round(first_token_s or 0.0, 2),
                       "wall_s": round(time.perf_counter() - t0, 2)}
                return
    except requests.exceptions.ConnectionError as exc:  # read timeout surfaces here while streaming
        raise TimeoutError("Local model stream stalled") from exc
    finally:
        resp.close()
    raise ValueError("Local model stream ended without completion")


ENRICH_SCHEMA = {"type": "object", "properties": {
    "impact": {"type": "string"}, "remediation": {"type": "string"}, "cwe_owasp": {"type": "string"}},
    "required": ["impact", "remediation", "cwe_owasp"]}
ENRICH_SYSTEM = (
    "You are a senior penetration tester writing one finding of an offline report. You receive ONE finding "
    "that a deterministic engine already proved from a local artifact. Return ONLY JSON with keys: "
    "impact (2-4 sentences: realistic business/technical impact of THIS finding), remediation (concrete fix: "
    "the exact setting, code change or command), cwe_owasp (CWE id plus OWASP Top 10 2021 or MASVS category). "
    "Rules: use only hosts, ports, accounts, files and line numbers that appear in the input; do not invent "
    "CVEs, versions or new vulnerabilities; do not claim anything was exploited; do not change severity."
)


def synthesize_facts(model: str, facts: Dict) -> Dict:
    """Enrich a bounded deterministic assessment without allowing model discoveries."""
    prompt = json.dumps(facts, ensure_ascii=False)
    system = (
        "You are a local offline security reviewer. Return ONLY a JSON object with "
        "a findings array. For each item use an existing finding_candidates.id and "
        "optionally impact, remediation, cwe_or_owasp. Do not create findings, "
        "identifiers, ports, entities, file names, lines, evidence or severity. "
        "Never claim exploitation beyond the cited evidence. No other keys."
    )
    schema = {"type": "object", "properties": {
        "findings": {"type": "array", "items": {"type": "object", "properties": {
            "id": {"type": "string"}, "impact": {"type": "string"},
            "remediation": {"type": "string"}, "cwe_or_owasp": {"type": "string"}},
            "required": ["id"], "additionalProperties": False}}},
        "required": ["findings"], "additionalProperties": False}
    return call_ollama(model=model, prompt=prompt, system_prompt=system,
                       temperature=0.15, num_ctx=6144, num_predict=1024, response_format=schema)


def call_openrouter(model: str, prompt_facts: Dict, timeout: int = 90) -> Dict:
    """Send a caller-approved, sanitized fact payload to the fixed HTTPS provider."""
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not key:
        raise ValueError("OpenRouter API key is not configured")
    if model not in {OPENROUTER_DEMO_MODEL}:
        raise ValueError("OpenRouter model is not allowlisted")
    system = (
        "Return only a JSON object with findings. Each finding must reference an existing "
        "finding_candidates.id. Optional fields: impact, remediation, cwe_or_owasp. "
        "Do not add findings, ports, users, file names, evidence, or severity. "
        "This is evidence triage and still requires analyst validation."
    )
    schema = {"type": "object", "properties": {"findings": {"type": "array", "items": {
        "type": "object", "properties": {"id": {"type": "string"}, "impact": {"type": "string"},
        "remediation": {"type": "string"}, "cwe_or_owasp": {"type": "string"}},
        "required": ["id"], "additionalProperties": False}}},
        "required": ["findings"], "additionalProperties": False}
    payload = {"model": model, "messages": [{"role": "system", "content": system},
                                           {"role": "user", "content": json.dumps(prompt_facts, ensure_ascii=False)}],
               "temperature": 0.15, "max_tokens": 1024, "reasoning": {"effort": "none"},
               "response_format": {"type": "json_schema", "json_schema": {"name": "grounded_findings", "strict": True, "schema": schema}}}
    started = time.perf_counter()
    response = requests.post(OPENROUTER_ENDPOINT, json=payload,
                             headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                             timeout=timeout, allow_redirects=False)
    if 300 <= response.status_code < 400:
        raise ValueError("OpenRouter redirect blocked")
    if response.status_code == 429:
        retry_after = response.headers.get("Retry-After", "").strip()
        wait = f"; Retry-After: {retry_after}s" if retry_after.isdigit() else ""
        raise ValueError(f"OpenRouter rate limit (429){wait}")
    response.raise_for_status()
    if len(response.content) > 1024 * 1024:
        raise ValueError("OpenRouter response exceeds 1 MiB")
    data = response.json()
    choices = data.get("choices", []) if isinstance(data, dict) else []
    content = choices[0].get("message", {}).get("content") if choices else None
    if not isinstance(content, str):
        raise ValueError("OpenRouter returned no JSON text")
    return {"model": model, "response": content, "wall_s": round(time.perf_counter() - started, 2),
            "prompt_eval_count": data.get("usage", {}).get("prompt_tokens", 0),
            "eval_count": data.get("usage", {}).get("completion_tokens", 0)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run grounded local VAPT prompts via Ollama.")
    ap.add_argument("--template", required=True, help="Template ID (e.g., R1, AD1, W2) or file path")
    ap.add_argument("--model", default="qwen2.5:3b", help="Local Ollama model name")
    ap.add_argument("--cross-check", action="store_true", help="Run both llama3.2:3b and qwen2.5:3b")
    ap.add_argument("--var", action="append", default=[], help="Variable key=value")
    ap.add_argument("--var-file", action="append", default=[], help="Variable key=filepath")
    ap.add_argument("--out", help="Output markdown file path")
    ap.add_argument("--json-out", help="Optional raw telemetry JSON output path")
    ap.add_argument("--url", default=DEFAULT_OLLAMA_URL, help="Local Ollama URL")
    ap.add_argument("--temperature", type=float, default=0.2)
    ap.add_argument("--num-ctx", type=int, default=4096)
    args = ap.parse_args()

    validate_local_url(args.url)
    tpl_path = find_template(args.template)
    sections = parse_prompt_template(tpl_path)

    variables: Dict[str, str] = {}
    for item in args.var:
        k, v = item.split("=", 1)
        variables[k.strip()] = v
    for item in args.var_file:
        k, fp = item.split("=", 1)
        variables[k.strip()] = Path(fp).read_text(encoding="utf-8")

    system_prompt, rendered_prompt = render_prompt(sections, variables)
    models = ["llama3.2:3b", "qwen2.5:3b"] if args.cross_check else [args.model]

    results = []
    for m in models:
        res = call_ollama(
            model=m,
            prompt=rendered_prompt,
            system_prompt=system_prompt,
            base_url=args.url,
            temperature=args.temperature,
            num_ctx=args.num_ctx,
        )
        results.append(res)

    md_parts = [
        f"# AI Run Output — {sections['_title']}",
        f"- **Template:** `{tpl_path.relative_to(ROOT).as_posix()}`",
        f"- **Models:** {', '.join(f'`{m}`' for m in models)}",
        "",
    ]
    for res in results:
        md_parts.extend([
            f"## Model: `{res['model']}`",
            f"- Prompt tokens: {res['prompt_eval_count']} ({res['prompt_eval_tok_s']} tok/s) | "
            f"Gen tokens: {res['eval_count']} ({res['eval_tok_s']} tok/s) | "
            f"Load: {res['load_s']}s | Total: {res['total_s']}s",
            "",
            res["response"],
            "",
        ])

    md_output = "\n".join(md_parts)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md_output, encoding="utf-8")
        print(f"OK wrote {out_p}")
    else:
        print(md_output)

    if args.json_out:
        jp = Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(
            json.dumps(
                {
                    "template": str(tpl_path.relative_to(ROOT)),
                    "system_prompt": system_prompt,
                    "prompt": rendered_prompt,
                    "results": results,
                },
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        print(f"OK wrote {jp}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
