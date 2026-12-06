"""Offline artifact routing, cited findings, and fail-closed model enrichment."""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any, Iterator

from ingest.burp_to_context import _burp_items, analyze_http
from ingest.enum_to_context import analyze_enum
from ingest.nmap_to_context import analyze_nmap
from ingest.bloodhound_to_context import analyze_bloodhound
from ingest.mobile_to_context import analyze_mobile
from ingest.active_to_context import ACTIVE_TYPES, analyze_active, detect_active_type
from ingest.ldap_to_context import analyze_ldapdump
from vapt_ai import ENRICH_SCHEMA, ENRICH_SYSTEM, OPENROUTER_DEMO_MODEL, call_openrouter, stream_ollama, synthesize_facts

SEVERITIES = {"Critical", "High", "Medium", "Low", "Info"}
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
TRACKS = {"nmap", "enum", "bloodhound", "mobile", "http", "ldap", *ACTIVE_TYPES}


def detect_type(raw: str, filename: str = "input.txt", requested: str = "auto") -> str:
    name = Path(filename).name.lower()
    text = raw.lstrip("\ufeff \r\n\t")
    if requested not in {"auto", *TRACKS, "raw"}:
        raise ValueError(f"Unsupported artifact type: {requested}")
    if requested != "auto":
        return "enum" if requested == "raw" else requested
    xml_body = text
    preamble = re.compile(r"^\s*(?:<\?(?:xml|xml-stylesheet)[^>]*\?>|<!DOCTYPE\s+\w+\s*>|<!--.*?-->)", re.I | re.S)
    while match := preamble.match(xml_body):
        xml_body = xml_body[match.end():]
    xml_body = xml_body.lstrip()
    if xml_body.startswith("<nmaprun"):
        return "nmap"
    if xml_body.startswith("<manifest"):
        return "mobile"
    if xml_body.startswith("<items"):
        return "http"
    active_type = detect_active_type(raw, filename)
    if active_type:
        return active_type
    if name.startswith("domain_") and name.endswith(".json"):
        return "ldap"
    if text.startswith("{") or text.startswith("["):
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON: {exc}") from exc
        if (isinstance(obj, dict) and ("nodes" in obj and "edges" in obj or
            "data" in obj and "meta" in obj or any(key.lower() in {"users", "groups", "computers", "domains"} for key in obj))):
            return "bloodhound"
        if isinstance(obj, list) and all(isinstance(x, dict) for x in obj) and obj and any("Properties" in x or "properties" in x for x in obj):
            return "bloodhound"
        raise ValueError("JSON artifact type is ambiguous; select a supported BloodHound export")
    if re.search(r"(?m)^Nmap scan report for |^PORT\s+STATE\s+SERVICE|^# Nmap \d", raw):
        return "nmap"
    if re.match(r"^(?:GET|POST|HEAD|PUT|PATCH|DELETE|OPTIONS)\s+\S+\s+HTTP/|^HTTP/\d", text) or name.endswith(".http"):
        return "http"
    if name == "androidmanifest.xml" or name.endswith((".java", ".kt")) or re.search(r"(?m)^\s*(?:package\s+[\w.]+;?|(?:public\s+)?class\s+\w+|import\s+android\.)", raw):
        return "mobile"
    if name.endswith(".xml"):
        raise ValueError("Unrecognized XML artifact; specify Nmap, Burp, or Android Manifest")
    if re.search(r"(?i)enum4linux|smb signing|anonymous share|ldap|kerberos|preauth|SPN", raw):
        return "enum"
    raise ValueError("Cannot identify artifact reliably. Provide a supported capture or choose its type explicitly.")


def extract(raw: str, filename: str, artifact_type: str = "auto", files: dict[str, str] | None = None) -> dict:
    """Stage 1: deterministic, offline, line-cited extraction (no model involved)."""
    started = time.perf_counter()
    track = detect_type(raw, filename, artifact_type)
    if track == "nmap":
        result = analyze_nmap(raw, filename)
    elif track == "bloodhound":
        result = analyze_bloodhound(raw, filename, files=files)
    elif track == "ldap":
        result = analyze_ldapdump(files or {Path(filename).name: raw}, filename)
    elif track == "mobile":
        result = analyze_mobile(files or {Path(filename).name: raw}, filename)
    elif track == "http":
        result = analyze_http(raw, filename)
    elif track in ACTIVE_TYPES:
        result = analyze_active(raw, filename, track)
    else:
        result = analyze_enum(raw, filename)
    result["artifact_type"] = track
    result.setdefault("warnings", [])
    result.setdefault("findings", [])
    result.setdefault("facts", {})
    sources = files or {filename: raw}
    lines: dict[str, list[str]] = {}

    def source_lines(name):
        # Split only files that findings actually cite (large decompiled trees).
        if name not in lines and name in sources:
            lines[name] = sources[name].splitlines()
        return lines.get(name)
    if track == "http" and (raw.lstrip().startswith("<items") or raw.lstrip().startswith("<?xml")):
        for request, response, item_name in _burp_items(raw, filename):
            lines[item_name + ":request"] = request.splitlines()
            lines[item_name + ":response"] = response.splitlines()
    for finding in result["findings"]:
        finding.setdefault("verification_status", "Deterministic")
        if track in ACTIVE_TYPES or finding.get("source_type") == "Active":
            finding["collection_type"] = "Active"
            finding["source_type"] = "Deterministic"
        finding.setdefault("collection_type", "Uploaded")
        finding.setdefault("source_type", "Deterministic")
        finding.setdefault("grounding_status", "Grounded")
        finding.setdefault("cwe_or_owasp", "Unmapped")
        finding.setdefault("confidence", "Firm")
        finding.setdefault("cvss_vector", None)
        finding.setdefault("cvss_score", None)
        finding.setdefault("asset", None)
        finding.setdefault("rule_id", track.upper() + "-" + re.sub(r"[^A-Z0-9]+", "-", finding.get("title", "").upper())[:24].strip("-"))
        finding.setdefault("impact", "Requires context-specific review.")
        finding.setdefault("remediation", "Review the cited source and apply the appropriate control.")
        finding["cwe_owasp"] = finding["cwe_or_owasp"]
        evidence = finding.get("evidence", [])
        first = evidence[0] if isinstance(evidence, list) and evidence and isinstance(evidence[0], dict) else {}
        finding["evidence_file"] = first.get("file")
        finding["evidence_line_start"] = first.get("line")
        finding["evidence_line_end"] = first.get("line_end") or first.get("line")
        finding["evidence_snippet"] = first.get("snippet")
        if not isinstance(evidence, list) or not evidence:
            finding["grounding_status"] = "Ungrounded"
        for ref in evidence if isinstance(evidence, list) else []:
            if not isinstance(ref, dict):
                finding["grounding_status"] = "Ungrounded"
                continue
            source = source_lines(ref.get("file"))
            lineno = ref.get("line")
            # Burp item citations target validated decoded message lines, not
            # unrelated line numbers in the XML carrier.
            if source is None or not isinstance(lineno, int) or lineno < 1 or lineno > len(source):
                finding["grounding_status"] = "Ungrounded"
                continue
            snippet = str(ref.get("snippet", ""))
            end = ref.get("line_end") if isinstance(ref.get("line_end"), int) else lineno
            block = "\n".join(l.rstrip() for l in source[lineno - 1:max(end, lineno)]) if end <= len(source) else ""
            if not snippet or end < lineno or end > len(source):
                finding["grounding_status"] = "Ungrounded"
            elif "[REDACTED" not in snippet and snippet.strip() not in block:
                finding["grounding_status"] = "Ungrounded"
        source_key = json.dumps(evidence, sort_keys=True, ensure_ascii=False)
        finding["id"] = hashlib.sha256((track + finding["title"] + source_key).encode()).hexdigest()[:16]
    result["findings"].sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), -(f.get("cvss_score") or 0)))
    result["stage1_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return result


def _facts_prompt(extracted: dict) -> dict:
    # No raw dump or secret-bearing snippets are passed to the LLM. Fact structure
    # and evidence references are bounded; the renderer itself uses Stage 1 facts.
    findings = []
    for item in extracted["findings"][:40]:
        if item["grounding_status"] != "Grounded":
            continue
        findings.append({"id": item["id"], "title": item["title"], "severity": item["severity"],
                         "cwe_or_owasp": item["cwe_or_owasp"],
                         "evidence": [{"file": e.get("file"), "line": e.get("line"),
                                       "snippet": str(e.get("snippet", ""))[:160]} for e in item["evidence"][:3]]})
    facts = extracted["facts"]
    if extracted["artifact_type"] == "nmap":
        structured = {"ports_table": [{k: p.get(k) for k in ("host", "port", "proto", "service", "product", "version", "method")}
                                      for p in facts.get("ports_table", [])[:100]]}
    elif extracted["artifact_type"] == "bloodhound":
        structured = {"paths_to_highvalue": facts.get("paths_to_highvalue", {})}
    elif extracted["artifact_type"] == "mobile":
        manifest = facts.get("manifest") or {}
        structured = {"manifest": {k: manifest.get(k) for k in ("package", "application_flags", "permissions")},
                      "code_files": facts.get("code_files", [])[:100]}
    elif extracted["artifact_type"] == "http":
        structured = {"transactions": facts.get("transactions", [])[:80]}
    else:
        structured = {"classification": facts.get("classification", "enumeration")}
    payload = {"track": extracted["artifact_type"], "extracted_facts": structured, "finding_candidates": findings,
               "counts": {"findings": len(findings), "warnings": len(extracted["warnings"])}}
    if len(json.dumps(payload, ensure_ascii=False)) > 18000:
        payload["extracted_facts"] = {"note": "Full facts retained in deterministic API response; model context bounded."}
        payload["finding_candidates"] = findings[:20]
    return payload


def external_preview(extracted: dict) -> dict:
    """Allowlisted outbound facts: no source text, snippets, hostnames or identities."""
    candidates = [f for f in extracted["findings"] if f["grounding_status"] == "Grounded"][:20]
    return {"track": extracted["artifact_type"],
            "finding_candidates": [{"id": f["id"], "category": f["cwe_or_owasp"],
                                    "severity": f["severity"]} for f in candidates],
            "counts": {"findings": len(extracted["findings"]),
                       "candidate_count": len(candidates)}}


KNOWN_CONFIG_FILES = {"network_security_config.xml", "androidmanifest.xml", "web.config", "php.ini", "nginx.conf",
                      "httpd.conf", ".htaccess", "smb.conf", "sshd_config", "my.cnf", "build.gradle",
                      "proguard-rules.pro", "settings.py", "application.properties", "krb5.conf", "gradle.properties"}
EXPLOIT_CLAIM = re.compile(
    r"(?i)\b(?:we|i|the (?:tester|assessor|analyst)s?)\s+(?:have\s+|has\s+)?(?:successfully\s+)?(?:exploited|compromised|"
    r"dumped|cracked|exfiltrated|gained)|\bwas\s+(?:successfully\s+)?(?:exploited|compromised|breached)\b|"
    r"\bhas been (?:exploited|compromised|breached)\b|\bconfirmed (?:exploitation|compromise)\b")
TAXONOMY = re.compile(r"CWE-\d{1,4}|A\d{2}:20(?:17|21|25)|MASVS-[A-Z]+(?:-\d+)?|API\d{1,2}:20(?:19|23)")
_SINGLE_WORD = re.compile(r"^\s*(?:critical|high|medium|low|info(?:rmational)?|none|n/?a|unknown)\.?\s*$", re.I)


def _observed_corpus(extracted: dict, finding: dict) -> str:
    """Everything Stage 1 observed for this artifact: the only vocabulary a model may cite."""
    try:
        facts = json.dumps(extracted.get("facts", {}), ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        facts = ""
    return (facts[:400000] + "\n" + json.dumps(finding, ensure_ascii=False, default=str)).lower()


def _ungrounded_references(text: str, corpus: str, finding: dict, extracted: dict) -> list[str]:
    """Concrete identifiers in model prose that Stage 1 never observed."""
    problems = []
    ports = {int(p["port"]) for p in extracted.get("facts", {}).get("ports_table", [])
             if str(p.get("port", "")).isdigit()}
    for m in re.finditer(r"(?i)\b(?:port\s*(\d{1,5})|(\d{1,5})/(?:tcp|udp)|:(\d{2,5})\b(?!:))", text):
        port = int(next(g for g in m.groups() if g))
        if 0 < port <= 65535 and port not in ports and f":{port}" not in corpus and f"port {port}" not in corpus \
                and f'"port": {port}' not in corpus:
            problems.append(f"port {port}")
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        if ip.lower() not in corpus:
            problems.append(f"host {ip}")
    for ref in re.findall(r"\b[\w.-]+@[\w-]+(?:\.[\w-]+)+\b", text):
        if ref.lower() not in corpus:
            problems.append(f"AD node/account {ref}")
    for ref in re.findall(r"\b[\w-]+(?:\.[\w-]+)*\.(?:local|lan|corp|internal|intra)\b", text, re.I):
        if ref.lower() not in corpus:
            problems.append(f"host {ref}")
    for ref in re.findall(r"\b[\w$-]+\.(?:java|kt|xml|php|py|js|jsp|aspx?|http|json|smali)\b", text, re.I):
        if ref.lower() not in corpus and ref.lower() not in KNOWN_CONFIG_FILES:
            problems.append(f"file {ref}")
    lines = {e.get("line") for e in finding.get("evidence", [])} | {e.get("line_end") for e in finding.get("evidence", [])}
    for m in re.finditer(r"(?i)\blines?\s+(\d+)(?:\s*[-–]\s*(\d+))?|سطر\s+(\d+)", text):
        for g in m.groups():
            if g and int(g) not in lines:
                problems.append(f"line {g}")
    for cve in re.findall(r"(?i)\bCVE-\d{4}-\d{4,7}\b", text):
        if cve.lower() not in corpus:
            problems.append(cve.upper())
    return problems


def validate_finding_enrichment(extracted: dict, finding: dict, proposal: Any) -> tuple[dict, list[str]]:
    """Strict grounding guard for Stage 2 output on ONE finding.

    Returns (accepted_fields, rejection_notes). A field is accepted only if it is
    substantive, makes no exploitation claim and cites no port/host/account/file/
    line/CVE absent from Stage 1. The deterministic CWE is never replaced: only
    OWASP / MASVS categories the model adds are appended to it.
    """
    notes: list[str] = []
    if isinstance(proposal, str):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", proposal.strip())
        try:
            proposal = json.loads(cleaned)
        except json.JSONDecodeError:
            return {}, ["Model returned invalid JSON; deterministic results retained."]
    if not isinstance(proposal, dict):
        return {}, ["Model output failed schema validation; deterministic results retained."]
    if proposal.get("evidence") is not None and proposal["evidence"] != finding["evidence"]:
        return {}, [f"Model changed evidence for {finding['id']}; discarded enrichment."]
    corpus = _observed_corpus(extracted, finding)
    accepted: dict = {}
    for key in ("impact", "remediation"):
        value = proposal.get(key)
        if value is None:
            continue
        if not isinstance(value, str):
            notes.append(f"{finding['id']}: {key} is not text; discarded.")
            continue
        value = value.strip()[:1200]
        # Fabricated identifiers are the most serious failure: report them first.
        missing = _ungrounded_references(value, corpus, finding, extracted)
        if missing:
            notes.append(f"Model mentioned an unobserved entity in {finding['id']} ({', '.join(missing[:4])}); "
                         f"discarded {key}.")
            continue
        if EXPLOIT_CLAIM.search(value):
            notes.append(f"{finding['id']}: {key} claims exploitation beyond the cited evidence; discarded.")
            continue
        if _SINGLE_WORD.match(value) or len(value) < 40:
            notes.append(f"{finding['id']}: {key} too short or not substantive; discarded.")
            continue
        accepted[key] = value
    mapping = proposal.get("cwe_owasp", proposal.get("cwe_or_owasp"))
    if isinstance(mapping, str) and mapping.strip():
        original = finding.get("cwe_or_owasp") or ""
        have = set(TAXONOMY.findall(original))
        extra = [t for t in dict.fromkeys(TAXONOMY.findall(mapping)) if t not in have and not t.startswith("CWE-")]
        new_cwes = [t for t in TAXONOMY.findall(mapping) if t.startswith("CWE-") and t not in have]
        if new_cwes and have:
            notes.append(f"{finding['id']}: model CWE {', '.join(new_cwes[:3])} differs from deterministic mapping; kept {original}.")
        if extra:
            accepted["cwe_or_owasp"] = (original + " / " if original and original != "Unmapped" else "") + " / ".join(extra)
        elif not have and new_cwes:
            accepted["cwe_or_owasp"] = " / ".join(dict.fromkeys(TAXONOMY.findall(mapping)))
    return accepted, notes


def apply_enrichment(finding: dict, accepted: dict) -> None:
    if not accepted:
        return
    for key, value in accepted.items():
        finding[key] = value
    finding["cwe_owasp"] = finding.get("cwe_or_owasp")
    finding["verification_status"] = "AI-Inferred"
    finding["source_type"] = "AI-Enriched"
    finding["ai_fields"] = sorted(set(finding.get("ai_fields", [])) | set(accepted))


def _validate_enrichment(extracted: dict, model_output: Any) -> tuple[str, list[str]]:
    notes = []
    if isinstance(model_output, str):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", model_output.strip())
        try:
            model_output = json.loads(cleaned)
        except json.JSONDecodeError:
            return "", ["Model returned invalid JSON; deterministic results retained."]
    if not isinstance(model_output, dict) or not isinstance(model_output.get("findings"), list):
        return "", ["Model output failed schema validation; deterministic results retained."]
    allowed = {f["id"]: f for f in extracted["findings"] if f["grounding_status"] == "Grounded"}
    seen = set()
    for proposed in model_output["findings"]:
        if not isinstance(proposed, dict) or proposed.get("id") not in allowed or proposed["id"] in seen:
            notes.append("Model proposed an unknown/duplicate finding; discarded.")
            continue
        seen.add(proposed["id"])
        accepted, field_notes = validate_finding_enrichment(extracted, allowed[proposed["id"]], proposed)
        notes.extend(field_notes)
        apply_enrichment(allowed[proposed["id"]], accepted)
    return "", notes


def _finding_prompt(extracted: dict, finding: dict) -> str:
    """Bounded single-finding context: redacted evidence only, no raw artifact."""
    facts = extracted.get("facts", {})
    context: dict = {}
    if extracted["artifact_type"] == "nmap":
        context["observed_ports"] = [f"{p.get('host')}:{p.get('port')}/{p.get('proto')} {p.get('service')} "
                                     f"{(p.get('product') or '')} {(p.get('version') or '')}".strip()
                                     for p in facts.get("ports_table", [])[:30]]
    elif extracted["artifact_type"] == "bloodhound":
        context["tier0"] = facts.get("tier0_nodes", [])[:20]
        if finding.get("attack_path"):
            context["attack_path"] = finding["attack_path"]
    elif extracted["artifact_type"] == "mobile":
        manifest = facts.get("manifest") or {}
        context["package"] = manifest.get("package")
        context["target_sdk"] = manifest.get("target_sdk")
    elif extracted["artifact_type"] == "http":
        context["hosts"] = facts.get("summary", {}).get("hosts", [])
    return json.dumps({
        "track": extracted["artifact_type"], "context": context,
        "finding": {"title": finding["title"], "severity": finding["severity"], "cvss": finding.get("cvss_vector"),
                    "confidence": finding.get("confidence"), "cwe_or_owasp": finding["cwe_or_owasp"],
                    "asset": finding.get("asset"), "deterministic_impact": finding.get("impact"),
                    "deterministic_remediation": finding.get("remediation"),
                    "evidence": [{"file": e.get("file"), "line": e.get("line"),
                                  "snippet": str(e.get("snippet", ""))[:220]} for e in finding["evidence"][:3]]},
    }, ensure_ascii=False)


def enrich_stream(extracted: dict, model: str = "qwen2.5:3b", max_findings: int = 12,
                  per_finding_deadline: float = 75.0, read_timeout: float = 45.0,
                  stream_fn=None) -> Iterator[dict]:
    """Stage 2: enrich grounded findings one at a time from the local model.

    Yields SSE-ready events: start / token / result / error / done. The Stage 1
    findings are mutated only through :func:`validate_finding_enrichment`; any
    failure (timeout, malformed JSON, rejected claims) leaves the deterministic
    text in place and is reported as an event, never raised.
    """
    stream_fn = stream_fn or stream_ollama
    grounded = [f for f in extracted["findings"] if f.get("grounding_status") == "Grounded"]
    queue = sorted(grounded, key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), -(f.get("cvss_score") or 0)))[:max_findings]
    started = time.perf_counter()
    stats = {"accepted": 0, "rejected": 0, "failed": 0, "skipped": max(0, len(grounded) - len(queue))}
    yield {"event": "stage2_start", "model": model, "total": len(queue), "skipped": stats["skipped"]}
    for index, finding in enumerate(queue, 1):
        t0 = time.perf_counter()
        yield {"event": "start", "finding_id": finding["id"], "index": index, "total": len(queue), "title": finding["title"]}
        try:
            final = None
            for chunk in stream_fn(model, _finding_prompt(extracted, finding), ENRICH_SYSTEM,
                                   response_format=ENRICH_SCHEMA, read_timeout=read_timeout,
                                   deadline_s=per_finding_deadline):
                if chunk.get("token"):
                    yield {"event": "token", "finding_id": finding["id"], "text": chunk["token"]}
                if chunk.get("done"):
                    final = chunk
            if final is None:
                raise ValueError("no completion")
            accepted, notes = validate_finding_enrichment(extracted, finding, final.get("response", ""))
            apply_enrichment(finding, accepted)
            stats["accepted" if accepted else "rejected"] += 1
            yield {"event": "result", "finding_id": finding["id"], "accepted_fields": sorted(accepted),
                   "rejections": notes, "finding": finding,
                   "latency_ms": round((time.perf_counter() - t0) * 1000), "eval_tok_s": final.get("eval_tok_s"),
                   "first_token_s": final.get("first_token_s")}
        except Exception as exc:  # degrade gracefully: deterministic text stays
            stats["failed"] += 1
            reason = str(exc) if isinstance(exc, (TimeoutError, ValueError)) else type(exc).__name__
            yield {"event": "error", "finding_id": finding["id"], "reason": reason[:200],
                   "latency_ms": round((time.perf_counter() - t0) * 1000)}
            if isinstance(exc, (ConnectionError, OSError)) and not isinstance(exc, TimeoutError):
                yield {"event": "done", **stats, "aborted": "local model unreachable",
                       "latency_ms": round((time.perf_counter() - started) * 1000)}
                return
    yield {"event": "done", **stats, "latency_ms": round((time.perf_counter() - started) * 1000)}


def analyze(raw: str, filename: str, artifact_type: str = "auto", model: str = "qwen2.5:3b",
            files: dict[str, str] | None = None, provider: str = "ollama",
            cloud_consent: bool = False) -> dict:
    extracted = extract(raw, filename, artifact_type, files)
    grounded = [f for f in extracted["findings"] if f["grounding_status"] == "Grounded"]
    summary = (f"Local {extracted['artifact_type']} review identified {len(grounded)} cited observations "
               f"and {len(extracted['warnings'])} coverage notes. Findings are evidence triage and still require analyst validation.")
    telemetry: dict = {}
    provider_status = "deterministic-only"
    if provider not in {"ollama", "openrouter", "none"}:
        raise ValueError("Unsupported inference provider")
    if provider == "openrouter" and not cloud_consent:
        extracted["warnings"].append("External inference not authorized for this run; deterministic results retained.")
    elif provider != "none":
        model_facts = external_preview(extracted) if provider == "openrouter" else _facts_prompt(extracted)
        if len(model_facts["finding_candidates"]) < len(grounded):
            extracted["warnings"].append("Model enrichment covers only a bounded subset of findings; all deterministic findings remain in the result.")
        try:
            response = (call_openrouter(OPENROUTER_DEMO_MODEL, model_facts) if provider == "openrouter"
                        else synthesize_facts(model, model_facts))
            telemetry = {k: v for k, v in response.items() if k != "response"}
            _, model_notes = _validate_enrichment(extracted, response.get("response", ""))
            extracted["warnings"].extend(model_notes)
            provider_status = "complete" if not model_notes else "rejected-claims"
        except Exception as exc:
            reason = ("API key missing" if provider == "openrouter" and "key is not configured" in str(exc)
                      else str(exc) if provider == "openrouter" and str(exc).startswith("OpenRouter rate limit")
                      else type(exc).__name__)
            extracted["warnings"].append(f"{provider.title()} synthesis unavailable ({reason}); deterministic analysis retained.")
            provider_status = "unavailable"
    markdown = "\n".join([f"# {extracted['artifact_type'].title()} evidence assessment", "", summary, ""] + [
        f"## {f['title']} ({f['severity']})\nEvidence: " + ", ".join(
            f"{e.get('file')}:{e.get('line')}" for e in f["evidence"]) + f"\n\n{f['impact']}\n\nRemediation: {f['remediation']}\n"
        for f in grounded])
    return {"summary": summary, "extracted_facts": extracted["facts"], "findings": extracted["findings"],
            "warnings": extracted["warnings"], "artifact_type": extracted["artifact_type"], "markdown": markdown,
            "output": markdown, "model": OPENROUTER_DEMO_MODEL if provider == "openrouter" else model,
            "provider": provider, "provider_status": provider_status, "telemetry": telemetry}
