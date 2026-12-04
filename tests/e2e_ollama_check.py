#!/usr/bin/env python3
"""Live end-to-end check against the LOCAL Ollama (127.0.0.1:11434) — not part of the unit suites.

For one sample per track (Nmap, BloodHound, DIVA, HTTP) this drives the real API flow
(temporary SQLite DB, POST /api/engagements/{id}/analyze?stream=true) and prints every
Stage 1 finding (severity, title, file:line citations), the Stage 2 events (accepted /
rejected fields, guard notes) and latencies.

    python tests/e2e_ollama_check.py [--model qwen2.5:3b] [--max-ai 3]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["VAPT_STUDIO_SESSION_TOKEN"] = "e2e-token"

import requests  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app import db as store  # noqa: E402

HEADERS = {"Origin": "http://127.0.0.1:8000", "X-VAPT-Session": "e2e-token"}
TRACKS = [("Nmap", "lab-nmap"), ("BloodHound", "lab-bh"), ("DIVA (Android)", "lab-diva-source"), ("HTTP", "ps-06")]


def sse(text: str):
    for block in text.strip().split("\n\n"):
        event = data = None
        for line in block.splitlines():
            if line.startswith("event: "):
                event = line[7:]
            elif line.startswith("data: "):
                data = json.loads(line[6:])
        if event:
            yield event, data


def cite(f: dict) -> str:
    spans = []
    for e in f.get("evidence") or []:
        end = e.get("line_end")
        spans.append(f"{Path(str(e.get('file'))).name}:{e.get('line')}" + (f"-{end}" if end and end != e.get("line") else ""))
    return ", ".join(spans[:3])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen2.5:3b")
    ap.add_argument("--max-ai", type=int, default=3, help="findings enriched per track (highest severity first)")
    args = ap.parse_args()
    try:
        tags = requests.get("http://127.0.0.1:11434/api/tags", timeout=3).json()
    except requests.RequestException as exc:
        print(f"Local Ollama unreachable: {exc}")
        return 2
    if args.model not in {m["name"] for m in tags.get("models", [])}:
        print(f"Model {args.model} not pulled locally")
        return 2

    tmp = tempfile.mkdtemp(prefix="aegis-e2e-")
    store.configure(Path(tmp) / "e2e.db")
    client = TestClient(app, base_url="http://127.0.0.1:8000")
    eid = client.post("/api/engagements", json={"name": "E2E local Ollama", "client_or_lab": "DEPI lab"},
                      headers=HEADERS).json()["id"]
    totals = {"stage1_findings": 0, "accepted": 0, "rejected": 0, "failed": 0}
    try:
        for label, sample_id in TRACKS:
            t0 = time.perf_counter()
            r = client.post(f"/api/engagements/{eid}/analyze?stream=true&max_ai={args.max_ai}",
                            json={"sample_id": sample_id, "model": args.model}, headers=HEADERS)
            wall = time.perf_counter() - t0
            if r.status_code != 200:
                print(f"\n### {label}: HTTP {r.status_code} {r.text[:200]}")
                continue
            events = list(sse(r.text))
            stage1 = events[0][1]
            print(f"\n{'=' * 100}\n### {label}  [{stage1['artifact_type']}]  sample={sample_id}  "
                  f"Stage 1: {len(stage1['findings'])} findings in {stage1['stage1_ms']:.1f} ms")
            totals["stage1_findings"] += len(stage1["findings"])
            for f in stage1["findings"]:
                cvss = f" CVSS {f['cvss_score']}" if f.get("cvss_score") is not None else ""
                print(f"  {f['severity']:<8} {f['title'][:78]:<78} @ {cite(f)}  [{f['confidence']}{cvss}]")
            print("  --- Stage 2 (local model, guard-validated) ---")
            for name, data in events[1:]:
                if name == "result":
                    status = "ACCEPTED " + ",".join(data["accepted_fields"]) if data["accepted_fields"] else "REJECTED"
                    print(f"  [{status}] {data['finding']['title'][:60] if data.get('finding') else data['finding_id']}"
                          f"  {data['latency_ms'] / 1000:.1f}s (first token {data.get('first_token_s')}s, "
                          f"{data.get('eval_tok_s')} tok/s)")
                    for note in data["rejections"]:
                        print(f"      guard: {note[:150]}")
                    if data["accepted_fields"] and data.get("finding"):
                        print(f"      impact: {data['finding']['impact'][:230]}")
                        print(f"      remediation: {data['finding']['remediation'][:230]}")
                elif name == "error":
                    print(f"  [DEGRADED] {data['finding_id']}: {data['reason']} after {data['latency_ms'] / 1000:.1f}s")
                elif name == "done":
                    for k in ("accepted", "rejected", "failed"):
                        totals[k] += data[k]
                    print(f"  Stage 2 done: accepted={data['accepted']} rejected={data['rejected']} failed={data['failed']} "
                          f"skipped={data['skipped']}  model time {data['latency_ms'] / 1000:.1f}s  | total wall {wall:.1f}s")
        print(f"\n{'=' * 100}\nTOTAL: {json.dumps(totals)}")
        detail = client.get(f"/api/engagements/{eid}").json()
        print("Persisted:", detail["counts"]["findings"], "findings across", detail["counts"]["artifacts"], "artifacts;",
              sum(f["source_type"] == "AI-Enriched" for f in detail["findings"]), "AI-Enriched")
    finally:
        store.configure(None)
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
