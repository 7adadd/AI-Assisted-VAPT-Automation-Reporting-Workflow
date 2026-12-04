#!/usr/bin/env python3
"""Launch the localhost-only AI-Assisted VAPT Automation Web GUI.

    python run_gui.py                      # normal workspace (lab/aegis_vapt.db)
    python run_gui.py --demo               # clean presentation workspace (demo-pack/demo-session.db, wiped each launch)
    python run_gui.py --db path/to.db      # any other engagement database
    python run_gui.py --port 8001          # different port
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEMO_DB = ROOT / "demo-pack" / "demo-session.db"


def main() -> int:
    parser = argparse.ArgumentParser(description="Launch the local VAPT workbench.")
    parser.add_argument("--mode", choices=("local", "openrouter-demo"), default="local")
    parser.add_argument("--port", type=int, help="listen port (default 8000, or 8002 for openrouter-demo)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--db", help="engagement SQLite database to use instead of lab/aegis_vapt.db")
    group.add_argument("--demo", action="store_true",
                       help="start from an empty presentation database (demo-pack/demo-session.db, reset on every launch)")
    args = parser.parse_args()
    port = args.port or (8002 if args.mode == "openrouter-demo" else 8000)
    if not 1024 <= port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    token = secrets.token_urlsafe(32)
    os.environ["VAPT_STUDIO_SESSION_TOKEN"] = token
    os.environ["VAPT_STUDIO_MODE"] = args.mode
    os.environ["VAPT_STUDIO_PORT"] = str(port)
    if args.demo:
        DEMO_DB.parent.mkdir(parents=True, exist_ok=True)
        for suffix in ("", "-wal", "-shm"):
            Path(str(DEMO_DB) + suffix).unlink(missing_ok=True)
        os.environ["VAPT_DB_PATH"] = str(DEMO_DB)
        os.environ["VAPT_STUDIO_DEMO"] = "1"
    elif args.db:
        os.environ["VAPT_DB_PATH"] = str(Path(args.db).resolve())
    print(f"Starting VAPT Studio ({args.mode}{', demo workspace' if args.demo else ''})")
    print(f"Dashboard URL: http://127.0.0.1:{port}")
    if os.environ.get("VAPT_DB_PATH"):
        print(f"Engagement database: {os.environ['VAPT_DB_PATH']}")
    if args.mode == "openrouter-demo":
        print("OpenRouter inference is external; each run requires a preview and confirmation.")
    print("Session token (required by local GUI): " + token)
    uvicorn.run("app.main:app", host="127.0.0.1", port=port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
