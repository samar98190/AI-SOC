"""Standalone Laptop Background Watchdog Agent for AI-SOC.

Runs continuously on your Windows/Linux laptop, monitors running processes, active TCP connections,
and Downloads folder, and streams telemetry to AI-SOC (local or live Render) for instant warnings.

Usage:
  python scripts/laptop_agent.py --server https://ai-soc-platform-0w25.onrender.com --email alex.user@personal.local
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import platform
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.services.watchdog_service import WatchdogEngine


def _post_json(url: str, payload: dict, token: str | None = None) -> dict:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="AI-SOC Continuous Laptop Background Watchdog Agent")
    parser.add_argument("--server", default="http://127.0.0.1:8000", help="AI-SOC server base URL")
    parser.add_argument("--email", default="alex.user@personal.local", help="Account email")
    parser.add_argument("--password", default="", help="Account password (prompts if omitted)")
    parser.add_argument("--interval", type=int, default=15, help="Scan interval in seconds (min 5)")
    args = parser.parse_args()

    base = args.server.rstrip("/")
    password = args.password or getpass.getpass(f"Password for {args.email}: ")

    print(f"[AI-SOC Agent] Authenticating to {base} as {args.email}...")
    auth = _post_json(f"{base}/api/auth/login", {"email": args.email, "password": password})
    token = auth["access_token"]
    print(f"[AI-SOC Agent] Connected! Continuous monitoring active on {platform.node()} every {max(5, args.interval)}s.")

    sampler = WatchdogEngine()
    interval = max(5, args.interval)

    while True:
        try:
            procs = sampler._sample_os_processes()
            conns = sampler._sample_os_connections()
            files = sampler._scan_downloads_folder()
            resp = _post_json(
                f"{base}/api/watchdog/heartbeat",
                {
                    "hostname": platform.node() or "laptop-agent",
                    "processes": procs[:250],
                    "connections": conns[:250],
                    "files": files[:30],
                },
                token=token,
            )
            warnings = resp.get("sweep_result", {}).get("new_warnings", [])
            snap = resp.get("snapshot", {})
            ts = time.strftime("%H:%M:%S")
            print(
                f"[{ts}] Sweep OK — Processes: {snap.get('processes_checked', 0)}, "
                f"Connections: {snap.get('connections_checked', 0)}, "
                f"Files: {snap.get('files_checked', 0)}"
            )
            for w in warnings:
                print(f"  [!] WARNING [{w['severity']}] {w['kind']}: {w['target']} -> {w['reason']}")
        except urllib.error.HTTPError as exc:
            print(f"[AI-SOC Agent] HTTP {exc.code}: {exc.reason}")
            if exc.code == 401:
                auth = _post_json(f"{base}/api/auth/login", {"email": args.email, "password": password})
                token = auth["access_token"]
        except KeyboardInterrupt:
            print("\n[AI-SOC Agent] Stopped.")
            break
        except Exception as exc:
            print(f"[AI-SOC Agent] Error: {exc}")
        time.sleep(interval)


if __name__ == "__main__":
    main()
