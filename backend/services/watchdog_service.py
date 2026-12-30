"""Continuous background endpoint watchdog scanning processes, network sockets, and Downloads."""

from __future__ import annotations

import asyncio
import csv
import io
import os
import platform
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from ai.malware_detection.file_analyzer import HIGH_RISK_EXTENSIONS, analyze_file_bytes
from backend.database.database import SessionLocal
from backend.database.models import Alert, User
from backend.services.alert_service import process_security_event
from backend.services.notification_service import create_notification
from threat_intelligence.ioc.ip_analyzer import analyze_ip

SUSPICIOUS_PROCESS_TOKENS = {
    "mimikatz": "Credential dumping tool detected",
    "xmrig": "Unauthorized cryptominer process detected",
    "minerd": "Unauthorized cryptominer process detected",
    "nc.exe": "Netcat reverse-shell utility running",
    "ncat": "Ncat network utility / potential reverse shell",
    "mshta": "MSHTA script host execution (LOLBin risk)",
    "certutil": "Certutil execution (potential payload download)",
    "bitsadmin": "BITSAdmin transfer utility active",
    "powershell_ise": "Interactive PowerShell scripting host",
}

SUSPICIOUS_PORTS = {4444, 1337, 31337, 5555, 6667, 9001}
IP_V4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\b")


class WatchdogEngine:
    """Thread-safe continuous background monitor state and scanning routines."""

    def __init__(self) -> None:
        self.enabled: bool = True
        self.interval_seconds: int = 15
        self.scan_count: int = 0
        self.last_scan_at: str | None = None
        self.host_os: str = f"{platform.system()} {platform.release()}"
        self.hostname: str = platform.node() or "local-host"
        self.recent_warnings: list[dict[str, Any]] = []
        self.last_snapshot: dict[str, Any] = {
            "processes_checked": 0,
            "connections_checked": 0,
            "files_checked": 0,
            "sample_processes": [],
            "sample_remote_ips": [],
            "scanned_files": [],
        }
        # Map alert_key -> last epoch timestamp to avoid spamming duplicate warnings every 15s
        self._cooldown: dict[str, float] = {}
        self._lock = asyncio.Lock()

    def _should_warn(self, key: str, cooldown_seconds: int = 300) -> bool:
        now = time.time()
        last = self._cooldown.get(key, 0.0)
        if now - last < cooldown_seconds:
            return False
        self._cooldown[key] = now
        return True

    def _sample_os_processes(self) -> list[dict[str, Any]]:
        """Collect running process names safely across Windows and Linux."""
        procs: list[dict[str, Any]] = []
        if os.name == "nt":
            try:
                out = subprocess.check_output(
                    ["tasklist", "/FO", "CSV", "/NH"],
                    text=True,
                    timeout=4,
                    stderr=subprocess.DEVNULL,
                )
                reader = csv.reader(io.StringIO(out))
                for row in reader:
                    if len(row) >= 2:
                        procs.append({"name": row[0].strip(), "pid": row[1].strip()})
            except Exception:
                pass
        else:
            proc_root = Path("/proc")
            if proc_root.exists():
                for entry in list(proc_root.iterdir())[:160]:
                    if not entry.name.isdigit():
                        continue
                    comm = entry / "comm"
                    try:
                        procs.append({"name": comm.read_text(encoding="utf-8").strip(), "pid": entry.name})
                    except Exception:
                        continue
        return procs

    def _sample_os_connections(self) -> list[dict[str, Any]]:
        """Inspect active TCP/UDP endpoints without DNS lookups."""
        conns: list[dict[str, Any]] = []
        if os.name == "nt":
            try:
                out = subprocess.check_output(
                    ["netstat", "-ano", "-p", "TCP"],
                    text=True,
                    timeout=4,
                    stderr=subprocess.DEVNULL,
                )
                for line in out.splitlines():
                    ips = IP_V4_RE.findall(line)
                    if len(ips) >= 2:
                        local_ip, local_port = ips[0]
                        remote_ip, remote_port = ips[1]
                        conns.append({
                            "local_ip": local_ip,
                            "local_port": int(local_port),
                            "remote_ip": remote_ip,
                            "remote_port": int(remote_port),
                        })
            except Exception:
                pass
        return conns

    def _scan_downloads_folder(self, max_files: int = 12) -> list[dict[str, Any]]:
        """Perform non-executing static malware checks on recent files in user Downloads."""
        downloads = Path.home() / "Downloads"
        if not downloads.exists() or not downloads.is_dir():
            return []

        scanned: list[dict[str, Any]] = []
        try:
            candidates = sorted(
                (p for p in downloads.iterdir() if p.is_file()),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )[:max_files]
        except Exception:
            return []

        for path in candidates:
            try:
                size = path.stat().st_size
                if size > 5 * 1024 * 1024:
                    scanned.append({"filename": path.name, "classification": "SKIPPED_LARGE", "risk_score_100": 0})
                    continue
                if path.suffix.lower() not in HIGH_RISK_EXTENSIONS and size > 1024 * 1024:
                    scanned.append({"filename": path.name, "classification": "CLEAN", "risk_score_100": 0})
                    continue
                res = analyze_file_bytes(path.name, path.read_bytes())
                scanned.append({
                    "filename": path.name,
                    "classification": res["classification"],
                    "risk_score_100": res["risk_score_100"],
                    "reasons": res["reasons"],
                })
            except Exception:
                continue
        return scanned

    def evaluate_telemetry(
        self,
        db: Session,
        *,
        processes: list[dict[str, Any]],
        connections: list[dict[str, Any]],
        files: list[dict[str, Any]],
        hostname: str | None = None,
        organization_id: int | None = None,
        user_id: int | None = None,
        force_warn: bool = False,
    ) -> dict[str, Any]:
        """Evaluate host telemetry for suspicious processes, malicious IPs, ports, and files."""
        new_warnings: list[dict[str, Any]] = []
        target_host = hostname or self.hostname

        # 1. Check suspicious processes
        for proc in processes:
            pname = str(proc.get("name", "")).strip()
            cmdline = str(proc.get("cmdline", "")).lower()
            plower = pname.lower()

            matched_reason = None
            for token, desc in SUSPICIOUS_PROCESS_TOKENS.items():
                if token in plower or token in cmdline:
                    matched_reason = desc
                    break
            if not matched_reason and ("-enc " in cmdline or "invoke-expression" in cmdline or "downloadstring" in cmdline):
                matched_reason = "Obfuscated PowerShell execution pattern detected"

            if matched_reason:
                key = f"proc:{target_host}:{plower}"
                if force_warn or self._should_warn(key):
                    alert = process_security_event(
                        db,
                        raw_event={
                            "source_type": "endpoint_watchdog",
                            "hostname": target_host,
                            "event_type": "suspicious_command",
                            "failed_attempts": 8,
                            "command": cmdline or pname,
                            "message": f"[Laptop Watchdog] {matched_reason}: {pname} (PID {proc.get('pid', '?')})",
                        },
                        organization_id=organization_id,
                        user_id=user_id,
                    )
                    w = {
                        "id": f"w-{alert.id}-{int(time.time())}",
                        "alert_id": alert.id,
                        "kind": "PROCESS",
                        "target": pname,
                        "severity": alert.severity,
                        "risk_score_100": alert.risk_score_100,
                        "reason": matched_reason,
                        "hostname": target_host,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                    new_warnings.append(w)

        # 2. Check remote network connections against Threat Intelligence & backdoor ports
        remote_ips_seen: list[dict[str, Any]] = []
        checked_ips: set[str] = set()
        for conn in connections:
            rip = str(conn.get("remote_ip", "")).strip()
            rport = int(conn.get("remote_port") or 0)
            lport = int(conn.get("local_port") or 0)

            if rip and rip not in {"0.0.0.0", "127.0.0.1", "::1"} and rip not in checked_ips:
                checked_ips.add(rip)
                ti = analyze_ip(rip)
                remote_ips_seen.append({
                    "ip": rip,
                    "port": rport,
                    "reputation": ti.get("reputation", "neutral"),
                })
                if ti.get("reputation") in {"malicious", "known_c2", "blacklisted"}:
                    key = f"net_ip:{target_host}:{rip}"
                    if force_warn or self._should_warn(key):
                        alert = process_security_event(
                            db,
                            raw_event={
                                "source_type": "endpoint_watchdog",
                                "hostname": target_host,
                                "source_ip": rip,
                                "destination_port": rport,
                                "event_type": "malicious_network_activity",
                                "failed_attempts": 10,
                                "message": f"[Laptop Watchdog] Outbound/active connection to threat-intel flagged IP {rip}:{rport} ({ti.get('threat_type', 'C2')})",
                            },
                            organization_id=organization_id,
                            user_id=user_id,
                        )
                        new_warnings.append({
                            "id": f"w-{alert.id}-{int(time.time())}",
                            "alert_id": alert.id,
                            "kind": "NETWORK_IP",
                            "target": f"{rip}:{rport}",
                            "severity": alert.severity,
                            "risk_score_100": alert.risk_score_100,
                            "reason": f"Threat Intel flagged {ti.get('reputation')} IP ({ti.get('threat_type', 'C2')})",
                            "hostname": target_host,
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                        })

            suspect_port = lport if lport in SUSPICIOUS_PORTS else (rport if rport in SUSPICIOUS_PORTS else 0)
            if suspect_port:
                key = f"port:{target_host}:{suspect_port}"
                if force_warn or self._should_warn(key):
                    alert = process_security_event(
                        db,
                        raw_event={
                            "source_type": "endpoint_watchdog",
                            "hostname": target_host,
                            "source_ip": rip or None,
                            "destination_port": suspect_port,
                            "event_type": "port_scan",
                            "failed_attempts": 6,
                            "message": f"[Laptop Watchdog] High-risk backdoor/reverse-shell port {suspect_port} active on {target_host}",
                        },
                        organization_id=organization_id,
                        user_id=user_id,
                    )
                    new_warnings.append({
                        "id": f"w-{alert.id}-{int(time.time())}",
                        "alert_id": alert.id,
                        "kind": "PORT",
                        "target": f"Port {suspect_port}",
                        "severity": alert.severity,
                        "risk_score_100": alert.risk_score_100,
                        "reason": f"Suspicious listener/backdoor port {suspect_port} detected",
                        "hostname": target_host,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })

        # 3. Check static file findings from Downloads
        for f in files:
            cls = str(f.get("classification", "CLEAN")).upper()
            if cls in {"MALICIOUS", "SUSPICIOUS"}:
                fname = str(f.get("filename", "unknown"))
                key = f"file:{target_host}:{fname}"
                if force_warn or self._should_warn(key):
                    alert = process_security_event(
                        db,
                        raw_event={
                            "source_type": "endpoint_watchdog",
                            "hostname": target_host,
                            "event_type": "suspicious_command",
                            "failed_attempts": 9 if cls == "MALICIOUS" else 5,
                            "message": f"[Laptop Watchdog] {cls} file detected in Downloads: {fname} ({'; '.join(f.get('reasons', [])[:2])})",
                        },
                        organization_id=organization_id,
                        user_id=user_id,
                    )
                    new_warnings.append({
                        "id": f"w-{alert.id}-{int(time.time())}",
                        "alert_id": alert.id,
                        "kind": "FILE",
                        "target": fname,
                        "severity": alert.severity,
                        "risk_score_100": alert.risk_score_100,
                        "reason": f"{cls} file in Downloads ({f.get('risk_score_100', 70)}/100)",
                        "hostname": target_host,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    })

        if new_warnings:
            for w in new_warnings:
                create_notification(
                    db,
                    title=f"Watchdog Warning [{w['kind']}]: {w['target']}",
                    message=w["reason"],
                    severity=w["severity"],
                    user_id=user_id,
                    organization_id=organization_id,
                )
            self.recent_warnings = (new_warnings + self.recent_warnings)[:30]

        self.scan_count += 1
        self.last_scan_at = datetime.now(timezone.utc).isoformat()
        self.last_snapshot = {
            "processes_checked": len(processes),
            "connections_checked": len(connections),
            "files_checked": len(files),
            "sample_processes": [p.get("name", "") for p in processes[:12]],
            "sample_remote_ips": remote_ips_seen[:10],
            "scanned_files": files[:10],
        }
        return {
            "scan_count": self.scan_count,
            "last_scan_at": self.last_scan_at,
            "new_warnings": new_warnings,
            "snapshot": self.last_snapshot,
        }

    async def run_host_sweep(
        self,
        db: Session | None = None,
        *,
        organization_id: int | None = None,
        user_id: int | None = None,
    ) -> dict[str, Any]:
        """Collect live OS processes, TCP connections, and Downloads and evaluate them."""
        async with self._lock:
            processes, connections, files = await asyncio.gather(
                asyncio.to_thread(self._sample_os_processes),
                asyncio.to_thread(self._sample_os_connections),
                asyncio.to_thread(self._scan_downloads_folder),
            )
            own_session = False
            if db is None:
                db = SessionLocal()
                own_session = True
            try:
                if organization_id is None and user_id is None:
                    admin = db.query(User).order_by(User.id.asc()).first()
                    if admin is not None:
                        user_id = admin.id
                        organization_id = admin.organization_id
                return self.evaluate_telemetry(
                    db,
                    processes=processes,
                    connections=connections,
                    files=files,
                    hostname=self.hostname,
                    organization_id=organization_id,
                    user_id=user_id,
                )
            finally:
                if own_session:
                    db.close()

    def status_payload(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "interval_seconds": self.interval_seconds,
            "scan_count": self.scan_count,
            "last_scan_at": self.last_scan_at,
            "host_os": self.host_os,
            "hostname": self.hostname,
            "warnings_count": len(self.recent_warnings),
            "recent_warnings": self.recent_warnings,
            "snapshot": self.last_snapshot,
        }


watchdog_engine = WatchdogEngine()


async def watchdog_background_loop() -> None:
    """Continuously scan the host in the background while the backend runs."""
    if os.getenv("PYTEST_CURRENT_TEST"):
        return
    # Allow server startup/seeding to complete first
    await asyncio.sleep(3)
    while True:
        try:
            if watchdog_engine.enabled:
                await watchdog_engine.run_host_sweep()
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        await asyncio.sleep(max(5, min(300, watchdog_engine.interval_seconds)))
