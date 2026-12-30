import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Bell,
  Cpu,
  FolderSearch,
  Globe,
  Pause,
  Play,
  RefreshCw,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import { api } from '../../services/api';
import { useAuth } from '../../auth/AuthContext';
import { Alert } from '../../components/UI/Alert';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';

interface WatchdogWarning {
  id: string;
  alert_id: number;
  kind: string;
  target: string;
  severity: string;
  risk_score_100: number;
  reason: string;
  hostname: string;
  timestamp: string;
}

interface WatchdogStatus {
  enabled: boolean;
  interval_seconds: number;
  scan_count: number;
  last_scan_at: string | null;
  host_os: string;
  hostname: string;
  warnings_count: number;
  recent_warnings: WatchdogWarning[];
  snapshot: {
    processes_checked: number;
    connections_checked: number;
    files_checked: number;
    sample_processes: string[];
    sample_remote_ips: Array<{ ip: string; port: number; reputation: string }>;
    scanned_files: Array<{ filename: string; classification: string; risk_score_100: number }>;
  };
}

export const WatchdogMonitor: React.FC = () => {
  const { user } = useAuth();
  const [status, setStatus] = useState<WatchdogStatus | null>(null);
  const [scanning, setScanning] = useState(false);
  const [banner, setBanner] = useState('');
  const [notifPerm, setNotifPerm] = useState<string>(
    typeof Notification !== 'undefined' ? Notification.permission : 'unsupported',
  );

  const loadStatus = () => {
    api.get<WatchdogStatus>('/api/watchdog/status').then(setStatus).catch(() => {});
  };

  useEffect(() => {
    loadStatus();
    const timer = setInterval(loadStatus, 5000);
    return () => clearInterval(timer);
  }, []);

  const toggleWatchdog = async () => {
    if (!status) return;
    const res = await api.post<WatchdogStatus>('/api/watchdog/config', {
      enabled: !status.enabled,
      interval_seconds: status.interval_seconds,
    });
    setStatus(res);
  };

  const changeInterval = async (seconds: number) => {
    if (!status) return;
    const res = await api.post<WatchdogStatus>('/api/watchdog/config', {
      enabled: status.enabled,
      interval_seconds: seconds,
    });
    setStatus(res);
  };

  const triggerScanNow = async () => {
    setScanning(true);
    setBanner('');
    try {
      const res = await api.post<WatchdogStatus & { sweep_result?: { new_warnings?: WatchdogWarning[] } }>(
        '/api/watchdog/scan-now',
        {},
      );
      setStatus(res);
      const count = res.sweep_result?.new_warnings?.length ?? 0;
      setBanner(
        count > 0
          ? `Warning: ${count} suspicious item(s) detected and logged to alerts!`
          : 'Background sweep complete — no new suspicious activity detected.',
      );
    } finally {
      setScanning(false);
    }
  };

  const simulateThreat = async () => {
    setScanning(true);
    setBanner('');
    try {
      const res = await api.post<WatchdogStatus>('/api/watchdog/simulate-threat', {});
      setStatus(res);
      setBanner('Simulated suspicious process (ncat.exe) + C2 IP (185.220.101.45) — instant warning triggered!');
    } finally {
      setScanning(false);
    }
  };

  const enableDesktopAlerts = async () => {
    if (typeof Notification === 'undefined') return;
    const perm = await Notification.requestPermission();
    setNotifPerm(perm);
    if (perm === 'granted') {
      new Notification('AI-SOC Watchdog Active', {
        body: 'Desktop warnings enabled — you will be alerted immediately on suspicious activity.',
      });
    }
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <Activity className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-bold text-white">Continuous Background Watchdog</h1>
              <span
                className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${
                  status?.enabled
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                    : 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                }`}
              >
                <span className={`h-2 w-2 rounded-full ${status?.enabled ? 'animate-pulse bg-emerald-400' : 'bg-amber-400'}`} />
                {status?.enabled ? `AUTO-SCANNING (${status.interval_seconds}s)` : 'PAUSED'}
              </span>
            </div>
            <p className="mt-0.5 text-xs text-slate-400">
              Host: <span className="font-mono text-slate-200">{status?.hostname || '...'}</span> ({status?.host_os || '...'}) •
              Sweeps run: <span className="font-mono text-white">{status?.scan_count ?? 0}</span>
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={status?.interval_seconds ?? 15}
            onChange={(e) => changeInterval(Number(e.target.value))}
            className="rounded-xl border border-white/15 bg-black/50 px-2.5 py-2 text-xs text-white"
          >
            <option value={5}>Every 5s</option>
            <option value={15}>Every 15s</option>
            <option value={30}>Every 30s</option>
            <option value={60}>Every 60s</option>
          </select>

          <Button size="sm" variant="secondary" onClick={toggleWatchdog}>
            {status?.enabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            <span>{status?.enabled ? 'Pause' : 'Resume'}</span>
          </Button>

          <Button size="sm" disabled={scanning} onClick={triggerScanNow}>
            <RefreshCw className={`h-3.5 w-3.5 ${scanning ? 'animate-spin' : ''}`} />
            <span>Scan Now</span>
          </Button>

          <Button size="sm" variant="secondary" disabled={scanning} onClick={simulateThreat}>
            <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
            <span>Test Warning</span>
          </Button>

          {notifPerm !== 'granted' && notifPerm !== 'unsupported' && (
            <Button size="sm" variant="secondary" onClick={enableDesktopAlerts}>
              <Bell className="h-3.5 w-3.5 text-cyan-300" />
              <span>Enable Desktop Popups</span>
            </Button>
          )}
        </div>
      </div>

      {banner && <Alert variant={banner.startsWith('Warning') || banner.startsWith('Simulated') ? 'warning' : 'success'} message={banner} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card title="Running Processes" subtitle="Live OS process table">
          <div className="flex items-center justify-between">
            <span className="soc-accent-text text-3xl font-extrabold">{status?.snapshot.processes_checked ?? 0}</span>
            <Cpu className="h-6 w-6 text-slate-500" />
          </div>
        </Card>
        <Card title="Network Sockets" subtitle="Active TCP endpoints + TI">
          <div className="flex items-center justify-between">
            <span className="text-3xl font-extrabold text-cyan-300">{status?.snapshot.connections_checked ?? 0}</span>
            <Globe className="h-6 w-6 text-slate-500" />
          </div>
        </Card>
        <Card title="Downloads Scanned" subtitle="Static YARA + entropy check">
          <div className="flex items-center justify-between">
            <span className="text-3xl font-extrabold text-emerald-300">{status?.snapshot.files_checked ?? 0}</span>
            <FolderSearch className="h-6 w-6 text-slate-500" />
          </div>
        </Card>
        <Card title="Active Warnings" subtitle="Instant suspicious detections">
          <div className="flex items-center justify-between">
            <span className="text-3xl font-extrabold text-rose-300">{status?.warnings_count ?? 0}</span>
            <ShieldAlert className="h-6 w-6 text-rose-400" />
          </div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-6">
          <Card title="Instant Watchdog Warnings" subtitle="Automatically triggered whenever suspicious processes, IPs, ports, or files appear">
            <div className="max-h-80 space-y-2.5 overflow-y-auto pr-1">
              {(status?.recent_warnings || []).length === 0 ? (
                <p className="text-xs text-slate-400">
                  No suspicious background activity caught yet. Keep Auto Watchdog active or click <strong>Test Warning</strong> to test instant alerts.
                </p>
              ) : (
                status?.recent_warnings.map((w) => (
                  <div
                    key={w.id}
                    className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-white">
                        [{w.kind}] {w.target}
                      </span>
                      <Badge label={w.severity} />
                    </div>
                    <p className="mt-1 text-slate-200">{w.reason}</p>
                    <div className="mt-1 text-[10px] text-slate-400">
                      Host: {w.hostname} • Risk {w.risk_score_100}/100 • Alert #{w.alert_id}
                    </div>
                  </div>
                ))
              )}
            </div>
          </Card>
        </div>

        <div className="space-y-4 lg:col-span-6">
          <Card title="Live Remote Network Connections" subtitle="Checked against AI-SOC Threat Intelligence cache">
            <div className="max-h-48 space-y-1.5 overflow-y-auto pr-1 text-xs">
              {(status?.snapshot.sample_remote_ips || []).length === 0 ? (
                <p className="text-slate-400">No outbound remote IPs observed in latest sweep.</p>
              ) : (
                status?.snapshot.sample_remote_ips.map((conn) => (
                  <div
                    key={`${conn.ip}:${conn.port}`}
                    className="flex items-center justify-between rounded-lg border border-white/10 bg-black/35 px-3 py-1.5"
                  >
                    <span className="font-mono text-slate-200">
                      {conn.ip}:{conn.port}
                    </span>
                    <Badge label={conn.reputation === 'malicious' ? 'CRITICAL' : 'SAFE'} />
                  </div>
                ))
              )}
            </div>
          </Card>

          <Card title="Laptop Agent for Cloud Render Sync" subtitle="Run locally to stream your Windows laptop telemetry even to Render cloud">
            <div className="flex items-start gap-2 rounded-xl border border-white/10 bg-black/45 p-3 font-mono text-[11px] text-cyan-300">
              <Terminal className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
              <span className="break-all">
                python scripts/laptop_agent.py --server https://ai-soc-platform-0w25.onrender.com --email {user?.email || 'alex.user@personal.local'}
              </span>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
};
