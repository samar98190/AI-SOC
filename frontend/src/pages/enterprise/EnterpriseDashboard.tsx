import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Cpu, GitMerge, Play, SearchCode, Zap } from 'lucide-react';
import { api } from '../../services/api';
import { useTheme } from '../../theme/ThemeContext';
import { RiskReactor3D, ReactorVector } from '../../components/visuals/RiskReactor3D';
import { RealTelemetryStreamChart, TelemetryPoint, TimelineItem } from '../../components/charts/RealTelemetryStreamChart';
import { ThreatRadarSweep } from '../../components/charts/ThreatRadarSweep';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Loading } from '../../components/common/Loading';

interface LiveTelemetryPayload {
  mode: string;
  snapshot: TelemetryPoint;
  counts: {
    alerts_total: number;
    open_alerts: number;
    high_critical_alerts: number;
    incidents_total: number;
    critical_incidents: number;
    devices_total: number;
    at_risk_devices: number;
    scans_total: number;
  };
  engines: Record<string, { calls: number; last_ms: number; avg_ms: number }>;
  series: TelemetryPoint[];
  recent_alerts: Array<{
    id: number;
    title: string;
    severity: string;
    category: string;
    risk_score_100: number;
    source_ip?: string;
    username?: string;
    status: string;
    mitre_attck?: Record<string, string>;
    created_at: string;
  }>;
  recent_incidents: Array<{
    id: number;
    incident_code: string;
    title: string;
    severity: string;
    risk_score_100: number;
    status: string;
    source_ips: string[];
    timeline: TimelineItem[];
  }>;
  recent_scans: Array<{
    id: number;
    scan_type: string;
    target: string;
    classification: string;
    risk_score_100: number;
  }>;
}

export const EnterpriseDashboard: React.FC = () => {
  const [data, setData] = useState<LiveTelemetryPayload | null>(null);
  const [selectedVector, setSelectedVector] = useState<string>('alerts');
  const [busyAction, setBusyAction] = useState<string>('');
  const { theme } = useTheme();

  const pollTelemetry = () => {
    api.get<LiveTelemetryPayload>('/api/telemetry/live').then(setData).catch(() => {});
  };

  useEffect(() => {
    pollTelemetry();
    const id = setInterval(pollTelemetry, 2500);
    return () => clearInterval(id);
  }, []);

  const triggerAttackSim = async () => {
    setBusyAction('attack');
    try {
      await api.post('/api/alerts/ingest', {
        source_type: 'linux_auth',
        source_ip: '185.220.101.45',
        destination_ip: '10.0.1.15',
        destination_port: 22,
        username: 'root',
        hostname: 'prod-auth-01',
        event_type: 'failed_login',
        failed_attempts: 37,
        distinct_ips_24h: 6,
        bytes_transferred: 185000,
        message: 'Live SOC test: 37 failed SSH logins from 185.220.101.45',
      });
      pollTelemetry();
    } finally {
      setBusyAction('');
    }
  };

  const triggerCorrelate = async () => {
    setBusyAction('correlate');
    try {
      await api.post('/api/incidents/correlate', {});
      pollTelemetry();
    } finally {
      setBusyAction('');
    }
  };

  if (!data) return <Loading label="Connecting to live SOC telemetry..." />;

  const { counts, engines, series, recent_alerts, recent_incidents, recent_scans, snapshot } = data;
  const overallRisk = Math.min(100, Math.round(snapshot.avg_risk || (counts.critical_incidents * 25 + counts.open_alerts * 6)));

  const vectors: ReactorVector[] = [
    {
      id: 'alerts',
      label: 'Active Alerts',
      count: counts.open_alerts,
      risk: Math.min(100, counts.high_critical_alerts * 18),
      subtitle: `${counts.high_critical_alerts} high/critical`,
    },
    {
      id: 'incidents',
      label: 'Incidents',
      count: counts.incidents_total,
      risk: Math.min(100, counts.critical_incidents * 35),
      subtitle: `${counts.critical_incidents} critical chains`,
    },
    {
      id: 'devices',
      label: 'Endpoints',
      count: counts.devices_total,
      risk: Math.min(100, counts.at_risk_devices * 40),
      subtitle: `${counts.at_risk_devices} at risk`,
    },
    {
      id: 'scans',
      label: 'URL / File Scans',
      count: counts.scans_total,
      risk: Math.round(snapshot.avg_risk),
      subtitle: 'Web & Extension feeds',
    },
  ];

  const radarSectors = [
    { label: 'Auth & SSH', load: Math.min(95, 25 + counts.high_critical_alerts * 10), status: (counts.high_critical_alerts > 1 ? 'ALERT' : 'SAFE') as 'ALERT' | 'WATCH' | 'SAFE' },
    { label: 'Incidents', load: Math.min(95, 20 + counts.critical_incidents * 30), status: (counts.critical_incidents > 0 ? 'ALERT' : 'SAFE') as 'ALERT' | 'WATCH' | 'SAFE' },
    { label: 'Endpoints', load: Math.min(95, 20 + counts.at_risk_devices * 35), status: (counts.at_risk_devices > 0 ? 'WATCH' : 'SAFE') as 'ALERT' | 'WATCH' | 'SAFE' },
    { label: 'Scanners', load: Math.min(95, 18 + counts.scans_total * 8), status: 'SAFE' as const },
  ];

  const latestTimeline = recent_incidents[0]?.timeline || [];
  const engineRows = [
    { key: 'anomaly', label: 'Log Anomaly AI' },
    { key: 'url', label: 'URL Detection' },
    { key: 'phishing', label: 'Phishing NLP' },
    { key: 'file', label: 'Static Malware' },
    { key: 'correlation', label: 'Graph Correlation' },
    { key: 'investigation', label: 'RAG Investigator' },
  ];

  return (
    <div className="space-y-5">
      {/* Slim Command Bar (replaces traditional boxy header) */}
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-3.5 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <span className="h-2.5 w-2.5 animate-ping rounded-full bg-emerald-400" />
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-bold text-white">Enterprise Mission Control</span>
              <span className="rounded-full bg-white/10 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                2.5s LIVE SYNC
              </span>
            </div>
            <div className="text-[11px] text-slate-400">
              {snapshot.requests_10s} req / 10s • {snapshot.avg_latency_ms} ms avg API latency
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="secondary" disabled={busyAction !== ''} onClick={triggerAttackSim}>
            <Play className="h-3.5 w-3.5" />
            <span>{busyAction === 'attack' ? 'Ingesting...' : 'Simulate Attack'}</span>
          </Button>
          <Button size="sm" variant="secondary" disabled={busyAction !== ''} onClick={triggerCorrelate}>
            <GitMerge className="h-3.5 w-3.5" />
            <span>{busyAction === 'correlate' ? 'Correlating...' : 'Correlate'}</span>
          </Button>
          <Link to="/enterprise/investigation">
            <Button size="sm">
              <SearchCode className="h-3.5 w-3.5" />
              <span>AI Investigation</span>
            </Button>
          </Link>
        </div>
      </div>

      {/* Main Spatial Bento Stage: 3D Reactor + Real-Time Telemetry Chart */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="xl:col-span-5">
          <RiskReactor3D
            score={overallRisk}
            statusLabel={overallRisk >= 70 ? 'Elevated Threat Posture' : 'Active SOC Monitoring'}
            vectors={vectors}
            selectedVectorId={selectedVector}
            onSelectVector={setSelectedVector}
          />
        </div>
        <div className="xl:col-span-7">
          <RealTelemetryStreamChart
            series={series}
            timeline={latestTimeline}
            incidentTitle={recent_incidents[0] ? `${recent_incidents[0].incident_code}: ${recent_incidents[0].title}` : undefined}
          />
        </div>
      </div>

      {/* Bottom Interactive Dock: Real Engine Telemetry + Radar + Vector Inspector */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="space-y-5 xl:col-span-5">
          <ThreatRadarSweep title="360° Live Vector Radar" sectors={radarSectors} />

          {/* Real Measured Backend Engine Telemetry */}
          <div className="soc-surface rounded-3xl border p-5 backdrop-blur-xl">
            <div className="mb-3 flex items-center justify-between">
              <span className="flex items-center gap-2 text-sm font-bold text-white">
                <Cpu className="soc-accent-text h-4 w-4" />
                Measured Engine Latency &amp; Calls
              </span>
              <span className="font-mono text-[10px] text-slate-400">REAL HTTP TIMING</span>
            </div>
            <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
              {engineRows.map((row) => {
                const st = engines[row.key] || { calls: 0, last_ms: 0, avg_ms: 0 };
                return (
                  <div key={row.key} className="rounded-xl border border-white/10 bg-black/40 p-2.5">
                    <div className="truncate text-[11px] font-semibold text-slate-200">{row.label}</div>
                    <div className="mt-1 flex items-baseline justify-between font-mono">
                      <span className="text-sm font-bold" style={{ color: theme.accentHex }}>
                        {st.last_ms}ms
                      </span>
                      <span className="text-[10px] text-slate-400">{st.calls} calls</span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Dynamic Focal Inspector controlled by the 3D Reactor buttons */}
        <div className="soc-surface flex flex-col rounded-3xl border p-5 backdrop-blur-xl xl:col-span-7">
          <div className="mb-4 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Zap className="soc-accent-text h-4 w-4" />
              <h3 className="text-base font-bold text-white">
                Live Inspector — {vectors.find((v) => v.id === selectedVector)?.label}
              </h3>
            </div>
            <Link to={`/enterprise/${selectedVector === 'scans' ? 'alerts' : selectedVector}`} className="soc-accent-text text-xs font-medium hover:underline">
              Open full view &rarr;
            </Link>
          </div>

          <div className="flex-1 space-y-2.5 overflow-y-auto">
            {selectedVector === 'incidents' ? (
              recent_incidents.map((inc) => (
                <Link
                  key={inc.id}
                  to={`/enterprise/investigation?incident=${inc.id}`}
                  className="flex items-center justify-between rounded-2xl border border-white/10 bg-black/40 p-3.5 transition hover:border-white/30"
                >
                  <div>
                    <div className="soc-accent-text font-mono text-xs">{inc.incident_code}</div>
                    <div className="text-sm font-semibold text-white">{inc.title}</div>
                    <div className="mt-0.5 text-[11px] text-slate-400">
                      Source IPs: {inc.source_ips.join(', ') || 'N/A'}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge label={inc.severity} />
                    <span className="font-mono text-xs text-slate-300">{inc.risk_score_100}</span>
                  </div>
                </Link>
              ))
            ) : selectedVector === 'scans' ? (
              recent_scans.map((s) => (
                <div key={s.id} className="flex items-center justify-between rounded-2xl border border-white/10 bg-black/40 p-3.5">
                  <div className="min-w-0 pr-3">
                    <div className="text-[11px] font-semibold uppercase text-slate-400">{s.scan_type}</div>
                    <div className="truncate font-mono text-xs text-white">{s.target}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge label={s.classification} />
                    <span className="font-mono text-xs text-slate-300">{s.risk_score_100}</span>
                  </div>
                </div>
              ))
            ) : (
              recent_alerts.map((a) => (
                <div key={a.id} className="flex items-center justify-between rounded-2xl border border-white/10 bg-black/40 p-3.5">
                  <div className="min-w-0 pr-3">
                    <div className="truncate text-sm font-semibold text-white">{a.title}</div>
                    <div className="mt-0.5 flex flex-wrap gap-3 text-[11px] text-slate-400">
                      <span>{a.category}</span>
                      {a.source_ip && <span className="font-mono">{a.source_ip}</span>}
                      {a.mitre_attck?.technique_id && <span>MITRE {a.mitre_attck.technique_id}</span>}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge label={a.severity} />
                    <span className="font-mono text-xs text-slate-300">{a.risk_score_100}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
