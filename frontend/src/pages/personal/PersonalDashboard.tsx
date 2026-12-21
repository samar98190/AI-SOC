import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { FileSearch, Link2, ShieldCheck, Zap } from 'lucide-react';
import { api } from '../../services/api';
import { useTheme } from '../../theme/ThemeContext';
import { RiskReactor3D, ReactorVector } from '../../components/visuals/RiskReactor3D';
import { RealTelemetryStreamChart, TelemetryPoint } from '../../components/charts/RealTelemetryStreamChart';
import { ThreatRadarSweep } from '../../components/charts/ThreatRadarSweep';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Loading } from '../../components/common/Loading';

interface PersonalTelemetryPayload {
  snapshot: TelemetryPoint;
  counts: {
    alerts_total: number;
    open_alerts: number;
    scans_total: number;
    url_risky: number;
    phishing_risky: number;
    file_risky: number;
  };
  engines: Record<string, { calls: number; last_ms: number; avg_ms: number }>;
  series: TelemetryPoint[];
  recent_alerts: Array<{
    id: number;
    title: string;
    severity: string;
    category: string;
    risk_score_100: number;
    created_at: string;
  }>;
  recent_scans: Array<{
    id: number;
    scan_type: string;
    target: string;
    classification: string;
    risk_score_100: number;
    created_at: string;
  }>;
}

export const PersonalDashboard: React.FC = () => {
  const [data, setData] = useState<PersonalTelemetryPayload | null>(null);
  const [selectedVector, setSelectedVector] = useState<string>('scans');
  const [quickUrl, setQuickUrl] = useState('http://secure-login-example.xyz/verify/account');
  const [scanning, setScanning] = useState(false);
  const { theme } = useTheme();

  const pollTelemetry = () => {
    api.get<PersonalTelemetryPayload>('/api/telemetry/live').then(setData).catch(() => {});
  };

  useEffect(() => {
    pollTelemetry();
    const id = setInterval(pollTelemetry, 2500);
    return () => clearInterval(id);
  }, []);

  const runQuickUrlCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!quickUrl.trim()) return;
    setScanning(true);
    try {
      await api.post('/api/scanners/url', { url: quickUrl.trim() });
      pollTelemetry();
    } finally {
      setScanning(false);
    }
  };

  if (!data) return <Loading label="Loading Personal Shield telemetry..." />;

  const { counts, series, recent_scans, recent_alerts, snapshot } = data;
  const overallRisk = Math.min(100, Math.round(snapshot.avg_risk));

  const vectors: ReactorVector[] = [
    { id: 'scans', label: 'All Scans', count: counts.scans_total, risk: overallRisk, subtitle: 'Live protection history' },
    { id: 'url', label: 'Suspicious URLs', count: counts.url_risky, risk: Math.min(100, counts.url_risky * 35), subtitle: 'Website guard' },
    { id: 'phishing', label: 'Phishing Emails', count: counts.phishing_risky, risk: Math.min(100, counts.phishing_risky * 40), subtitle: 'Gmail & NLP check' },
    { id: 'alerts', label: 'Account Alerts', count: counts.open_alerts, risk: Math.min(100, counts.open_alerts * 30), subtitle: 'Active warnings' },
  ];

  const radarSectors = [
    { label: 'Websites', load: Math.min(95, 22 + counts.url_risky * 25), status: (counts.url_risky > 0 ? 'WATCH' : 'SAFE') as 'ALERT' | 'WATCH' | 'SAFE' },
    { label: 'Gmail', load: Math.min(95, 20 + counts.phishing_risky * 28), status: (counts.phishing_risky > 0 ? 'ALERT' : 'SAFE') as 'ALERT' | 'WATCH' | 'SAFE' },
    { label: 'Files', load: Math.min(95, 18 + counts.file_risky * 30), status: (counts.file_risky > 0 ? 'ALERT' : 'SAFE') as 'ALERT' | 'WATCH' | 'SAFE' },
    { label: 'Account', load: Math.min(95, 15 + counts.open_alerts * 25), status: (counts.open_alerts > 0 ? 'WATCH' : 'SAFE') as 'ALERT' | 'WATCH' | 'SAFE' },
  ];

  const filteredScans =
    selectedVector === 'url' || selectedVector === 'phishing'
      ? recent_scans.filter((s) => s.scan_type === selectedVector)
      : recent_scans;

  return (
    <div className="space-y-5">
      {/* Inline Quick-Scan Action Bar */}
      <div className="soc-surface flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-5 py-3.5 backdrop-blur-xl">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="soc-accent-text h-5 w-5" />
          <div>
            <div className="text-sm font-bold text-white">Personal Shield • Live Guard</div>
            <div className="text-[11px] text-slate-400">
              {counts.scans_total} scans • {snapshot.avg_latency_ms} ms AI response
            </div>
          </div>
        </div>

        <form onSubmit={runQuickUrlCheck} className="flex flex-1 flex-wrap items-center justify-end gap-2 sm:max-w-lg">
          <input
            value={quickUrl}
            onChange={(e) => setQuickUrl(e.target.value)}
            placeholder="Instant check any URL..."
            className="min-w-[200px] flex-1 rounded-xl border border-white/15 bg-black/45 px-3 py-1.5 text-xs text-white focus:border-white/40 focus:outline-none"
          />
          <Button size="sm" type="submit" disabled={scanning}>
            <Link2 className="h-3.5 w-3.5" />
            <span>{scanning ? 'Scanning...' : 'Instant Scan'}</span>
          </Button>
          <Link to="/personal/file-scanner">
            <Button size="sm" variant="secondary" type="button">
              <FileSearch className="h-3.5 w-3.5" />
              <span>File Scan</span>
            </Button>
          </Link>
        </form>
      </div>

      {/* Main Spatial Bento Stage */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="xl:col-span-5">
          <RiskReactor3D
            score={overallRisk}
            statusLabel={counts.open_alerts === 0 ? 'Personal Guard Protected' : 'Attention Recommended'}
            vectors={vectors}
            selectedVectorId={selectedVector}
            onSelectVector={setSelectedVector}
          />
        </div>
        <div className="xl:col-span-7">
          <RealTelemetryStreamChart
            series={series}
            timeline={recent_scans.map((s, i) => ({
              step: i + 1,
              stage: `${s.scan_type.toUpperCase()} — ${s.classification}`,
              description: `${s.target} (Risk ${s.risk_score_100}/100)`,
              timestamp: s.created_at,
            }))}
            incidentTitle="Recent Personal Scan Activity"
          />
        </div>
      </div>

      {/* Bottom Split: Radar + Live Vector Feed */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="xl:col-span-5">
          <ThreatRadarSweep title="360° Personal Threat Radar" sectors={radarSectors} />
        </div>
        <div className="soc-surface rounded-3xl border p-5 backdrop-blur-xl xl:col-span-7">
          <div className="mb-3 flex items-center justify-between">
            <span className="flex items-center gap-2 text-sm font-bold text-white">
              <Zap className="soc-accent-text h-4 w-4" />
              Live Activity — {vectors.find((v) => v.id === selectedVector)?.label}
            </span>
            <Link to="/personal/history" className="soc-accent-text text-xs font-medium hover:underline">
              Full history &rarr;
            </Link>
          </div>
          <div className="space-y-2.5">
            {selectedVector === 'alerts' ? (
              recent_alerts.length === 0 ? (
                <p className="text-xs text-slate-400">No personal alerts right now.</p>
              ) : (
                recent_alerts.map((a) => (
                  <div key={a.id} className="flex items-center justify-between rounded-2xl border border-white/10 bg-black/40 p-3">
                    <div>
                      <div className="text-sm font-semibold text-white">{a.title}</div>
                      <div className="text-[11px] text-slate-400">{a.category}</div>
                    </div>
                    <Badge label={a.severity} />
                  </div>
                ))
              )
            ) : (
              filteredScans.map((s) => (
                <div key={s.id} className="flex items-center justify-between rounded-2xl border border-white/10 bg-black/40 p-3">
                  <div className="min-w-0 pr-3">
                    <div className="text-[10px] font-bold uppercase" style={{ color: theme.accentHex }}>
                      {s.scan_type}
                    </div>
                    <div className="truncate font-mono text-xs text-white">{s.target}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge label={s.classification} />
                    <span className="font-mono text-xs text-slate-300">{s.risk_score_100}</span>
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
