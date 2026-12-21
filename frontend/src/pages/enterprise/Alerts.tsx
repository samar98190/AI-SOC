import React, { useEffect, useState } from 'react';
import { AlertTriangle, Play, Search } from 'lucide-react';
import { api } from '../../services/api';
import { AlertCard, AlertItem } from '../../components/alerts/AlertCard';
import { AlertDetails } from '../../components/alerts/AlertDetails';
import { AlertChart } from '../../components/charts/AlertChart';
import { MiniDonut, MiniSparkBars } from '../../components/charts/MiniCharts';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { Modal } from '../../components/UI/Modal';

export const Alerts: React.FC = () => {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [selected, setSelected] = useState<AlertItem | null>(null);
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [query, setQuery] = useState('');
  const [simulating, setSimulating] = useState(false);

  const load = () => {
    api.get<AlertItem[]>('/api/alerts/').then(setAlerts).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const simulateAttack = async (kind: 'ssh' | 'cloud') => {
    setSimulating(true);
    try {
      if (kind === 'ssh') {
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
          message: 'Failed password for root from 185.220.101.45 (37 attempts)',
        });
      } else {
        await api.post('/api/alerts/ingest', {
          source_type: 'cloud',
          source_ip: '91.132.147.22',
          username: 'sarah.chen@acme-corp.local',
          hostname: 'aws-iam-prod',
          event_type: 'privilege_escalation',
          failed_attempts: 12,
          distinct_ips_24h: 5,
          message: 'AttachUserPolicy AdministratorAccess from 91.132.147.22',
        });
      }
      load();
    } finally {
      setSimulating(false);
    }
  };

  const updateAlertStatus = async (alertId: number, status: string) => {
    const updated = await api.patch<AlertItem>(`/api/alerts/${alertId}`, { status });
    setSelected(updated);
    load();
  };

  const filtered = alerts.filter((a) => {
    if (severityFilter !== 'ALL' && a.severity !== severityFilter) return false;
    if (query) {
      const blob = `${a.title} ${a.category} ${a.source_ip || ''} ${a.username || ''}`.toLowerCase();
      if (!blob.includes(query.toLowerCase())) return false;
    }
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <AlertTriangle className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Enterprise Security Alerts</h1>
            <p className="text-xs text-slate-400">ML Anomaly + Risk Engine + MITRE ATT&amp;CK Enriched Queue ({alerts.length})</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="secondary" onClick={() => simulateAttack('ssh')} disabled={simulating}>
            <Play className="h-3.5 w-3.5" />
            <span>Simulate SSH Brute Force</span>
          </Button>
          <Button size="sm" onClick={() => simulateAttack('cloud')} disabled={simulating}>
            <Play className="h-3.5 w-3.5" />
            <span>Simulate IAM Escalation</span>
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="space-y-4 xl:col-span-4">
          <MiniSparkBars
            title="Alert Risk Progression"
            values={alerts.slice(0, 12).reverse().map((a) => a.risk_score_100)}
            suffix="/100"
          />
          <MiniDonut
            title="Open Alerts"
            value={alerts.filter((a) => a.status === 'OPEN').length}
            total={alerts.length}
            subtitle="Active triage queue"
            color="#f59e0b"
          />
          <Card title="Live Severity Breakdown" subtitle="Click an alert on the right to triage">
            <AlertChart alerts={alerts} />
          </Card>
        </div>

        <div className="space-y-4 xl:col-span-8">
          <div className="soc-surface flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-4 py-3">
            <div className="relative flex-1 min-w-[180px]">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter by IP, user, category..."
                className="w-full rounded-xl border border-white/15 bg-black/45 py-1.5 pr-3 pl-8 text-xs text-white focus:outline-none"
              />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`cursor-pointer rounded-full border px-2.5 py-1 text-[11px] font-semibold transition ${
                    severityFilter === sev ? 'border-white/30 bg-white/15 text-white' : 'border-white/10 bg-black/30 text-slate-400'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-3">
            {filtered.map((a) => <AlertCard key={a.id} alert={a} onSelect={setSelected} />)}
          </div>
        </div>
      </div>

      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected?.title || 'Alert'}>
        {selected && (
          <div className="space-y-4">
            <AlertDetails alert={selected} />
            <div className="flex justify-end gap-2 border-t border-white/10 pt-3">
              <Button size="sm" variant="secondary" onClick={() => updateAlertStatus(selected.id, 'INVESTIGATING')}>
                Mark Investigating
              </Button>
              <Button size="sm" onClick={() => updateAlertStatus(selected.id, 'RESOLVED')}>
                Resolve Alert
              </Button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
};
