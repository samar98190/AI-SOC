import React, { useEffect, useState } from 'react';
import { Download, Lock, ShieldCheck, ShieldOff, Unlock, Zap } from 'lucide-react';
import { api } from '../../services/api';
import { Alert } from '../../components/UI/Alert';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';

interface BlockedIPRow {
  id: number;
  ip_address: string;
  reason: string;
  severity: string;
  blocked_by: string;
  is_active: boolean;
  created_at: string;
}

interface SoarActionRow {
  id: number;
  action_type: string;
  target: string;
  status: string;
  actor_email: string;
  created_at: string;
}

interface SoarOverview {
  active_ip_blocks: number;
  quarantined_devices: number;
  total_actions: number;
  blocked_ips: BlockedIPRow[];
  actions: SoarActionRow[];
}

interface IncidentRow {
  id: number;
  incident_code: string;
  title: string;
  severity: string;
  status: string;
  risk_score_100: number;
  source_ips: string[];
}

export const SoarResponse: React.FC = () => {
  const [overview, setOverview] = useState<SoarOverview | null>(null);
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const [ipInput, setIpInput] = useState('');
  const [reasonInput, setReasonInput] = useState('Suspicious brute-force or C2 activity');
  const [feedback, setFeedback] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const loadAll = () => {
    api.get<SoarOverview>('/api/soar/overview').then(setOverview).catch(() => {});
    api.get<IncidentRow[]>('/api/incidents/').then(setIncidents).catch(() => {});
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleBlockIP = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setFeedback('');
    setBusy(true);
    try {
      const res = await api.post<{ ip_address: string }>('/api/soar/block-ip', {
        ip_address: ipInput.trim(),
        reason: reasonInput.trim(),
        severity: 'HIGH',
      });
      setFeedback(`Blocked IP ${res.ip_address} at perimeter firewall policy.`);
      setIpInput('');
      loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to block IP');
    } finally {
      setBusy(false);
    }
  };

  const handleUnblock = async (id: number) => {
    setError('');
    setFeedback('');
    try {
      const res = await api.post<{ ip_address: string }>(`/api/soar/unblock-ip/${id}`, {});
      setFeedback(`Removed block rule for ${res.ip_address}.`);
      loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to unblock IP');
    }
  };

  const handleContainIncident = async (inc: IncidentRow) => {
    setError('');
    setFeedback('');
    setBusy(true);
    try {
      const res = await api.post<{
        incident_code: string;
        blocked_ips: string[];
        quarantined_hosts: string[];
      }>(`/api/soar/incidents/${inc.id}/contain`, {});
      setFeedback(
        `Containment executed for ${res.incident_code}: blocked ${res.blocked_ips.length} IP(s), quarantined ${res.quarantined_hosts.length} host(s).`,
      );
      loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Containment playbook failed');
    } finally {
      setBusy(false);
    }
  };

  const handleExportIncident = async (inc: IncidentRow) => {
    try {
      const bundle = await api.get<Record<string, unknown>>(`/api/soar/incidents/${inc.id}/export`);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${inc.incident_code}_soc_bundle.json`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed');
    }
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <Zap className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Automated SOAR &amp; Containment Playbooks</h1>
            <p className="text-xs text-slate-400">
              1-click incident containment, perimeter IP blocking, host isolation &amp; forensic IOC export
            </p>
          </div>
        </div>
      </div>

      {feedback && <Alert variant="success" message={feedback} />}
      {error && <Alert variant="error" message={error} />}

      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <Card title="Active IP Blocks" subtitle="Perimeter blocklist rules">
          <div className="text-3xl font-extrabold text-rose-300">{overview?.active_ip_blocks ?? 0}</div>
        </Card>
        <Card title="Quarantined Hosts" subtitle="Isolated endpoints">
          <div className="text-3xl font-extrabold text-amber-300">{overview?.quarantined_devices ?? 0}</div>
        </Card>
        <Card title="Playbook Actions" subtitle="Audited containment steps">
          <div className="soc-accent-text text-3xl font-extrabold">{overview?.total_actions ?? 0}</div>
        </Card>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="space-y-6 lg:col-span-6">
          <Card title="1-Click Incident Containment" subtitle="Block attacking IPs, isolate compromised hosts & export IOCs">
            <div className="space-y-3">
              {incidents.length === 0 && (
                <p className="text-xs text-slate-400">No correlated incidents yet. Run simulation or correlate alerts.</p>
              )}
              {incidents.map((inc) => (
                <div
                  key={inc.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/10 bg-black/35 p-3"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-xs font-bold text-white">{inc.incident_code}</span>
                      <Badge label={inc.severity} />
                      <span className="rounded bg-white/10 px-2 py-0.5 text-[10px] text-slate-300">{inc.status}</span>
                    </div>
                    <p className="mt-1 truncate text-xs text-slate-300">{inc.title}</p>
                    <p className="mt-0.5 font-mono text-[10px] text-slate-400">
                      IPs: {(inc.source_ips || []).join(', ') || 'None'}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      disabled={busy || inc.status === 'CONTAINED'}
                      onClick={() => handleContainIncident(inc)}
                    >
                      <ShieldOff className="h-3.5 w-3.5" />
                      <span>{inc.status === 'CONTAINED' ? 'Contained' : 'Auto-Contain'}</span>
                    </Button>
                    <Button size="sm" variant="secondary" onClick={() => handleExportIncident(inc)}>
                      <Download className="h-3.5 w-3.5" />
                      <span>IOC JSON</span>
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </Card>

          <Card title="Perimeter IP Blocklist" subtitle="Block malicious C2 or brute-force IP addresses">
            <form onSubmit={handleBlockIP} className="mb-4 flex flex-wrap gap-2">
              <input
                required
                value={ipInput}
                onChange={(e) => setIpInput(e.target.value)}
                placeholder="IP (e.g. 185.220.101.45)"
                className="min-w-[160px] flex-1 rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-xs text-white"
              />
              <input
                value={reasonInput}
                onChange={(e) => setReasonInput(e.target.value)}
                placeholder="Reason"
                className="min-w-[180px] flex-1 rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-xs text-white"
              />
              <Button size="sm" type="submit" disabled={busy}>
                <Lock className="h-3.5 w-3.5" />
                <span>Block IP</span>
              </Button>
            </form>

            <div className="space-y-2">
              {(overview?.blocked_ips || []).map((b) => (
                <div
                  key={b.id}
                  className="flex items-center justify-between gap-2 rounded-xl border border-white/10 bg-black/30 px-3 py-2 text-xs"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-mono font-bold text-white">{b.ip_address}</span>
                      <Badge label={b.is_active ? b.severity : 'SAFE'} />
                    </div>
                    <div className="text-[11px] text-slate-400">{b.reason}</div>
                  </div>
                  {b.is_active ? (
                    <Button size="sm" variant="secondary" onClick={() => handleUnblock(b.id)}>
                      <Unlock className="h-3 w-3" />
                      <span>Unblock</span>
                    </Button>
                  ) : (
                    <span className="text-[11px] text-slate-500">Released</span>
                  )}
                </div>
              ))}
            </div>
          </Card>
        </div>

        <div className="lg:col-span-6">
          <Card title="SOAR Response Audit Trail" subtitle="Every containment action executed across your organization">
            <div className="max-h-[540px] space-y-2 overflow-y-auto pr-1">
              {(overview?.actions || []).length === 0 && (
                <p className="text-xs text-slate-400">No SOAR actions executed yet.</p>
              )}
              {(overview?.actions || []).map((act) => (
                <div
                  key={act.id}
                  className="flex items-center justify-between gap-3 rounded-xl border border-white/10 bg-black/35 px-3 py-2.5 text-xs"
                >
                  <div className="flex items-center gap-2.5">
                    <ShieldCheck className="soc-accent-text h-4 w-4 shrink-0" />
                    <div>
                      <div className="font-semibold text-white">
                        {act.action_type} &rarr; <span className="font-mono text-cyan-300">{act.target}</span>
                      </div>
                      <div className="text-[11px] text-slate-400">Actor: {act.actor_email}</div>
                    </div>
                  </div>
                  <Badge label="SAFE" />
                </div>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
};
