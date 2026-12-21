import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, GitMerge, ShieldAlert } from 'lucide-react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { MiniCategoryBars, MiniDonut, MiniSparkBars } from '../../components/charts/MiniCharts';

interface IncidentItem {
  id: number;
  incident_code: string;
  title: string;
  severity: string;
  status: string;
  risk_score_100: number;
  source_ips: string[];
  affected_users: string[];
  categories: string[];
  timeline?: Array<{ step?: number; stage?: string; timestamp?: string }>;
  investigation_summary: string;
}

export const Incidents: React.FC = () => {
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [running, setRunning] = useState(false);

  const load = () => {
    api.get<IncidentItem[]>('/api/incidents/').then(setIncidents).catch(() => {});
  };

  useEffect(() => {
    load();
  }, []);

  const runCorrelation = async () => {
    setRunning(true);
    try {
      await api.post('/api/incidents/correlate', {});
      load();
    } finally {
      setRunning(false);
    }
  };

  const resolveIncident = async (id: number) => {
    await api.patch(`/api/incidents/${id}`, { status: 'RESOLVED' });
    load();
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <ShieldAlert className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Correlated Security Incidents</h1>
            <p className="text-xs text-slate-400">Graph clustering groups discrete alerts into multi-stage attack chains ({incidents.length})</p>
          </div>
        </div>
        <Button onClick={runCorrelation} disabled={running}>
          <GitMerge className="h-4 w-4" />
          <span>{running ? 'Correlating...' : 'Correlate Open Alerts'}</span>
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <MiniSparkBars
          title="Incident Risk Scores"
          values={incidents.slice(0, 10).reverse().map((i) => i.risk_score_100)}
          suffix="/100"
        />
        <MiniDonut
          title="Critical Incidents"
          value={incidents.filter((i) => i.severity === 'CRITICAL').length}
          total={incidents.length}
          subtitle="Escalated chains"
          color="#f43f5e"
        />
        <MiniCategoryBars
          title="Incident Lifecycle Status"
          items={[
            { label: 'OPEN', count: incidents.filter((i) => i.status === 'OPEN').length, color: '#f43f5e' },
            { label: 'RESOLVED', count: incidents.filter((i) => i.status === 'RESOLVED').length, color: '#10b981' },
          ]}
        />
      </div>

      <div className="space-y-4">
        {incidents.map((inc) => (
          <Card
            key={inc.id}
            title={`${inc.incident_code}: ${inc.title}`}
            subtitle={`Categories: ${(inc.categories || []).join(' → ') || 'Multi-stage'}`}
            action={
              <div className="flex items-center gap-2">
                <Badge label={inc.severity} />
                <Badge label={inc.status} />
                <span className="rounded-lg bg-white/10 px-2 py-0.5 font-mono text-xs text-white">
                  {inc.risk_score_100}/100
                </span>
              </div>
            }
          >
            <p className="text-sm leading-relaxed text-slate-200">{inc.investigation_summary}</p>

            {inc.timeline && inc.timeline.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-2">
                {inc.timeline.slice(0, 5).map((st, idx) => (
                  <span
                    key={idx}
                    className="rounded-lg border border-white/10 bg-black/40 px-2.5 py-1 text-[11px] text-slate-300"
                  >
                    <span className="soc-accent-text font-mono font-bold">#{st.step || idx + 1}</span> {st.stage}
                  </span>
                ))}
              </div>
            )}

            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-white/10 pt-3 text-xs text-slate-400">
              <div className="flex flex-wrap gap-4">
                <span>IPs: <span className="font-mono text-slate-200">{inc.source_ips.join(', ') || 'N/A'}</span></span>
                <span>Users: <span className="text-slate-200">{inc.affected_users.join(', ') || 'N/A'}</span></span>
              </div>
              <div className="flex gap-2">
                {inc.status !== 'RESOLVED' && (
                  <Button size="sm" variant="secondary" onClick={() => resolveIncident(inc.id)}>
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>Resolve</span>
                  </Button>
                )}
                <Link to={`/enterprise/investigation?incident=${inc.id}`}>
                  <Button size="sm">Investigate with AI</Button>
                </Link>
              </div>
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
};
