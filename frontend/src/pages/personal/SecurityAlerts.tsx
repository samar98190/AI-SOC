import React, { useEffect, useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { api } from '../../services/api';
import { AlertCard, AlertItem } from '../../components/alerts/AlertCard';
import { AlertDetails } from '../../components/alerts/AlertDetails';
import { MiniCategoryBars, MiniDonut, MiniSparkBars } from '../../components/charts/MiniCharts';
import { Modal } from '../../components/UI/Modal';

export const SecurityAlerts: React.FC = () => {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [filter, setFilter] = useState<string>('ALL');
  const [selected, setSelected] = useState<AlertItem | null>(null);

  useEffect(() => {
    api.get<AlertItem[]>('/api/alerts/').then(setAlerts).catch(() => {});
  }, []);

  const filtered = filter === 'ALL' ? alerts : alerts.filter((a) => a.severity === filter);

  return (
    <div className="space-y-5">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <AlertTriangle className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Personal Security Alerts</h1>
            <p className="text-xs text-slate-400">{alerts.length} total personal alert(s) triggered by URL, Gmail &amp; File guards</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setFilter(sev)}
              className={`cursor-pointer rounded-full border px-3 py-1 text-xs font-semibold transition ${
                filter === sev ? 'border-white/30 bg-white/15 text-white' : 'border-white/10 bg-black/30 text-slate-400 hover:text-white'
              }`}
            >
              {sev}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <MiniSparkBars
          title="Recent Alert Risk Trend"
          values={alerts.slice(0, 10).reverse().map((a) => a.risk_score_100)}
          suffix="/100"
        />
        <MiniDonut
          title="High / Critical Alerts"
          value={alerts.filter((a) => ['HIGH', 'CRITICAL'].includes(a.severity)).length}
          total={alerts.length}
          subtitle="Requires review"
          color="#f43f5e"
        />
        <MiniCategoryBars
          title="Severity Breakdown"
          items={['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => ({
            label: s,
            count: alerts.filter((a) => a.severity === s).length,
          }))}
        />
      </div>

      {filtered.length === 0 ? (
        <div className="soc-surface rounded-2xl border p-8 text-center text-sm text-slate-400">
          No alerts matching filter <span className="font-mono text-white">{filter}</span>.
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((a) => <AlertCard key={a.id} alert={a} onSelect={setSelected} />)}
        </div>
      )}

      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected?.title || 'Alert Details'}>
        {selected && <AlertDetails alert={selected} />}
      </Modal>
    </div>
  );
};
