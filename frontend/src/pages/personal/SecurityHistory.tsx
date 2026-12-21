import React, { useEffect, useState } from 'react';
import { History, Search } from 'lucide-react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Card } from '../../components/UI/Card';
import { MiniCategoryBars, MiniDonut, MiniSparkBars } from '../../components/charts/MiniCharts';

interface ScanHistoryRow {
  id: number;
  scan_type: string;
  target: string;
  classification: string;
  risk_score_100: number;
  reasons?: string[];
  created_at: string;
}

export const SecurityHistory: React.FC = () => {
  const [rows, setRows] = useState<ScanHistoryRow[]>([]);
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [query, setQuery] = useState('');

  useEffect(() => {
    api.get<ScanHistoryRow[]>('/api/scanners/history').then(setRows).catch(() => {});
  }, []);

  const filtered = rows.filter((r) => {
    if (typeFilter !== 'all' && r.scan_type !== typeFilter) return false;
    if (query && !r.target.toLowerCase().includes(query.toLowerCase())) return false;
    return true;
  });

  return (
    <div className="space-y-5">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <History className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">Security Scan History</h1>
            <p className="text-xs text-slate-400">Complete audit trail of website, email &amp; file inspections ({rows.length} total)</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search target..."
              className="rounded-xl border border-white/15 bg-black/45 py-1.5 pr-3 pl-8 text-xs text-white focus:outline-none"
            />
          </div>
          {['all', 'url', 'phishing', 'file'].map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTypeFilter(t)}
              className={`cursor-pointer rounded-full border px-3 py-1 text-xs font-semibold uppercase transition ${
                typeFilter === t ? 'border-white/30 bg-white/15 text-white' : 'border-white/10 bg-black/30 text-slate-400'
              }`}
            >
              {t}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <MiniSparkBars
          title="Scan Risk Score Trend"
          values={rows.slice(0, 12).reverse().map((r) => r.risk_score_100)}
          suffix="/100"
        />
        <MiniDonut
          title="Flagged Scans"
          value={rows.filter((r) => r.risk_score_100 >= 40).length}
          total={rows.length}
          subtitle="Suspicious or malicious"
          color="#f59e0b"
        />
        <MiniCategoryBars
          title="Scans by Channel"
          items={[
            { label: 'URL', count: rows.filter((r) => r.scan_type === 'url').length },
            { label: 'Phishing', count: rows.filter((r) => r.scan_type === 'phishing').length, color: '#f59e0b' },
            { label: 'File', count: rows.filter((r) => r.scan_type === 'file').length, color: '#2dd4bf' },
          ]}
        />
      </div>

      <Card interactive3D={false}>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-slate-400">
              <tr>
                <th className="py-2.5 pr-4">Type</th>
                <th className="py-2.5 pr-4">Target</th>
                <th className="py-2.5 pr-4">Classification</th>
                <th className="py-2.5 pr-4">Risk Meter</th>
                <th className="py-2.5">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/10">
              {filtered.map((r) => (
                <tr key={r.id} className="hover:bg-white/5">
                  <td className="soc-accent-text py-3 pr-4 font-bold uppercase">{r.scan_type}</td>
                  <td className="max-w-xs truncate py-3 pr-4 font-mono text-slate-200">{r.target}</td>
                  <td className="py-3 pr-4"><Badge label={r.classification} /></td>
                  <td className="py-3 pr-4">
                    <div className="flex items-center gap-2">
                      <div className="h-1.5 w-20 overflow-hidden rounded-full bg-white/10">
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${r.risk_score_100}%`,
                            backgroundColor: r.risk_score_100 >= 70 ? '#f43f5e' : r.risk_score_100 >= 40 ? '#f59e0b' : '#10b981',
                          }}
                        />
                      </div>
                      <span className="font-mono text-slate-300">{r.risk_score_100}</span>
                    </div>
                  </td>
                  <td className="py-3 text-slate-400">{new Date(r.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
};
