import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Download, Globe, SearchCode } from 'lucide-react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { AttackGraph } from '../../components/charts/AttackGraph';
import { MiniCategoryBars, MiniDonut, MiniSparkBars } from '../../components/charts/MiniCharts';

interface IncidentOption {
  id: number;
  incident_code: string;
  title: string;
  severity: string;
}

interface InvestigationPayload {
  incident_code: string;
  title: string;
  severity: string;
  executive_summary: string;
  timeline: Array<{ step: number; timestamp: string; stage: string; description: string }>;
  relationships: Array<{ source: string; target: string; relation: string }>;
  threat_intelligence: {
    mitre_techniques: Array<{ tactic: string; tactic_id: string; technique: string; technique_id: string; sub_technique_id: string }>;
    ip_intelligence: Array<{ indicator: string; reputation: string; threat_type?: string; country?: string; asn?: string }>;
  };
  rag_sources: Array<{ id: string; title: string; score: number; excerpt: string }>;
  recommendations: string[];
  report: { markdown_report: string };
}

export const Investigation: React.FC = () => {
  const [params] = useSearchParams();
  const [incidents, setIncidents] = useState<IncidentOption[]>([]);
  const [selectedId, setSelectedId] = useState<number>(Number(params.get('incident')) || 0);
  const [question, setQuestion] = useState('What attack chain occurred and which containment actions should we execute?');
  const [result, setResult] = useState<InvestigationPayload | null>(null);
  const [loading, setLoading] = useState(false);

  const [iocInput, setIocInput] = useState('185.220.101.45');
  const [iocResult, setIocResult] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    api.get<IncidentOption[]>('/api/incidents/').then((rows) => {
      setIncidents(rows);
      if (!selectedId && rows.length > 0) {
        setSelectedId(rows[0].id);
      }
    }).catch(() => {});
  }, []);

  const runInvestigation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedId) return;
    setLoading(true);
    try {
      const res = await api.post<InvestigationPayload>('/api/investigation/run', {
        incident_id: selectedId,
        question,
      });
      setResult(res);
    } finally {
      setLoading(false);
    }
  };

  const lookupIoc = async (e: React.FormEvent) => {
    e.preventDefault();
    const val = iocInput.trim();
    if (!val) return;
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(val);
    const path = isIp ? `/api/investigation/ioc/ip/${encodeURIComponent(val)}` : `/api/investigation/ioc/domain/${encodeURIComponent(val)}`;
    setIocResult(await api.get<Record<string, unknown>>(path));
  };

  const downloadReport = () => {
    if (!result?.report?.markdown_report) return;
    const blob = new Blob([result.report.markdown_report], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${result.incident_code}_report.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <SearchCode className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">AI &amp; RAG Security Investigation Workbench</h1>
            <p className="text-xs text-slate-400">Evidence collection, Attack Timeline, MITRE ATT&amp;CK, Threat Intel &amp; Grounded SOP Retrieval</p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <div className="xl:col-span-8">
          <Card title="Investigate Correlated Incident">
            <form onSubmit={runInvestigation} className="space-y-3">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
                <select
                  value={selectedId}
                  onChange={(e) => setSelectedId(Number(e.target.value))}
                  className="rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white focus:outline-none"
                >
                  {incidents.map((inc) => (
                    <option key={inc.id} value={inc.id}>
                      {inc.incident_code} — {inc.title}
                    </option>
                  ))}
                </select>
                <input
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  className="md:col-span-2 rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white focus:outline-none"
                />
              </div>
              <Button type="submit" disabled={loading || !selectedId}>
                {loading ? 'Running Evidence + RAG Pipeline...' : 'Run AI + RAG Investigation'}
              </Button>
            </form>
          </Card>
        </div>

        <div className="xl:col-span-4">
          <Card title="Quick IOC Threat Lookup" subtitle="Query local OTX & TI cache for IP or domain">
            <form onSubmit={lookupIoc} className="flex gap-2">
              <input
                value={iocInput}
                onChange={(e) => setIocInput(e.target.value)}
                placeholder="IP or domain"
                className="flex-1 rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-xs text-white focus:outline-none"
              />
              <Button size="sm" type="submit" variant="secondary">
                <Globe className="h-3.5 w-3.5" />
                <span>Lookup</span>
              </Button>
            </form>
            {iocResult && (
              <pre className="mt-3 max-h-28 overflow-auto rounded-xl bg-black/50 p-2.5 font-mono text-[11px] text-slate-300">
                {JSON.stringify(iocResult, null, 2)}
              </pre>
            )}
          </Card>
        </div>
      </div>

      {result && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <MiniSparkBars
              title="RAG Relevance Scores (%)"
              values={result.rag_sources.map((s) => Math.round(s.score * 100))}
              suffix="%"
            />
            <MiniDonut
              title="Malicious IOCs Found"
              value={result.threat_intelligence.ip_intelligence.filter((ip) => ip.reputation === 'malicious').length}
              total={result.threat_intelligence.ip_intelligence.length}
              subtitle="Verified via TI cache"
              color="#f43f5e"
            />
            <MiniCategoryBars
              title="Investigation Coverage"
              items={[
                { label: 'Timeline Steps', count: result.timeline.length },
                { label: 'MITRE Techs', count: result.threat_intelligence.mitre_techniques.length, color: '#2dd4bf' },
                { label: 'RAG SOPs', count: result.rag_sources.length, color: '#a855f7' },
              ]}
            />
          </div>

          <Card
            title={`${result.incident_code} — Executive Summary`}
            action={
              <div className="flex items-center gap-2">
                <Badge label={result.severity} />
                <Button size="sm" variant="secondary" onClick={downloadReport}>
                  <Download className="h-3.5 w-3.5" />
                  <span>Export .MD</span>
                </Button>
              </div>
            }
          >
            <p className="text-sm leading-relaxed text-slate-200">{result.executive_summary}</p>
          </Card>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card title="Attack Timeline">
              <div className="space-y-3">
                {result.timeline.map((step) => (
                  <div key={step.step} className="border-l-2 border-white/30 pl-3.5">
                    <div className="soc-accent-text text-xs font-semibold">{step.stage}</div>
                    <div className="font-mono text-[11px] text-slate-500">{step.timestamp}</div>
                    <div className="text-xs text-slate-300">{step.description}</div>
                  </div>
                ))}
              </div>
            </Card>

            <Card title="Entity Attack Graph">
              <AttackGraph edges={result.relationships} />
            </Card>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <Card title="MITRE ATT&CK & Threat Intelligence">
              <div className="space-y-2 text-xs">
                {result.threat_intelligence.mitre_techniques.map((m, i) => (
                  <div key={i} className="rounded-xl bg-black/45 p-2.5">
                    <span className="soc-accent-text font-mono">{m.tactic_id} {m.tactic}</span> &rarr;{' '}
                    <span className="font-semibold text-slate-100">{m.technique_id} {m.technique}</span>
                  </div>
                ))}
                {result.threat_intelligence.ip_intelligence.map((ip, i) => (
                  <div key={i} className="flex items-center justify-between rounded-xl bg-black/45 p-2.5">
                    <span className="font-mono text-slate-200">{ip.indicator} ({ip.country || 'N/A'} / {ip.asn || 'N/A'})</span>
                    <Badge label={ip.reputation.toUpperCase()} />
                  </div>
                ))}
              </div>
            </Card>

            <Card title="RAG Retrieved SOPs & Recommendations">
              <ul className="mb-4 list-disc space-y-1.5 pl-5 text-xs text-slate-200">
                {result.recommendations.map((r, i) => <li key={i}>{r}</li>)}
              </ul>
              <div className="space-y-2">
                {result.rag_sources.map((src) => (
                  <div key={src.id} className="rounded-xl border border-white/10 bg-black/45 p-2.5 text-xs">
                    <div className="soc-accent-text font-semibold">{src.title} (score {src.score})</div>
                    <p className="mt-1 text-slate-400">{src.excerpt}...</p>
                  </div>
                ))}
              </div>
            </Card>
          </div>

          <Card title="Generated Incident Report (Markdown)" interactive3D={false}>
            <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-xl bg-black/55 p-4 font-mono text-xs text-slate-300">
              {result.report.markdown_report}
            </pre>
          </Card>
        </div>
      )}
    </div>
  );
};
