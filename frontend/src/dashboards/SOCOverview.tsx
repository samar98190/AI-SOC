import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, Download, FileText } from 'lucide-react';
import { api } from '../services/api';
import { Badge } from '../components/UI/Badge';
import { Button } from '../components/UI/Button';
import { Card } from '../components/UI/Card';
import { MiniCategoryBars, MiniDonut, MiniSparkBars } from '../components/charts/MiniCharts';

interface ReportRow {
  incident_id: number;
  incident_code: string;
  title: string;
  severity: string;
  status: string;
  risk_score_100: number;
  executive_summary: string;
  markdown_report: string;
}

export const SOCOverview: React.FC = () => {
  const [reports, setReports] = useState<ReportRow[]>([]);
  const [expandedId, setExpandedId] = useState<number | null>(null);

  useEffect(() => {
    api.get<ReportRow[]>('/api/reports/').then(setReports).catch(() => {});
  }, []);

  const exportMarkdown = (r: ReportRow) => {
    const blob = new Blob([r.markdown_report || r.executive_summary], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${r.incident_code}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <Activity className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">SOC Console &amp; Incident Reports</h1>
            <p className="text-xs text-slate-400">Unified incident narratives, attack timelines &amp; exportable Markdown briefs</p>
          </div>
        </div>
        <Link to="/enterprise/investigation">
          <Button size="sm">Open Investigation Workbench</Button>
        </Link>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <MiniSparkBars
          title="Incident Risk Trend"
          values={reports.slice(0, 10).reverse().map((r) => r.risk_score_100)}
          suffix="/100"
        />
        <MiniDonut
          title="Open Reports"
          value={reports.filter((r) => r.status === 'OPEN').length}
          total={reports.length}
          subtitle="Active investigations"
          color="#f59e0b"
        />
        <MiniCategoryBars
          title="Report Severity Mix"
          items={['CRITICAL', 'HIGH', 'MEDIUM'].map((s) => ({
            label: s,
            count: reports.filter((r) => r.severity === s).length,
          }))}
        />
      </div>

      <div className="space-y-4">
        {reports.map((r) => (
          <Card
            key={r.incident_id}
            title={`${r.incident_code}: ${r.title}`}
            action={
              <div className="flex items-center gap-2">
                <Badge label={r.severity} />
                <Badge label={r.status} />
              </div>
            }
          >
            <p className="text-sm text-slate-200">{r.executive_summary}</p>
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-white/10 pt-3 text-xs text-slate-400">
              <span>Risk Score: <span className="font-mono text-white">{r.risk_score_100}/100</span></span>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => setExpandedId(expandedId === r.incident_id ? null : r.incident_id)}
                >
                  <FileText className="h-3.5 w-3.5" />
                  <span>{expandedId === r.incident_id ? 'Hide Report' : 'Preview Full Report'}</span>
                </Button>
                <Button size="sm" onClick={() => exportMarkdown(r)}>
                  <Download className="h-3.5 w-3.5" />
                  <span>Download .MD</span>
                </Button>
              </div>
            </div>
            {expandedId === r.incident_id && (
              <pre className="mt-4 max-h-72 overflow-auto whitespace-pre-wrap rounded-xl bg-black/55 p-4 font-mono text-xs text-slate-300">
                {r.markdown_report}
              </pre>
            )}
          </Card>
        ))}
      </div>
    </div>
  );
};
