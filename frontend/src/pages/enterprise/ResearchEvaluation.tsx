import React, { useEffect, useState } from 'react';
import { BarChart3, RefreshCw, Sparkles } from 'lucide-react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';

interface ExperimentRow {
  id: string;
  name: string;
  modules: string[];
  primary_metric_label: string;
  primary_metric_value: number;
  unit?: string;
}

interface ModelMetrics {
  samples: number;
  precision: number;
  recall: number;
  f1_score: number;
  accuracy: number;
  confusion_matrix: { tp: number; fp: number; tn: number; fn: number };
}

interface EvaluationPayload {
  experiments: ExperimentRow[];
  models: {
    url_detector: ModelMetrics;
    phishing_detector: ModelMetrics;
    log_anomaly_detector: ModelMetrics;
  };
  correlation_eval: {
    raw_alerts: number;
    correlated_incidents: number;
    noise_reduction_pct: number;
    mitre_coverage_pct: number;
    ioc_enrichment_pct: number;
  };
  rag_eval: {
    benchmark_queries: number;
    avg_top1_relevance: number;
  };
}

interface XAIResponse {
  target: string;
  classification: string;
  risk_score_100: number;
  confidence_pct: number;
  reasons: string[];
  feature_contributions: Array<{
    feature: string;
    value: unknown;
    weight_impact: number;
  }>;
}

export const ResearchEvaluation: React.FC = () => {
  const [metrics, setMetrics] = useState<EvaluationPayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [urlInput, setUrlInput] = useState('http://secure-login-example.xyz/verify/account');
  const [xai, setXai] = useState<XAIResponse | null>(null);

  const loadMetrics = async (refresh = false) => {
    setLoading(true);
    try {
      const res = await api.get<EvaluationPayload>(`/api/evaluation/metrics?refresh=${refresh}`);
      setMetrics(res);
    } finally {
      setLoading(false);
    }
  };

  const inspectUrl = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!urlInput.trim()) return;
    const res = await api.post<XAIResponse>('/api/evaluation/explain-url', { url: urlInput.trim() });
    setXai(res);
  };

  useEffect(() => {
    loadMetrics(false);
    inspectUrl();
  }, []);

  const modelList = metrics
    ? [
        { label: 'URL RandomForest + Heuristics', data: metrics.models.url_detector },
        { label: 'Phishing TF-IDF + LogisticRegression', data: metrics.models.phishing_detector },
        { label: 'Hybrid Log Anomaly (IF + Autoencoder)', data: metrics.models.log_anomaly_detector },
      ]
    : [];

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <BarChart3 className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">AI Research Benchmarks &amp; Explainable AI</h1>
            <p className="text-xs text-slate-400">
              Live Exp-1 to Exp-4 ablation evaluation across ML detection, correlation, Threat Intel &amp; RAG
            </p>
          </div>
        </div>
        <Button size="sm" variant="secondary" disabled={loading} onClick={() => loadMetrics(true)}>
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Recompute Benchmarks</span>
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        {(metrics?.experiments || []).map((exp) => (
          <Card key={exp.id} title={exp.id} subtitle={exp.name}>
            <div className="soc-accent-text text-3xl font-extrabold">
              {exp.primary_metric_value}
              {exp.unit || ''}
            </div>
            <div className="mt-1 text-[11px] font-medium text-slate-300">{exp.primary_metric_label}</div>
            <div className="mt-3 flex flex-wrap gap-1">
              {exp.modules.map((m) => (
                <span key={m} className="rounded bg-white/10 px-2 py-0.5 text-[10px] text-slate-300">
                  {m}
                </span>
              ))}
            </div>
          </Card>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-6">
          <Card title="Model Classification Benchmarks" subtitle="Precision, Recall, F1 & Confusion Matrix on repository datasets">
            <div className="space-y-4">
              {modelList.map(({ label, data }) => (
                <div key={label} className="rounded-xl border border-white/10 bg-black/35 p-3.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">{label}</span>
                    <span className="font-mono text-slate-400">{data.samples} samples</span>
                  </div>
                  <div className="mt-2 grid grid-cols-4 gap-2 text-center">
                    <div className="rounded-lg bg-white/5 p-2">
                      <div className="text-[10px] text-slate-400">Precision</div>
                      <div className="font-mono font-bold text-emerald-300">{(data.precision * 100).toFixed(1)}%</div>
                    </div>
                    <div className="rounded-lg bg-white/5 p-2">
                      <div className="text-[10px] text-slate-400">Recall</div>
                      <div className="font-mono font-bold text-cyan-300">{(data.recall * 100).toFixed(1)}%</div>
                    </div>
                    <div className="rounded-lg bg-white/5 p-2">
                      <div className="text-[10px] text-slate-400">F1 Score</div>
                      <div className="font-mono font-bold text-white">{(data.f1_score * 100).toFixed(1)}%</div>
                    </div>
                    <div className="rounded-lg bg-white/5 p-2">
                      <div className="text-[10px] text-slate-400">Accuracy</div>
                      <div className="font-mono font-bold text-amber-300">{(data.accuracy * 100).toFixed(1)}%</div>
                    </div>
                  </div>
                  <div className="mt-2 font-mono text-[10px] text-slate-400">
                    Confusion Matrix — TP: {data.confusion_matrix.tp} | FP: {data.confusion_matrix.fp} | TN:{' '}
                    {data.confusion_matrix.tn} | FN: {data.confusion_matrix.fn}
                  </div>
                </div>
              ))}
            </div>
          </Card>
        </div>

        <div className="lg:col-span-6">
          <Card title="Explainable AI (XAI) Feature Attribution" subtitle="Inspect exact feature weights driving URL risk decisions">
            <form onSubmit={inspectUrl} className="mb-4 flex gap-2">
              <input
                required
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                placeholder="Enter URL to explain..."
                className="flex-1 rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-xs text-white"
              />
              <Button size="sm" type="submit">
                <Sparkles className="h-3.5 w-3.5" />
                <span>Explain</span>
              </Button>
            </form>

            {xai && (
              <div className="space-y-3 text-xs">
                <div className="flex items-center justify-between rounded-xl border border-white/10 bg-black/35 px-3 py-2">
                  <div className="flex items-center gap-2">
                    <Badge label={xai.classification} />
                    <span className="font-mono text-white">Risk {xai.risk_score_100}/100</span>
                  </div>
                  <span className="text-slate-400">Confidence {xai.confidence_pct}%</span>
                </div>

                <div className="space-y-2">
                  {xai.feature_contributions.map((fc) => (
                    <div key={fc.feature}>
                      <div className="mb-1 flex justify-between text-[11px]">
                        <span className="font-mono text-slate-300">
                          {fc.feature} = <strong className="text-white">{String(fc.value)}</strong>
                        </span>
                        <span className="font-mono text-cyan-300">+{fc.weight_impact.toFixed(2)}</span>
                      </div>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/10">
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${Math.min(100, (fc.weight_impact / 0.35) * 100)}%`,
                            backgroundColor: fc.weight_impact > 0 ? '#f43f5e' : '#334155',
                          }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
};
