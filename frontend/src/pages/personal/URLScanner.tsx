import React, { useState } from 'react';
import { Globe, Link2, MailWarning, ShieldAlert } from 'lucide-react';
import { api } from '../../services/api';
import { Badge } from '../../components/UI/Badge';
import { Button } from '../../components/UI/Button';
import { Card } from '../../components/UI/Card';
import { RiskChart } from '../../components/charts/RiskChart';
import { MiniCategoryBars, MiniDonut } from '../../components/charts/MiniCharts';

interface URLResult {
  url: string;
  risk_score: number;
  risk_score_100: number;
  classification: string;
  confidence_pct: number;
  advisory: string;
  reasons: string[];
  features?: Record<string, number>;
}

interface PhishingResult {
  classification: string;
  risk_score_100: number;
  phishing_probability: number;
  reasons: string[];
  extracted_urls: string[];
}

export const URLScanner: React.FC = () => {
  const [url, setUrl] = useState('http://secure-login-example.xyz/verify/account');
  const [urlResult, setUrlResult] = useState<URLResult | null>(null);
  const [subject, setSubject] = useState('URGENT: Verify Your Corporate Account Immediately');
  const [sender, setSender] = useState('security@micros0ft-verify.xyz');
  const [body, setBody] = useState('Click http://secure-login-example.xyz/verify/account within 2 hours or your account will be suspended.');
  const [phishingResult, setPhishingResult] = useState<PhishingResult | null>(null);
  const [loadingUrl, setLoadingUrl] = useState(false);
  const [loadingEmail, setLoadingEmail] = useState(false);

  const scanUrl = async (targetUrl = url) => {
    setLoadingUrl(true);
    try {
      setUrlResult(await api.post<URLResult>('/api/scanners/url', { url: targetUrl }));
    } finally {
      setLoadingUrl(false);
    }
  };

  const scanPhishing = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoadingEmail(true);
    try {
      setPhishingResult(await api.post<PhishingResult>('/api/scanners/phishing', { subject, sender, body }));
    } finally {
      setLoadingEmail(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="soc-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border px-5 py-4 backdrop-blur-xl">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-white/15 bg-white/5">
            <Link2 className="soc-accent-text h-5 w-5" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-white">URL &amp; Phishing Intelligence Lab</h1>
            <p className="text-xs text-slate-400">Real-time ML RandomForest URL inspection &amp; TF-IDF NLP phishing analysis</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant="secondary"
            onClick={() => {
              const sample = 'http://secure-login-example.xyz/verify/account';
              setUrl(sample);
              scanUrl(sample);
            }}
          >
            <ShieldAlert className="h-3.5 w-3.5 text-rose-400" />
            <span>Test Malicious URL</span>
          </Button>
          <Button
            size="sm"
            variant="secondary"
            onClick={() => {
              const safe = 'https://docs.python.org/3/library/hashlib.html';
              setUrl(safe);
              scanUrl(safe);
            }}
          >
            <Globe className="h-3.5 w-3.5 text-emerald-400" />
            <span>Test Safe URL</span>
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <MiniDonut
          title="URL Threat Score"
          value={urlResult ? urlResult.risk_score_100 : 0}
          total={100}
          subtitle={urlResult ? urlResult.classification : 'Run URL scan'}
          color={urlResult && urlResult.risk_score_100 >= 65 ? '#f43f5e' : undefined}
        />
        <MiniDonut
          title="Email Phishing Score"
          value={phishingResult ? phishingResult.risk_score_100 : 0}
          total={100}
          subtitle={phishingResult ? phishingResult.classification : 'Run Email scan'}
          color="#f59e0b"
        />
        <MiniCategoryBars
          title="Extracted Signal Counts"
          items={[
            { label: 'URL Reasons', count: urlResult?.reasons.length || 0 },
            { label: 'Email Reasons', count: phishingResult?.reasons.length || 0, color: '#f59e0b' },
            { label: 'Embedded URLs', count: phishingResult?.extracted_urls.length || 0, color: '#2dd4bf' },
          ]}
        />
      </div>

      <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
        <Card title="Malicious URL Detection" subtitle="Extracts 23 lexical, domain, entropy, and brand-impersonation features">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              scanUrl(url);
            }}
            className="flex flex-col gap-3 sm:flex-row"
          >
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com"
              className="flex-1 rounded-xl border border-white/15 bg-black/45 px-3.5 py-2.5 text-sm text-white focus:border-white/40 focus:outline-none"
            />
            <Button type="submit" disabled={loadingUrl}>{loadingUrl ? 'Analyzing...' : 'Analyze URL'}</Button>
          </form>

          {urlResult && (
            <div className="mt-5 space-y-4 rounded-2xl border border-white/10 bg-black/45 p-4">
              <div className="flex flex-col gap-4 sm:flex-row sm:items-center">
                <RiskChart score={urlResult.risk_score_100} label={`Confidence ${urlResult.confidence_pct}%`} />
                <div className="flex-1 space-y-2">
                  <div className="flex items-center gap-2">
                    <Badge label={urlResult.classification} />
                    <span className="font-mono text-xs text-slate-400">ML Score: {urlResult.risk_score}</span>
                  </div>
                  <p className="text-sm text-slate-200">{urlResult.advisory}</p>
                  <ul className="list-disc space-y-1 pl-5 text-xs text-slate-400">
                    {urlResult.reasons.map((r, i) => <li key={i}>{r}</li>)}
                  </ul>
                </div>
              </div>
              {urlResult.features && (
                <div className="grid grid-cols-2 gap-2 border-t border-white/10 pt-3 text-[11px] sm:grid-cols-4">
                  <div className="rounded-lg bg-white/5 px-2.5 py-1.5">Entropy: <span className="font-mono text-white">{urlResult.features.entropy}</span></div>
                  <div className="rounded-lg bg-white/5 px-2.5 py-1.5">Length: <span className="font-mono text-white">{urlResult.features.url_length}</span></div>
                  <div className="rounded-lg bg-white/5 px-2.5 py-1.5">Keywords: <span className="font-mono text-white">{urlResult.features.suspicious_keyword_count}</span></div>
                  <div className="rounded-lg bg-white/5 px-2.5 py-1.5">HTTPS: <span className="font-mono text-white">{urlResult.features.is_https ? 'Yes' : 'No'}</span></div>
                </div>
              )}
            </div>
          )}
        </Card>

        <Card title="Email / Message Phishing Analyzer" subtitle="NLP TF-IDF + urgency/credential indicators + embedded link scan">
          <form onSubmit={scanPhishing} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <input
                value={sender}
                onChange={(e) => setSender(e.target.value)}
                placeholder="Sender email"
                className="rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white focus:border-white/40 focus:outline-none"
              />
              <input
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                placeholder="Email subject"
                className="rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white focus:border-white/40 focus:outline-none"
              />
            </div>
            <textarea
              rows={4}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              className="w-full rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-sm text-white focus:border-white/40 focus:outline-none"
            />
            <Button type="submit" disabled={loadingEmail}>
              <MailWarning className="h-4 w-4" />
              <span>{loadingEmail ? 'Scanning Email...' : 'Analyze Message'}</span>
            </Button>
          </form>

          {phishingResult && (
            <div className="mt-5 flex flex-col gap-4 rounded-2xl border border-white/10 bg-black/45 p-4 sm:flex-row sm:items-center">
              <RiskChart score={phishingResult.risk_score_100} label="Phishing Risk" />
              <div className="flex-1 space-y-2">
                <div className="flex items-center gap-2">
                  <Badge label={phishingResult.classification} />
                  <span className="font-mono text-xs text-slate-400">
                    Prob: {Math.round(phishingResult.phishing_probability * 100)}%
                  </span>
                </div>
                <ul className="list-disc space-y-1 pl-5 text-xs text-slate-300">
                  {phishingResult.reasons.map((r, i) => <li key={i}>{r}</li>)}
                </ul>
                {phishingResult.extracted_urls.length > 0 && (
                  <div className="pt-1 text-[11px] font-mono text-slate-400">
                    Extracted URLs: {phishingResult.extracted_urls.join(', ')}
                  </div>
                )}
              </div>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
};
