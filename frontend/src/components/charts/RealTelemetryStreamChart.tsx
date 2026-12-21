import React, { useState } from 'react';
import { Activity, ShieldAlert } from 'lucide-react';
import { useTheme } from '../../theme/ThemeContext';

export interface TelemetryPoint {
  ts: string;
  requests_10s: number;
  avg_latency_ms: number;
  open_alerts: number;
  high_critical_alerts: number;
  avg_risk: number;
  total_scans: number;
}

export interface TimelineItem {
  step?: number;
  timestamp?: string;
  stage?: string;
  description?: string;
}

interface Props {
  series: TelemetryPoint[];
  timeline: TimelineItem[];
  incidentTitle?: string;
}

export const RealTelemetryStreamChart: React.FC<Props> = ({ series, timeline, incidentTitle }) => {
  const { theme } = useTheme();
  const [tab, setTab] = useState<'stream' | 'killchain'>('stream');
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const width = 640;
  const height = 210;
  const padX = 16;
  const padY = 18;

  const points = series.length > 0 ? series : [
    { ts: '--:--:--', requests_10s: 1, avg_latency_ms: 4, open_alerts: 0, high_critical_alerts: 0, avg_risk: 0, total_scans: 0 },
  ];

  const maxReq = Math.max(5, ...points.map((p) => p.requests_10s));
  const maxLat = Math.max(20, ...points.map((p) => p.avg_latency_ms));

  const buildPath = (extractor: (p: TelemetryPoint) => number, maxVal: number) => {
    const coords = points.map((p, idx) => {
      const x =
        points.length === 1
          ? width / 2
          : padX + (idx / Math.max(1, points.length - 1)) * (width - padX * 2);
      const norm = Math.min(1, Math.max(0, extractor(p) / Math.max(1, maxVal)));
      const y = height - padY - norm * (height - padY * 2);
      return { x, y, raw: extractor(p), ts: p.ts };
    });
    const d = coords.map((c, i) => `${i === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
    const area =
      coords.length > 1
        ? `${d} L ${coords[coords.length - 1].x.toFixed(1)} ${(height - padY).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(height - padY).toFixed(1)} Z`
        : '';
    return { coords, d, area };
  };

  const riskLine = buildPath((p) => p.avg_risk, 100);
  const reqLine = buildPath((p) => p.requests_10s, maxReq);
  const latLine = buildPath((p) => p.avg_latency_ms, maxLat);

  const activePoint = hoverIdx !== null && points[hoverIdx] ? points[hoverIdx] : points[points.length - 1];

  return (
    <div className="soc-surface relative flex h-full flex-col justify-between overflow-hidden rounded-3xl border p-6 shadow-[0_20px_50px_rgba(0,0,0,0.55)] backdrop-blur-xl">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span
            className="flex h-8 w-8 items-center justify-center rounded-xl border"
            style={{ borderColor: 'var(--soc-border)', backgroundColor: 'var(--soc-accent-soft)' }}
          >
            <Activity className="soc-accent-text h-4 w-4" />
          </span>
          <div>
            <h3 className="text-base font-bold text-white">Real-Time Telemetry &amp; Attack Stream</h3>
            <p className="text-[11px] text-slate-400">Live measured backend requests, ML latency &amp; DB risk score</p>
          </div>
        </div>

        <div className="inline-flex rounded-full border border-white/10 bg-black/40 p-1 text-xs">
          <button
            type="button"
            onClick={() => setTab('stream')}
            className={`cursor-pointer rounded-full px-3 py-1 font-medium transition ${
              tab === 'stream' ? 'bg-white/15 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Live Metrics
          </button>
          <button
            type="button"
            onClick={() => setTab('killchain')}
            className={`cursor-pointer rounded-full px-3 py-1 font-medium transition ${
              tab === 'killchain' ? 'bg-white/15 text-white' : 'text-slate-400 hover:text-white'
            }`}
          >
            Kill-Chain Flow
          </button>
        </div>
      </div>

      {tab === 'stream' ? (
        <>
          <div className="rounded-2xl border border-white/10 bg-black/45 p-3">
            <svg viewBox={`0 0 ${width} ${height}`} className="h-48 w-full overflow-visible">
              <defs>
                <linearGradient id="real-risk-grad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={theme.accentHex} stopOpacity="0.32" />
                  <stop offset="100%" stopColor={theme.accentHex} stopOpacity="0" />
                </linearGradient>
              </defs>

              {[25, 50, 75].map((g) => {
                const y = height - padY - (g / 100) * (height - padY * 2);
                return (
                  <line
                    key={g}
                    x1={padX}
                    y1={y}
                    x2={width - padX}
                    y2={y}
                    stroke="rgba(148,163,184,0.12)"
                    strokeDasharray="4 4"
                  />
                );
              })}

              {riskLine.area && <path d={riskLine.area} fill="url(#real-risk-grad)" />}
              <path d={riskLine.d} fill="none" stroke={theme.accentHex} strokeWidth="2.5" strokeLinecap="round" />
              <path d={reqLine.d} fill="none" stroke="#2dd4bf" strokeWidth="2" strokeLinecap="round" />
              <path d={latLine.d} fill="none" stroke="#a855f7" strokeWidth="1.8" strokeDasharray="5 3" />

              {riskLine.coords.map((c, idx) => (
                <circle
                  key={idx}
                  cx={c.x}
                  cy={c.y}
                  r={hoverIdx === idx ? 5 : 2.8}
                  fill={theme.accentHex}
                  className="cursor-pointer"
                  onMouseEnter={() => setHoverIdx(idx)}
                  onMouseLeave={() => setHoverIdx(null)}
                />
              ))}
            </svg>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <div className="rounded-2xl border border-white/10 bg-black/35 px-3 py-2.5">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">Avg Risk</div>
              <div className="mt-0.5 font-mono text-lg font-bold" style={{ color: theme.accentHex }}>
                {activePoint.avg_risk}%
              </div>
            </div>
            <div className="rounded-2xl border border-white/10 bg-black/35 px-3 py-2.5">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">Requests (10s)</div>
              <div className="mt-0.5 font-mono text-lg font-bold text-teal-300">{activePoint.requests_10s}</div>
            </div>
            <div className="rounded-2xl border border-white/10 bg-black/35 px-3 py-2.5">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">API Latency</div>
              <div className="mt-0.5 font-mono text-lg font-bold text-violet-300">{activePoint.avg_latency_ms} ms</div>
            </div>
            <div className="rounded-2xl border border-white/10 bg-black/35 px-3 py-2.5">
              <div className="text-[10px] uppercase tracking-wider text-slate-400">Sample Time</div>
              <div className="mt-0.5 font-mono text-sm font-semibold text-slate-200">{activePoint.ts}</div>
            </div>
          </div>
        </>
      ) : (
        <div className="flex-1 space-y-2.5 overflow-y-auto rounded-2xl border border-white/10 bg-black/40 p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
            <ShieldAlert className="soc-accent-text h-4 w-4" />
            <span>{incidentTitle || 'Latest Correlated Attack Timeline'}</span>
          </div>
          {timeline.length === 0 ? (
            <p className="text-xs text-slate-400">No correlated attack steps recorded yet. Trigger a scan or attack simulation below.</p>
          ) : (
            timeline.map((step, i) => (
              <div key={i} className="flex items-start gap-3 rounded-xl border border-white/10 bg-white/5 p-3 text-xs">
                <span
                  className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full font-mono text-[11px] font-bold"
                  style={{ backgroundColor: 'var(--soc-accent-soft)', color: theme.accentHex }}
                >
                  {step.step || i + 1}
                </span>
                <div>
                  <div className="font-semibold text-white">{step.stage}</div>
                  <div className="text-slate-300">{step.description}</div>
                  {step.timestamp && <div className="mt-0.5 font-mono text-[10px] text-slate-500">{step.timestamp}</div>}
                </div>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};
