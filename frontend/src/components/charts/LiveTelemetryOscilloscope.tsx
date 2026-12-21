import React, { useEffect, useMemo, useState } from 'react';
import { Activity } from 'lucide-react';
import { useTheme } from '../../theme/ThemeContext';

export interface TelemetryStreamConfig {
  key: string;
  label: string;
  color: string;
  base: number;
  variance: number;
  unit: string;
}

interface Props {
  title?: string;
  streams: TelemetryStreamConfig[];
  externalBoost?: Record<string, number>;
}

const POINTS = 32;

export const LiveTelemetryOscilloscope: React.FC<Props> = ({
  title = 'Continuous Multi-Stream Telemetry Monitor',
  streams,
  externalBoost = {},
}) => {
  const { theme } = useTheme();
  const [paused, setPaused] = useState(false);
  const [hidden, setHidden] = useState<Record<string, boolean>>({});

  const [series, setSeries] = useState<Record<string, number[]>>(() => {
    const init: Record<string, number[]> = {};
    for (const s of streams) {
      init[s.key] = Array.from({ length: POINTS }, (_, idx) => {
        const wave = Math.sin(idx * 0.45) * s.variance * 0.5;
        return Math.max(2, Math.min(100, Math.round(s.base + wave + (Math.random() - 0.5) * s.variance)));
      });
    }
    return init;
  });

  useEffect(() => {
    if (paused) return;
    const id = setInterval(() => {
      setSeries((prev) => {
        const next: Record<string, number[]> = {};
        for (const s of streams) {
          const arr = prev[s.key] || Array(POINTS).fill(s.base);
          const last = arr[arr.length - 1] ?? s.base;
          const boost = externalBoost[s.key] ?? 0;
          const target = Math.max(2, Math.min(98, s.base + boost));
          const drift = (target - last) * 0.25 + (Math.random() - 0.5) * s.variance;
          const val = Math.max(2, Math.min(100, Math.round(last + drift)));
          next[s.key] = [...arr.slice(1), val];
        }
        return next;
      });
    }, 900);
    return () => clearInterval(id);
  }, [paused, streams, externalBoost]);

  const width = 680;
  const height = 200;
  const padX = 12;
  const padY = 16;

  const paths = useMemo(() => {
    return streams.map((s) => {
      const vals = series[s.key] || [];
      const coords = vals.map((v, idx) => {
        const x = padX + (idx / Math.max(1, POINTS - 1)) * (width - padX * 2);
        const y = height - padY - (v / 100) * (height - padY * 2);
        return { x, y, v };
      });
      const linePath = coords.map((c, idx) => `${idx === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
      const areaPath =
        coords.length > 0
          ? `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(height - padY).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(height - padY).toFixed(1)} Z`
          : '';
      return {
        stream: s,
        coords,
        linePath,
        areaPath,
        latest: vals[vals.length - 1] ?? s.base,
        peak: vals.length ? Math.max(...vals) : s.base,
      };
    });
  }, [series, streams]);

  return (
    <div className="soc-surface relative overflow-hidden rounded-2xl border p-5 shadow-[0_14px_35px_rgba(0,0,0,0.45)] backdrop-blur-md">
      <div
        className="pointer-events-none absolute inset-x-0 top-0 h-px opacity-60"
        style={{ background: 'linear-gradient(90deg, transparent, var(--soc-accent), transparent)' }}
      />
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <span
            className="flex h-7 w-7 items-center justify-center rounded-lg border"
            style={{ borderColor: 'var(--soc-border)', backgroundColor: 'var(--soc-accent-soft)' }}
          >
            <Activity className="soc-accent-text h-4 w-4" />
          </span>
          <div>
            <h3 className="text-base font-semibold text-white">{title}</h3>
            <p className="text-[11px] text-slate-400">Live sliding-window pulse across all active defense channels</p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
            <span className={`h-2 w-2 rounded-full bg-emerald-400 ${paused ? '' : 'animate-ping'}`} />
            {paused ? 'Paused' : 'Live 0.9s'}
          </span>
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            className="cursor-pointer rounded-lg border border-white/10 bg-white/5 px-2.5 py-1 text-[11px] text-slate-300 hover:border-white/25 hover:text-white"
          >
            {paused ? 'Resume' : 'Pause'}
          </button>
        </div>
      </div>

      {/* Live Waveform SVG */}
      <div className="rounded-xl border border-white/10 bg-black/40 p-2">
        <svg viewBox={`0 0 ${width} ${height}`} className="h-48 w-full overflow-visible">
          <defs>
            {streams.map((s) => (
              <linearGradient key={s.key} id={`grad-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={s.color} stopOpacity="0.28" />
                <stop offset="100%" stopColor={s.color} stopOpacity="0.0" />
              </linearGradient>
            ))}
          </defs>

          {/* Horizontal reference gridlines */}
          {[20, 40, 60, 80].map((pct) => {
            const y = height - padY - (pct / 100) * (height - padY * 2);
            return (
              <g key={pct}>
                <line x1={padX} y1={y} x2={width - padX} y2={y} stroke="rgba(148,163,184,0.12)" strokeDasharray="4 4" />
                <text x={padX + 2} y={y - 3} fill="rgba(148,163,184,0.45)" fontSize="9" fontFamily="monospace">
                  {pct}
                </text>
              </g>
            );
          })}

          {paths.map(({ stream, coords, linePath, areaPath }) => {
            if (hidden[stream.key]) return null;
            const last = coords[coords.length - 1];
            return (
              <g key={stream.key}>
                <path d={areaPath} fill={`url(#grad-${stream.key})`} />
                <path
                  d={linePath}
                  fill="none"
                  stroke={stream.color}
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
                {last && (
                  <>
                    <circle cx={last.x} cy={last.y} r="6" fill={stream.color} opacity="0.25" />
                    <circle cx={last.x} cy={last.y} r="3.2" fill={stream.color} />
                  </>
                )}
              </g>
            );
          })}
        </svg>
      </div>

      {/* Interactive Stream Pills */}
      <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
        {paths.map(({ stream, latest, peak }) => {
          const isHidden = Boolean(hidden[stream.key]);
          return (
            <button
              key={stream.key}
              type="button"
              onClick={() => setHidden((h) => ({ ...h, [stream.key]: !h[stream.key] }))}
              className={`cursor-pointer rounded-xl border px-3 py-2 text-left transition ${
                isHidden
                  ? 'border-white/5 bg-black/20 opacity-45'
                  : 'border-white/10 bg-black/40 hover:border-white/25'
              }`}
              style={!isHidden ? { boxShadow: `inset 0 2px 0 ${stream.color}` } : undefined}
            >
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span className="flex items-center gap-1.5 font-medium text-slate-200">
                  <span className="h-2 w-2 rounded-full" style={{ backgroundColor: stream.color }} />
                  {stream.label}
                </span>
                <span className="font-mono text-[10px]">pk {peak}</span>
              </div>
              <div className="mt-1 font-mono text-base font-bold text-white" style={!isHidden ? { color: theme.accentHex === stream.color ? theme.accentHex : stream.color } : undefined}>
                {latest} <span className="text-[11px] font-normal text-slate-400">{stream.unit}</span>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
};
