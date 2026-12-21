import React from 'react';
import { useTheme } from '../../theme/ThemeContext';

export interface ReactorVector {
  id: string;
  label: string;
  count: number;
  risk: number; // 0..100
  subtitle: string;
}

interface Props {
  score: number;
  statusLabel: string;
  vectors: ReactorVector[];
  selectedVectorId: string;
  onSelectVector: (id: string) => void;
}

export const RiskReactor3D: React.FC<Props> = ({
  score,
  statusLabel,
  vectors,
  selectedVectorId,
  onSelectVector,
}) => {
  const { theme } = useTheme();
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const coreColor = clamped >= 70 ? '#f43f5e' : clamped >= 35 ? theme.accentHex : '#10b981';

  return (
    <div className="soc-surface relative flex h-full flex-col justify-between overflow-hidden rounded-3xl border p-6 shadow-[0_20px_50px_rgba(0,0,0,0.55)] backdrop-blur-xl">
      <div
        className="pointer-events-none absolute -top-24 -left-24 h-56 w-56 rounded-full opacity-20 blur-[80px]"
        style={{ backgroundColor: coreColor }}
      />

      <div className="relative z-10 flex items-center justify-between">
        <div>
          <span className="text-[11px] font-semibold uppercase tracking-widest text-slate-400">
            Live Risk Reactor
          </span>
          <h2 className="text-lg font-bold text-white">{statusLabel}</h2>
        </div>
        <span
          className="rounded-full border px-3 py-1 font-mono text-xs font-bold"
          style={{ borderColor: `${coreColor}66`, color: coreColor, backgroundColor: `${coreColor}18` }}
        >
          INDEX {clamped}/100
        </span>
      </div>

      {/* Central 3D Holographic Reactor Core */}
      <div className="perspective-1200 relative my-5 flex h-52 items-center justify-center">
        <div className="preserve-3d relative flex h-44 w-44 items-center justify-center">
          <div
            className="animate-ring-1 absolute h-44 w-44 rounded-full border-2"
            style={{ borderColor: `${coreColor}aa`, boxShadow: `0 0 28px ${coreColor}44` }}
          />
          <div
            className="animate-ring-2 absolute h-36 w-36 rounded-full border-2"
            style={{ borderColor: theme.ringColor }}
          />
          <div className="animate-ring-3 absolute h-28 w-28 rounded-full border border-white/25" />

          <div
            className="animate-float-3d flex h-24 w-24 flex-col items-center justify-center rounded-full border-2 bg-black/80 backdrop-blur-md"
            style={{ borderColor: coreColor, boxShadow: `0 0 36px ${coreColor}55` }}
          >
            <span className="font-mono text-3xl font-black" style={{ color: coreColor }}>
              {clamped}
            </span>
            <span className="text-[9px] font-semibold uppercase tracking-widest text-slate-400">
              RISK CORE
            </span>
          </div>
        </div>
      </div>

      {/* Clickable Vector Nodes */}
      <div className="relative z-10 grid grid-cols-2 gap-2">
        {vectors.map((v) => {
          const active = v.id === selectedVectorId;
          return (
            <button
              key={v.id}
              type="button"
              onClick={() => onSelectVector(v.id)}
              className={`cursor-pointer rounded-2xl border px-3 py-2.5 text-left transition ${
                active
                  ? 'bg-white/10 shadow-lg'
                  : 'border-white/10 bg-black/35 hover:border-white/25'
              }`}
              style={active ? { borderColor: theme.accentHex } : undefined}
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-white">{v.label}</span>
                <span className="font-mono text-xs font-bold" style={{ color: v.risk >= 60 ? '#fb7185' : theme.accentHex }}>
                  {v.count}
                </span>
              </div>
              <div className="mt-0.5 truncate text-[10px] text-slate-400">{v.subtitle}</div>
            </button>
          );
        })}
      </div>
    </div>
  );
};
