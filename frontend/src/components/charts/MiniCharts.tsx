import React from 'react';
import { useTheme } from '../../theme/ThemeContext';

export const MiniSparkBars: React.FC<{
  title: string;
  values: number[];
  suffix?: string;
}> = ({ title, values, suffix = '' }) => {
  const { theme } = useTheme();
  const safeVals = values.length > 0 ? values.slice(0, 12) : [10, 20, 15, 25];
  const maxVal = Math.max(1, ...safeVals);
  const latest = safeVals[safeVals.length - 1] ?? 0;

  return (
    <div className="soc-surface flex items-center justify-between gap-4 rounded-2xl border px-4 py-3 backdrop-blur-md">
      <div className="min-w-0">
        <div className="truncate text-[11px] font-medium text-slate-400">{title}</div>
        <div className="mt-0.5 font-mono text-lg font-bold text-white">
          {latest}
          {suffix}
        </div>
      </div>
      <div className="flex h-10 items-end gap-1">
        {safeVals.map((v, i) => (
          <div
            key={i}
            title={`${v}${suffix}`}
            className="w-2 rounded-t transition-all duration-300"
            style={{
              height: `${Math.max(18, Math.round((v / maxVal) * 100))}%`,
              backgroundColor: v >= 70 ? '#f43f5e' : v >= 40 ? '#f59e0b' : theme.accentHex,
              opacity: 0.45 + ((i + 1) / safeVals.length) * 0.55,
            }}
          />
        ))}
      </div>
    </div>
  );
};

export const MiniDonut: React.FC<{
  title: string;
  value: number;
  total: number;
  subtitle: string;
  color?: string;
}> = ({ title, value, total, subtitle, color }) => {
  const { theme } = useTheme();
  const strokeColor = color || theme.accentHex;
  const pct = total > 0 ? Math.round((value / total) * 100) : 0;
  const r = 18;
  const c = 2 * Math.PI * r;
  const offset = c - (pct / 100) * c;

  return (
    <div className="soc-surface flex items-center justify-between gap-3 rounded-2xl border px-4 py-3 backdrop-blur-md">
      <div className="min-w-0">
        <div className="truncate text-[11px] font-medium text-slate-400">{title}</div>
        <div className="mt-0.5 font-mono text-lg font-bold text-white">
          {value}
          <span className="text-xs font-normal text-slate-400"> / {total}</span>
        </div>
        <div className="truncate text-[10px] text-slate-400">{subtitle}</div>
      </div>
      <div className="relative h-12 w-12 shrink-0">
        <svg viewBox="0 0 44 44" className="h-full w-full -rotate-90">
          <circle cx="22" cy="22" r={r} fill="none" stroke="rgba(255,255,255,0.1)" strokeWidth="4" />
          <circle
            cx="22"
            cy="22"
            r={r}
            fill="none"
            stroke={strokeColor}
            strokeWidth="4"
            strokeDasharray={c}
            strokeDashoffset={offset}
            strokeLinecap="round"
          />
        </svg>
        <div className="absolute inset-0 flex items-center justify-center font-mono text-[10px] font-bold text-white">
          {pct}%
        </div>
      </div>
    </div>
  );
};

export const MiniCategoryBars: React.FC<{
  title: string;
  items: Array<{ label: string; count: number; color?: string }>;
}> = ({ title, items }) => {
  const { theme } = useTheme();
  const max = Math.max(1, ...items.map((i) => i.count));

  return (
    <div className="soc-surface rounded-2xl border px-4 py-3 backdrop-blur-md">
      <div className="mb-2 text-[11px] font-medium text-slate-400">{title}</div>
      <div className="space-y-1.5">
        {items.slice(0, 4).map((item) => (
          <div key={item.label} className="flex items-center gap-2 text-[11px]">
            <span className="w-24 truncate text-slate-300">{item.label}</span>
            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-white/10">
              <div
                className="h-full rounded-full transition-all duration-300"
                style={{
                  width: `${Math.max(8, Math.round((item.count / max) * 100))}%`,
                  backgroundColor: item.color || theme.accentHex,
                }}
              />
            </div>
            <span className="w-6 text-right font-mono text-slate-200">{item.count}</span>
          </div>
        ))}
      </div>
    </div>
  );
};
