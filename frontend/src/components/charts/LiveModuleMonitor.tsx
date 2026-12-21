import React, { useEffect, useState } from 'react';
import { Cpu } from 'lucide-react';
import { useTheme } from '../../theme/ThemeContext';

export interface MonitoredSubsystem {
  name: string;
  role: string;
  baseLoad: number;
  latencyMs: number;
}

interface Props {
  title?: string;
  subsystems: MonitoredSubsystem[];
}

export const LiveModuleMonitor: React.FC<Props> = ({
  title = 'Continuous Subsystem Pulse & Equalizer',
  subsystems,
}) => {
  const { theme } = useTheme();
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const id = setInterval(() => setTick((t) => t + 1), 1100);
    return () => clearInterval(id);
  }, []);

  return (
    <div className="soc-surface relative overflow-hidden rounded-2xl border p-5 shadow-[0_14px_35px_rgba(0,0,0,0.45)] backdrop-blur-md">
      <div
        className="pointer-events-none absolute inset-x-0 top-0 h-px opacity-60"
        style={{ background: 'linear-gradient(90deg, transparent, var(--soc-accent), transparent)' }}
      />
      <div className="mb-4 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Cpu className="soc-accent-text h-4 w-4" />
          <h3 className="text-base font-semibold text-white">{title}</h3>
        </div>
        <span className="font-mono text-[11px] text-emerald-300">All Engines Active</span>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {subsystems.map((sub, idx) => {
          const jitter = Math.round(Math.sin(tick * 0.9 + idx * 1.4) * 9 + (Math.cos(tick + idx) * 4));
          const load = Math.max(12, Math.min(96, sub.baseLoad + jitter));
          const lat = Math.max(4, sub.latencyMs + (jitter % 5));
          const bars = Array.from({ length: 10 }, (_, b) => {
            const h = Math.max(20, Math.min(100, load + Math.round(Math.sin(tick + b + idx) * 24)));
            return h;
          });

          return (
            <div key={sub.name} className="rounded-xl border border-white/10 bg-black/40 p-3.5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-white">{sub.name}</div>
                  <div className="text-[11px] text-slate-400">{sub.role}</div>
                </div>
                <span className="font-mono text-xs font-bold" style={{ color: theme.accentHex }}>
                  {load}%
                </span>
              </div>

              {/* Animated mini equalizer bars */}
              <div className="mt-3 flex h-8 items-end gap-1">
                {bars.map((bh, bIdx) => (
                  <div
                    key={bIdx}
                    className="flex-1 rounded-sm transition-all duration-500"
                    style={{
                      height: `${bh}%`,
                      backgroundColor: bIdx >= 8 ? 'var(--soc-accent-2)' : theme.accentHex,
                      opacity: 0.45 + (bIdx / 10) * 0.55,
                    }}
                  />
                ))}
              </div>

              <div className="mt-2 flex items-center justify-between text-[10px] font-mono text-slate-400">
                <span>STATUS: RUNNING</span>
                <span>{lat} ms</span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
