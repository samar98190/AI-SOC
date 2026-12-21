import React, { useEffect, useRef } from 'react';
import { Radar } from 'lucide-react';
import { useTheme } from '../../theme/ThemeContext';

export interface RadarSector {
  label: string;
  load: number; // 0..100
  status: 'SAFE' | 'WATCH' | 'ALERT';
}

interface Props {
  title?: string;
  sectors: RadarSector[];
}

export const ThreatRadarSweep: React.FC<Props> = ({
  title = '360° Live Threat Radar Scope',
  sectors,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const { theme } = useTheme();
  const themeRef = useRef(theme);
  themeRef.current = theme;
  const sectorsRef = useRef(sectors);
  sectorsRef.current = sectors;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animId = 0;
    let angle = 0;
    const size = 250;
    canvas.width = size;
    canvas.height = size;
    const cx = size / 2;
    const cy = size / 2;
    const maxR = 102;

    const blips = Array.from({ length: 10 }, (_, idx) => ({
      ang: (idx / 10) * Math.PI * 2 + 0.3,
      dist: 0.3 + ((idx * 17) % 60) / 100,
      threat: idx % 3 === 0,
      pulse: 0,
    }));

    function draw() {
      if (!ctx) return;
      const t = themeRef.current;
      const currentSectors = sectorsRef.current;
      ctx.clearRect(0, 0, size, size);

      angle = (angle + 0.025) % (Math.PI * 2);

      // Concentric radar rings
      for (let r = 1; r <= 4; r++) {
        ctx.beginPath();
        ctx.arc(cx, cy, (maxR / 4) * r, 0, Math.PI * 2);
        ctx.strokeStyle = `rgba(${t.particleRgb}, 0.18)`;
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // Crosshairs
      ctx.strokeStyle = `rgba(${t.particleRgb}, 0.14)`;
      ctx.beginPath();
      ctx.moveTo(cx - maxR, cy);
      ctx.lineTo(cx + maxR, cy);
      ctx.moveTo(cx, cy - maxR);
      ctx.lineTo(cx, cy + maxR);
      ctx.stroke();

      // Rotating radar sweep wedge
      for (let s = 0; s < 18; s++) {
        const a0 = angle - s * 0.035;
        const a1 = a0 - 0.04;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, maxR, a1, a0);
        ctx.closePath();
        ctx.fillStyle = `rgba(${t.wireRgb}, ${(1 - s / 18) * 0.24})`;
        ctx.fill();
      }

      // Leading sweep line
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(angle) * maxR, cy + Math.sin(angle) * maxR);
      ctx.strokeStyle = t.accentHex;
      ctx.lineWidth = 1.8;
      ctx.stroke();

      // Sector polygon connecting live loads
      if (currentSectors.length >= 3) {
        ctx.beginPath();
        currentSectors.forEach((sec, i) => {
          const a = (i / currentSectors.length) * Math.PI * 2 - Math.PI / 2;
          const r = Math.max(18, (Math.min(100, sec.load) / 100) * maxR);
          const px = cx + Math.cos(a) * r;
          const py = cy + Math.sin(a) * r;
          if (i === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        });
        ctx.closePath();
        ctx.fillStyle = `rgba(${t.wireRgb}, 0.16)`;
        ctx.fill();
        ctx.strokeStyle = t.accentHex;
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }

      // Pulsing blips activated as sweep passes
      for (const b of blips) {
        const diff = Math.abs(((angle - b.ang + Math.PI * 3) % (Math.PI * 2)) - Math.PI);
        if (diff < 0.12) b.pulse = 1;
        b.pulse = Math.max(0.18, b.pulse * 0.975);
        const bx = cx + Math.cos(b.ang) * (b.dist * maxR);
        const by = cy + Math.sin(b.ang) * (b.dist * maxR);
        ctx.fillStyle = b.threat
          ? `rgba(244, 63, 94, ${b.pulse})`
          : `rgba(${t.particleRgb}, ${b.pulse})`;
        ctx.beginPath();
        ctx.arc(bx, by, b.threat ? 3.5 : 2.6, 0, Math.PI * 2);
        ctx.fill();
      }

      // Center core dot
      ctx.fillStyle = t.accentHex;
      ctx.beginPath();
      ctx.arc(cx, cy, 3.5, 0, Math.PI * 2);
      ctx.fill();

      animId = requestAnimationFrame(draw);
    }

    draw();
    return () => cancelAnimationFrame(animId);
  }, []);

  return (
    <div className="soc-surface relative overflow-hidden rounded-2xl border p-5 shadow-[0_14px_35px_rgba(0,0,0,0.45)] backdrop-blur-md">
      <div
        className="pointer-events-none absolute inset-x-0 top-0 h-px opacity-60"
        style={{ background: 'linear-gradient(90deg, transparent, var(--soc-accent), transparent)' }}
      />
      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Radar className="soc-accent-text h-4 w-4" />
          <h3 className="text-base font-semibold text-white">{title}</h3>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-wider text-slate-400">Continuous Sweep</span>
      </div>

      <div className="flex flex-col items-center gap-4 sm:flex-row">
        <canvas ref={canvasRef} className="shrink-0 rounded-full border border-white/10 bg-black/45" />
        <div className="w-full space-y-2">
          {sectors.map((sec) => {
            const pill =
              sec.status === 'ALERT'
                ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                : sec.status === 'WATCH'
                ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
            return (
              <div key={sec.label} className="rounded-xl border border-white/10 bg-black/35 px-3 py-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-slate-200">{sec.label}</span>
                  <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${pill}`}>{sec.status}</span>
                </div>
                <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-white/10">
                  <div
                    className="h-full rounded-full transition-all duration-500"
                    style={{
                      width: `${Math.min(100, Math.max(8, sec.load))}%`,
                      backgroundColor: sec.status === 'ALERT' ? '#f43f5e' : theme.accentHex,
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
