import React from 'react';

interface CardProps {
  title?: string;
  subtitle?: string;
  action?: React.ReactNode;
  className?: string;
  /** Kept for caller compatibility; cards stay stationary for stable interaction. */
  interactive3D?: boolean;
  children: React.ReactNode;
}

export const Card: React.FC<CardProps> = ({
  title,
  subtitle,
  action,
  className = '',
  children,
}) => (
  <div
    className={`soc-surface relative overflow-hidden rounded-2xl border p-5 shadow-[0_14px_35px_rgba(0,0,0,0.45)] backdrop-blur-md transition-colors ${className}`}
  >
    <div
      className="pointer-events-none absolute inset-x-0 top-0 h-px opacity-60"
      style={{ background: 'linear-gradient(90deg, transparent, var(--soc-accent), transparent)' }}
    />
    {(title || action) && (
      <div className="mb-4 flex items-start justify-between gap-4">
        <div>
          {title && <h3 className="text-base font-semibold text-slate-100">{title}</h3>}
          {subtitle && <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>}
        </div>
        {action}
      </div>
    )}
    {children}
  </div>
);
