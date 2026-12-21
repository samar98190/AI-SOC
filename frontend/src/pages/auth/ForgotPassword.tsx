import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { KeyRound, Mail } from 'lucide-react';
import { useTheme } from '../../theme/ThemeContext';
import { Alert } from '../../components/UI/Alert';
import { ThemeSwitcher } from '../../components/common/ThemeSwitcher';
import { Cyber3DScene } from '../../components/visuals/Cyber3DScene';

export const ForgotPassword: React.FC = () => {
  const { theme } = useTheme();
  const [email, setEmail] = useState('');
  const [sent, setSent] = useState(false);

  return (
    <div className="relative min-h-screen overflow-hidden text-slate-100" style={{ backgroundColor: 'var(--soc-bg)' }}>
      <Cyber3DScene />
      <div
        className="pointer-events-none fixed inset-0 z-[1]"
        style={{ background: 'radial-gradient(circle at center, transparent 25%, rgba(5, 3, 12, 0.86) 100%)' }}
      />

      <div className="relative z-20 mx-auto flex max-w-7xl items-center justify-between px-6 pt-5">
        <Link to="/login" className="text-xs font-semibold tracking-wider text-slate-300 uppercase hover:text-white">
          &larr; Back to Sign In
        </Link>
        <ThemeSwitcher />
      </div>

      <div className="relative z-10 mx-auto flex min-h-[calc(100vh-4rem)] max-w-md items-center justify-center px-4 py-8">
        <div
          className="soc-surface relative w-full overflow-hidden rounded-3xl border p-7 shadow-[0_25px_70px_rgba(0,0,0,0.75)] backdrop-blur-xl"
          style={{ borderColor: 'var(--soc-border)' }}
        >
          <div
            className="absolute inset-x-0 top-0 h-1"
            style={{ background: `linear-gradient(90deg, ${theme.accentHex}, var(--soc-accent-2))` }}
          />
          <div className="mb-5 flex items-center gap-3">
            <div
              className="flex h-11 w-11 items-center justify-center rounded-2xl border"
              style={{ borderColor: theme.accentHex, backgroundColor: 'var(--soc-accent-soft)' }}
            >
              <KeyRound className="soc-accent-text h-5 w-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">Reset Operator Access</h1>
              <p className="text-xs text-slate-400">Contact your Org Admin or enter account email</p>
            </div>
          </div>

          {sent ? (
            <Alert variant="success" message={`If ${email} exists, password reset instructions have been queued.`} />
          ) : (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setSent(true);
              }}
              className="space-y-4"
            >
              <div className="relative">
                <Mail className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
                <input
                  type="email"
                  required
                  placeholder="you@domain.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full rounded-xl border border-white/15 bg-black/45 py-2.5 pr-3 pl-9 text-sm text-white focus:border-white/40 focus:outline-none"
                />
              </div>
              <button
                type="submit"
                className="soc-btn-primary w-full cursor-pointer rounded-xl px-4 py-2.5 text-sm font-bold transition"
              >
                Request Reset
              </button>
            </form>
          )}
          <div className="mt-5 text-center text-xs">
            <Link to="/login" className="soc-accent-text font-semibold hover:underline">
              Return to Sign In
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
};
