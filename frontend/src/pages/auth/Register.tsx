import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowRight, Lock, Mail, ShieldCheck, User } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { useTheme } from '../../theme/ThemeContext';
import { Alert } from '../../components/UI/Alert';
import { ThemeSwitcher } from '../../components/common/ThemeSwitcher';
import { Cyber3DScene } from '../../components/visuals/Cyber3DScene';

export const Register: React.FC = () => {
  const { register } = useAuth();
  const { theme } = useTheme();
  const navigate = useNavigate();
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      await register(email, fullName, password, 'INDIVIDUAL_USER');
      navigate('/personal');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setSubmitting(false);
    }
  };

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
              <ShieldCheck className="soc-accent-text h-6 w-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">Create Protection Account</h1>
              <p className="text-xs text-slate-400">Personal URL, Gmail &amp; File Shield</p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            {error && <Alert variant="error" message={error} />}
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Full Name</label>
              <div className="relative">
                <User className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
                <input
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Mercer"
                  className="w-full rounded-xl border border-white/15 bg-black/45 py-2.5 pr-3 pl-9 text-sm text-white focus:border-white/40 focus:outline-none"
                />
              </div>
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Email</label>
              <div className="relative">
                <Mail className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@domain.com"
                  className="w-full rounded-xl border border-white/15 bg-black/45 py-2.5 pr-3 pl-9 text-sm text-white focus:border-white/40 focus:outline-none"
                />
              </div>
            </div>
            <div>
              <label className="mb-1.5 block text-xs font-medium text-slate-300">Password (min 6 characters)</label>
              <div className="relative">
                <Lock className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
                <input
                  type="password"
                  minLength={6}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-xl border border-white/15 bg-black/45 py-2.5 pr-3 pl-9 text-sm text-white focus:border-white/40 focus:outline-none"
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="soc-btn-primary flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-sm font-bold transition-opacity hover:opacity-95"
            >
              <span>{submitting ? 'Creating Account...' : 'Activate Personal Shield'}</span>
              <ArrowRight className="h-4 w-4" />
            </button>
          </form>

          <p className="mt-5 text-center text-xs text-slate-400">
            Already registered?{' '}
            <Link to="/login" className="soc-accent-text font-semibold hover:underline">
              Sign in
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
};
