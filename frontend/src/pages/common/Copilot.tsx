import React, { useState } from 'react';
import { Bot, ShieldAlert, Sparkles } from 'lucide-react';
import { useAuth } from '../../auth/AuthContext';
import { Card } from '../../components/UI/Card';
import { CopilotChatPanel } from '../../components/copilot/CopilotChatPanel';

export const Copilot: React.FC = () => {
  const { user } = useAuth();
  const isPersonal = user?.role === 'INDIVIDUAL_USER' || user?.role === 'EMPLOYEE';
  const [liveCtx, setLiveCtx] = useState<Record<string, unknown>>({});
  const [prompts, setPrompts] = useState<string[]>([]);
  const [externalPrompt, setExternalPrompt] = useState<{ text: string; nonce: number } | null>(null);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-white">
            <Bot className="soc-accent-text h-6 w-6" />
            <span>AI SOC Copilot</span>
          </h1>
          <p className="mt-1 text-xs text-slate-400">
            {isPersonal
              ? 'Evidence-grounded Personal Shield assistant for URL checks, phishing guidance, and scan summaries'
              : 'Evidence-grounded SOC analyst assistant with live incidents, Threat Intel IOC lookup, and RAG playbooks'}
          </p>
        </div>
        <span
          className="inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold"
          style={{ borderColor: 'var(--soc-border)', backgroundColor: 'var(--soc-accent-soft)' }}
        >
          <Sparkles className="soc-accent-text h-3.5 w-3.5" />
          <span>{isPersonal ? 'Personal Guard Mode' : 'Enterprise SOC Mode'}</span>
        </span>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="lg:col-span-8">
          <Card title="Interactive Security Assistant" subtitle="Grounded in live database telemetry, ML detectors & MITRE SOPs">
            <CopilotChatPanel
              externalPrompt={externalPrompt}
              onContextUpdate={(ctx, nextSuggestions) => {
                setLiveCtx(ctx);
                if (nextSuggestions.length) setPrompts(nextSuggestions);
              }}
            />
          </Card>
        </div>

        <div className="space-y-5 lg:col-span-4">
          <Card title="Live Context Snapshot" subtitle="Telemetry currently visible to Copilot">
            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between rounded-xl border border-white/10 bg-black/30 px-3 py-2">
                <span className="text-slate-400">Open Alerts</span>
                <span className="font-mono font-bold text-white">{String(liveCtx.open_alerts ?? 0)}</span>
              </div>
              {isPersonal ? (
                <div className="flex items-center justify-between rounded-xl border border-white/10 bg-black/30 px-3 py-2">
                  <span className="text-slate-400">Recent Risky Scans</span>
                  <span className="font-mono font-bold text-amber-300">{String(liveCtx.risky_scans ?? 0)}</span>
                </div>
              ) : (
                <>
                  <div className="flex items-center justify-between rounded-xl border border-white/10 bg-black/30 px-3 py-2">
                    <span className="text-slate-400">Active Incidents</span>
                    <span className="font-mono font-bold text-cyan-300">{String(liveCtx.open_incidents ?? 0)}</span>
                  </div>
                  <div className="flex items-center justify-between rounded-xl border border-white/10 bg-black/30 px-3 py-2">
                    <span className="text-slate-400">High / Critical Alerts</span>
                    <span className="font-mono font-bold text-rose-300">
                      {String(liveCtx.high_critical_alerts ?? 0)}
                    </span>
                  </div>
                </>
              )}
            </div>
          </Card>

          <Card title="Suggested Prompts" subtitle="Click any prompt to query Copilot">
            <div className="space-y-2">
              {prompts.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => setExternalPrompt({ text: p, nonce: Date.now() })}
                  className="flex w-full cursor-pointer items-start gap-2 rounded-xl border border-white/10 bg-white/5 px-3 py-2 text-left text-xs text-slate-200 transition-colors hover:border-white/30 hover:bg-white/10"
                >
                  <ShieldAlert className="soc-accent-text mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{p}</span>
                </button>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
};
