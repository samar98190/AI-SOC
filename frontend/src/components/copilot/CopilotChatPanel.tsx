import React, { useEffect, useRef, useState } from 'react';
import { BookOpen, Bot, Send, Shield, Sparkles, User as UserIcon } from 'lucide-react';
import { api } from '../../services/api';
import { useAuth } from '../../auth/AuthContext';
import { Badge } from '../UI/Badge';

export interface RagSource {
  id: string;
  title: string;
  score: number;
  excerpt: string;
}

export interface InlineFindingUrl {
  url: string;
  classification: string;
  risk_score_100: number;
  advisory: string;
}

export interface InlineFindingTI {
  indicator: string;
  reputation: string;
  threat_type?: string;
  country?: string;
}

export interface CopilotResponse {
  reply: string;
  mode: 'personal' | 'enterprise';
  rag_sources: RagSource[];
  inline_findings: {
    urls: InlineFindingUrl[];
    ips: InlineFindingTI[];
    domains: InlineFindingTI[];
  };
  live_context: Record<string, unknown>;
  suggested_followups: string[];
}

export interface ChatTurn {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  meta?: CopilotResponse;
}

interface IncidentSummary {
  id: number;
  incident_code: string;
  title: string;
  severity: string;
}

interface SuggestionsResponse {
  mode: 'personal' | 'enterprise';
  context: Record<string, unknown>;
  suggestions: string[];
}

/** Render bold (**text**) and inline code (`text`) safely without dangerouslySetInnerHTML. */
function renderInlineTokens(text: string): React.ReactNode[] {
  const parts = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, idx) => {
    if (part.startsWith('**') && part.endsWith('**')) {
      return (
        <strong key={idx} className="font-semibold text-white">
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith('`') && part.endsWith('`')) {
      return (
        <code key={idx} className="rounded bg-black/45 px-1.5 py-0.5 font-mono text-[11px] text-cyan-300">
          {part.slice(1, -1)}
        </code>
      );
    }
    return <React.Fragment key={idx}>{part}</React.Fragment>;
  });
}

function FormattedReply({ text }: { text: string }) {
  const lines = text.split('\n');
  return (
    <div className="space-y-1.5 text-xs leading-relaxed text-slate-200 sm:text-sm">
      {lines.map((line, i) => {
        const trimmed = line.trim();
        if (!trimmed) return <div key={i} className="h-1" />;
        if (trimmed.startsWith('### ')) {
          return (
            <div key={i} className="soc-accent-text pt-1 text-xs font-bold uppercase tracking-wider">
              {trimmed.slice(4)}
            </div>
          );
        }
        if (trimmed.startsWith('- ')) {
          return (
            <div key={i} className="flex gap-2 pl-1">
              <span className="soc-accent-text select-none">•</span>
              <span>{renderInlineTokens(trimmed.slice(2))}</span>
            </div>
          );
        }
        return <p key={i}>{renderInlineTokens(trimmed)}</p>;
      })}
    </div>
  );
}

interface CopilotChatPanelProps {
  compact?: boolean;
  onContextUpdate?: (ctx: Record<string, unknown>, suggestions: string[]) => void;
  externalPrompt?: { text: string; nonce: number } | null;
}

export const CopilotChatPanel: React.FC<CopilotChatPanelProps> = ({
  compact = false,
  onContextUpdate,
  externalPrompt,
}) => {
  const { user } = useAuth();
  const isEnterprise = Boolean(
    user && ['SUPER_ADMIN', 'ORGANIZATION_ADMIN', 'SECURITY_ANALYST'].includes(user.role),
  );

  const [messages, setMessages] = useState<ChatTurn[]>([
    {
      id: 'welcome',
      role: 'assistant',
      content: isEnterprise
        ? '### AI-SOC Enterprise Copilot Ready\nAsk about active incidents, paste suspicious URLs/IPs/domains for Threat Intel enrichment, or query MITRE ATT&CK & SOP playbooks.'
        : '### AI-SOC Personal Shield Copilot Ready\nAsk about your recent scans and alerts, paste any suspicious website link to inspect it live, or ask phishing safety questions.',
    },
  ]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const bottomRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    api
      .get<SuggestionsResponse>('/api/copilot/suggestions')
      .then((res) => {
        setSuggestions(res.suggestions);
        onContextUpdate?.(res.context, res.suggestions);
      })
      .catch(() => {});

    if (isEnterprise) {
      api
        .get<IncidentSummary[]>('/api/incidents/')
        .then((list) => setIncidents(list))
        .catch(() => {});
    }
  }, [isEnterprise]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, sending]);

  const sendMessage = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || sending) return;

    setError('');
    const userTurn: ChatTurn = { id: `u-${Date.now()}`, role: 'user', content: trimmed };
    const nextHistory = [...messages, userTurn];
    setMessages(nextHistory);
    setInput('');
    setSending(true);

    try {
      const resp = await api.post<CopilotResponse>('/api/copilot/chat', {
        message: trimmed,
        incident_id: selectedIncidentId ? Number(selectedIncidentId) : null,
        history: nextHistory
          .filter((m) => m.id !== 'welcome')
          .slice(-6)
          .map((m) => ({ role: m.role, content: m.content.slice(0, 800) })),
      });
      const botTurn: ChatTurn = {
        id: `a-${Date.now()}`,
        role: 'assistant',
        content: resp.reply,
        meta: resp,
      };
      setMessages((prev) => [...prev, botTurn]);
      onContextUpdate?.(resp.live_context, resp.suggested_followups);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Copilot request failed');
    } finally {
      setSending(false);
    }
  };

  useEffect(() => {
    if (externalPrompt?.text) {
      sendMessage(externalPrompt.text);
    }
  }, [externalPrompt?.nonce]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    sendMessage(input);
  };

  return (
    <div className="flex h-full flex-col">
      {isEnterprise && (
        <div
          className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3 py-2"
          style={{ borderColor: 'var(--soc-border)', backgroundColor: 'rgba(0,0,0,0.28)' }}
        >
          <span className="flex items-center gap-1.5 text-xs font-medium text-slate-300">
            <Shield className="soc-accent-text h-3.5 w-3.5" />
            Incident Scope
          </span>
          <select
            value={selectedIncidentId}
            onChange={(e) => setSelectedIncidentId(e.target.value)}
            className="max-w-xs rounded-lg border border-white/15 bg-black/50 px-2.5 py-1 text-xs text-slate-100 focus:outline-none"
          >
            <option value="">All Organization Telemetry</option>
            {incidents.map((inc) => (
              <option key={inc.id} value={String(inc.id)}>
                {inc.incident_code} — {inc.severity} ({inc.title.slice(0, 36)})
              </option>
            ))}
          </select>
        </div>
      )}

      <div
        className={`flex-1 space-y-3 overflow-y-auto pr-1 ${
          compact ? 'max-h-[420px] min-h-[280px]' : 'min-h-[380px] max-h-[540px]'
        }`}
      >
        {messages.map((turn) => {
          const isUser = turn.role === 'user';
          return (
            <div key={turn.id} className={`flex gap-2.5 ${isUser ? 'justify-end' : 'justify-start'}`}>
              {!isUser && (
                <div
                  className="mt-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border"
                  style={{ borderColor: 'var(--soc-border)', backgroundColor: 'var(--soc-accent-soft)' }}
                >
                  <Bot className="soc-accent-text h-4 w-4" />
                </div>
              )}

              <div
                className={`max-w-[86%] rounded-2xl border px-3.5 py-2.5 ${
                  isUser ? 'border-white/20 bg-white/10 text-white' : 'soc-surface'
                }`}
              >
                {isUser ? (
                  <p className="text-xs leading-relaxed sm:text-sm">{turn.content}</p>
                ) : (
                  <>
                    <FormattedReply text={turn.content} />

                    {turn.meta?.inline_findings?.urls?.length ? (
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {turn.meta.inline_findings.urls.map((u) => (
                          <div
                            key={u.url}
                            className="flex items-center gap-1.5 rounded-lg border border-white/10 bg-black/35 px-2 py-1 text-[11px]"
                          >
                            <Badge label={u.classification} />
                            <span className="font-mono text-slate-300">{u.risk_score_100}/100</span>
                          </div>
                        ))}
                      </div>
                    ) : null}

                    {turn.meta?.rag_sources?.length ? (
                      <div className="mt-2.5 border-t border-white/10 pt-2">
                        <div className="mb-1 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                          <BookOpen className="h-3 w-3" />
                          Grounded Playbook Sources
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {turn.meta.rag_sources.map((src) => (
                            <span
                              key={src.id}
                              className="rounded-md border border-white/10 bg-black/35 px-2 py-0.5 text-[10px] text-slate-300"
                              title={src.excerpt}
                            >
                              {src.title} ({Math.round(src.score * 100) / 100})
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    {turn.meta?.suggested_followups?.length ? (
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {turn.meta.suggested_followups.map((fp) => (
                          <button
                            key={fp}
                            type="button"
                            onClick={() => sendMessage(fp)}
                            className="cursor-pointer rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-[11px] text-slate-300 transition-colors hover:border-white/30 hover:text-white"
                          >
                            {fp}
                          </button>
                        ))}
                      </div>
                    ) : null}
                  </>
                )}
              </div>

              {isUser && (
                <div className="mt-1 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-white/15 bg-white/10">
                  <UserIcon className="h-4 w-4 text-slate-200" />
                </div>
              )}
            </div>
          );
        })}

        {sending && (
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Sparkles className="soc-accent-text h-3.5 w-3.5 animate-pulse" />
            <span>Analyzing telemetry, Threat Intel &amp; RAG playbooks...</span>
          </div>
        )}
        <div ref={bottomRef} />
      </div>

      {compact && suggestions.length > 0 && messages.length <= 1 && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {suggestions.slice(0, 3).map((s) => (
            <button
              key={s}
              type="button"
              onClick={() => sendMessage(s)}
              className="cursor-pointer rounded-lg border border-white/10 bg-white/5 px-2.5 py-1 text-left text-[11px] text-slate-300 transition-colors hover:border-white/30 hover:text-white"
            >
              {s}
            </button>
          ))}
        </div>
      )}

      {error && (
        <div className="mt-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs text-rose-200">
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit} className="mt-3 flex gap-2 border-t border-white/10 pt-3">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about alerts, incidents, MITRE, or paste a URL / IP..."
          disabled={sending}
          className="flex-1 rounded-xl border border-white/15 bg-black/45 px-3 py-2 text-xs text-white placeholder-slate-500 focus:border-white/40 focus:outline-none sm:text-sm"
        />
        <button
          type="submit"
          disabled={sending || !input.trim()}
          className="soc-btn-primary inline-flex cursor-pointer items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-bold transition-opacity hover:opacity-95 disabled:opacity-50"
        >
          <Send className="h-3.5 w-3.5" />
          <span>Ask</span>
        </button>
      </form>
    </div>
  );
};
