import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import { Bot, Maximize2, X } from 'lucide-react';
import { CopilotChatPanel } from './CopilotChatPanel';

export const CopilotDrawer: React.FC = () => {
  const [open, setOpen] = useState(false);

  return (
    <>
      {!open && (
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="soc-btn-primary fixed right-5 bottom-5 z-40 flex cursor-pointer items-center gap-2 rounded-full px-4 py-2.5 text-xs font-bold shadow-[0_12px_30px_rgba(0,0,0,0.65)] transition-opacity hover:opacity-95"
        >
          <Bot className="h-4 w-4" />
          <span>AI Copilot</span>
        </button>
      )}

      {open && (
        <div
          className="fixed right-4 bottom-4 z-50 flex w-[94vw] max-w-md flex-col rounded-2xl border p-4 shadow-[0_24px_70px_rgba(0,0,0,0.85)] backdrop-blur-xl"
          style={{ backgroundColor: 'rgba(10, 8, 22, 0.96)', borderColor: 'var(--soc-border)' }}
        >
          <div className="mb-3 flex items-center justify-between border-b border-white/10 pb-2.5">
            <div className="flex items-center gap-2">
              <Bot className="soc-accent-text h-4 w-4" />
              <span className="text-sm font-bold text-white">AI-SOC Copilot</span>
            </div>
            <div className="flex items-center gap-2">
              <Link
                to="/copilot"
                onClick={() => setOpen(false)}
                className="flex items-center gap-1 rounded-lg border border-white/15 px-2 py-1 text-[11px] text-slate-300 hover:border-white/35 hover:text-white"
              >
                <Maximize2 className="h-3 w-3" />
                <span>Full Page</span>
              </Link>
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close Copilot"
                className="cursor-pointer rounded-lg p-1 text-slate-400 hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          <CopilotChatPanel compact />
        </div>
      )}
    </>
  );
};
