import React from 'react';
import { Bell, X } from 'lucide-react';
import { LiveAlertMessage } from '../../services/websocket';

export const NotificationPopup: React.FC<{ item: LiveAlertMessage | null; onDismiss: () => void }> = ({
  item,
  onDismiss,
}) => {
  if (!item) return null;
  const isUrgent = item.severity === 'HIGH' || item.severity === 'CRITICAL';
  return (
    <div
      className={`fixed top-16 right-5 z-50 w-80 rounded-xl border bg-slate-950/95 p-4 shadow-2xl backdrop-blur-xl ${
        isUrgent ? 'border-rose-500/60' : 'border-cyan-500/40'
      }`}
    >
      <div className="flex items-start justify-between gap-2">
        <div className={`flex items-center gap-2 ${isUrgent ? 'text-rose-400' : 'text-cyan-400'}`}>
          <Bell className="h-4 w-4" />
          <span className="text-xs font-semibold uppercase">{item.severity} Warning</span>
        </div>
        <button onClick={onDismiss} className="cursor-pointer text-slate-400 hover:text-white">
          <X className="h-4 w-4" />
        </button>
      </div>
      <p className="mt-1.5 text-sm font-semibold text-slate-100">{item.title}</p>
      <p className="mt-0.5 text-xs text-slate-400">{item.message}</p>
    </div>
  );
};
