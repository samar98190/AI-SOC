import { getToken } from './api';

export interface LiveAlertMessage {
  type: string;
  id?: number;
  title: string;
  message: string;
  severity: string;
}

export function connectAlertSocket(onMessage: (msg: LiveAlertMessage) => void): () => void {
  const token = getToken();
  if (!token) return () => {};

  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${protocol}//${window.location.host}/ws/alerts?token=${encodeURIComponent(token)}`;
  let socket: WebSocket | null = null;

  try {
    socket = new WebSocket(wsUrl);
    socket.onmessage = (event) => {
      try {
        const data = JSON.parse(event.data) as LiveAlertMessage;
        onMessage(data);
      } catch {
        // ignore non-json
      }
    };
  } catch {
    // ignore in offline/test env
  }

  return () => {
    if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) {
      socket.close();
    }
  };
}
