import { buildTerminalWsUrl } from './api';

interface TerminalFrame {
  type: string;
  code?: string;
  error?: string;
  details?: unknown;
  fingerprint?: string;
  terminal_id?: string;
  shared?: boolean;
  control_enabled?: boolean;
  active_channels?: number;
  exit_code?: number | null;
  resumable?: boolean;
  resumed?: boolean;
  offset?: number;
  truncated?: boolean;
}

// Only output is replayable. Never retry an initial shell allocation or queue
// input while detached, even when the new WebSocket has already opened.
export function connectTerminal(
  hostId: string,
  size: { cols: number; rows: number },
  events: {
    data: (bytes: Uint8Array) => void;
    frame: (msg: TerminalFrame, ws: WebSocket) => void;
    disconnected: (retrying: boolean) => void;
  },
) {
  let socket: WebSocket | null = null;
  let resume: { id: string; offset: number } | undefined;
  let ready = false;
  let deadline = 0;
  let backoff = 500;
  let timer: number;

  function detach(explicit = false) {
    window.clearTimeout(timer);
    ready = false;
    const ws = socket;
    socket = null;
    if (!ws) return;
    ws.onmessage = ws.onclose = null;
    if (ws.readyState < WebSocket.CLOSING) {
      if (explicit) ws.close(4000, 'close');
      else ws.close();
    }
  }

  function lost() {
    detach();
    if (!resume) return events.disconnected(false);
    if (!deadline) {
      deadline = Date.now() + 30 * 60_000;
      events.disconnected(true);
    }
    timer = window.setTimeout(connect, backoff);
    backoff = Math.min(15_000, backoff * 2);
  }

  // Browsers suspend background timers. The server sends native WS pings
  // while hidden. Check the path immediately after returning or going online.
  function check() {
    if (!resume) return;
    if (!socket) {
      if (navigator.onLine && !document.hidden) connect();
      return;
    }
    if (!ready) return;
    window.clearTimeout(timer);
    if (document.hidden) return;
    if (socket.readyState !== WebSocket.OPEN) return lost();
    socket.send('{"type":"ping"}');
    timer = window.setTimeout(lost, 10_000);
  }

  function connect() {
    window.clearTimeout(timer);
    if (deadline && Date.now() >= deadline) {
      resume = undefined;
      return events.disconnected(false);
    }
    if (resume && !navigator.onLine) return lost();
    const url = buildTerminalWsUrl(hostId, Math.max(10, size.cols), Math.max(4, size.rows), resume);
    const ws = new WebSocket(url);
    socket = ws;
    ws.binaryType = 'arraybuffer';
    timer = window.setTimeout(lost, 30_000);
    ws.onclose = (event) => {
      if (event.code === 1008 || event.code === 4000) resume = undefined;
      lost();
    };
    ws.onmessage = (event) => {
      if (event.data instanceof ArrayBuffer) {
        if (!ready) return;
        if (resume) resume.offset += event.data.byteLength;
        events.data(new Uint8Array(event.data));
        return;
      }
      let msg: TerminalFrame;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return; // Unknown text frames must not be written as terminal escape sequences.
      }
      if (msg?.type === 'ready' && !ready) {
        if (resume && (!msg.resumed || msg.terminal_id !== resume.id ||
          (msg.offset !== resume.offset && !msg.truncated))) {
          resume = undefined;
          detach(true);
          return events.disconnected(false);
        }
        if (msg.terminal_id && (msg.resumable || resume)) {
          resume = { id: msg.terminal_id, offset: msg.offset ?? 0 };
        }
        ready = true;
        deadline = 0;
        backoff = 500;
      } else if (msg?.type === 'exit' || msg?.type === 'error') {
        resume = undefined;
        detach();
      } else if (!ready || !msg || msg.type === 'ready') return;

      if (msg.type === 'ready' || msg.type === 'pong') {
        window.clearTimeout(timer);
        if (resume && !document.hidden) timer = window.setTimeout(check, 25_000);
      }
      if (msg.type !== 'pong') events.frame(msg, ws);
    };
  }

  document.addEventListener('visibilitychange', check);
  window.addEventListener('pageshow', check);
  window.addEventListener('online', check);
  connect();
  return () => {
    document.removeEventListener('visibilitychange', check);
    window.removeEventListener('pageshow', check);
    window.removeEventListener('online', check);
    detach(true);
  };
}
