import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { WebglAddon } from '@xterm/addon-webgl';
import { Eye, RefreshCw, ShieldCheck, Sparkles, Zap } from 'lucide-react';
import {
  redactTerminal,
  terminalExcerpt,
  terminalTail,
  type ExcerptSource,
  type TerminalExcerpt,
} from './TerminalContext';
import { connectTerminal } from '../lib/terminalConnection';
import { useTheme } from '../lib/themes';
import { useI18n } from '../lib/i18n';
import type { HostKeyMismatchDetails } from '../types';
import { ConfirmModal } from '../ui';

export interface TerminalLiveMeta {
  terminalId: string | null;
  status: 'connecting' | 'connected' | 'closed' | 'error';
  sharedWithAi: boolean;
  aiControlEnabled: boolean;
}

export interface TerminalPaneHandle {
  sendText: (text: string) => boolean;
  fillDraft: (text: string, expected: string) => boolean;
  getExcerpt: (source: ExcerptSource) => TerminalExcerpt | null;
  setShared: (enabled: boolean) => void;
  setAiControl: (enabled: boolean) => void;
  focus: () => void;
  fit: () => void;
}

interface TerminalPaneProps {
  hostId: string;
  reconnectKey: number;
  visible: boolean;
  onAsk: (source: ExcerptSource) => void;
  focused: boolean;
  onMetaChange?: (meta: TerminalLiveMeta) => void;
  onHostKeyMismatch: (details: HostKeyMismatchDetails) => void;
  onSessionStateChange?: () => void;
  onRequestReconnect: () => void;
}

type ConnStatus = 'connecting' | 'connected' | 'closed' | 'error';

// A display:none ancestor makes FitAddon propose a 2×1 PTY. Never send
// that transient size to a running editor, pager or shell in another tab.
function fitVisibleTerminal(term: Terminal | null, addon: FitAddon | null, redraw = false) {
  const container = term?.element?.parentElement;
  if (!term || !addon || document.hidden || !container?.clientWidth || !container.clientHeight) return;
  const dims = addon.proposeDimensions();
  if (dims && dims.cols >= 10 && dims.rows >= 4) addon.fit();
  if (redraw) term.refresh(0, term.rows - 1);
}

export const TerminalPane = forwardRef<TerminalPaneHandle, TerminalPaneProps>(function TerminalPane(
  {
    hostId,
    reconnectKey,
    visible,
    focused,
    onAsk,
    onMetaChange,
    onHostKeyMismatch,
    onSessionStateChange,
    onRequestReconnect,
  },
  ref,
) {
  const { theme } = useTheme();
  const { t, locale } = useI18n();
  const command = useRef<HTMLInputElement>(null);
  const [draft, setDraft] = useState('');
  const [pendingDraft, setPendingDraft] = useState<string | null>(null);
  const [notice, setNotice] = useState('');
  const [selected, setSelected] = useState(false);
  const focusedRef = useRef(false);
  focusedRef.current = focused;
  const containerRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const encoderRef = useRef(new TextEncoder());
  const xtermThemeRef = useRef(theme.xterm);
  xtermThemeRef.current = theme.xterm;

  const mismatchCbRef = useRef(onHostKeyMismatch);
  const stateCbRef = useRef(onSessionStateChange);
  const tRef = useRef(t);
  mismatchCbRef.current = onHostKeyMismatch;
  stateCbRef.current = onSessionStateChange;
  tRef.current = t;

  const [status, setStatus] = useState<ConnStatus>('connecting');
  const [statusNote, setStatusNote] = useState(() => t('term.connecting'));
  const [fingerprint, setFingerprint] = useState<string | null>(null);
  const [terminalId, setTerminalId] = useState<string | null>(null);
  const [sharedWithAi, setSharedWithAi] = useState(false);
  const [aiControlEnabled, setAiControlEnabled] = useState(false);

  const metaCbRef = useRef(onMetaChange);
  metaCbRef.current = onMetaChange;

  useEffect(() => {
    metaCbRef.current?.({
      terminalId,
      status,
      sharedWithAi,
      aiControlEnabled,
    });
  }, [terminalId, status, sharedWithAi, aiControlEnabled]);

  const sendShareWs = (enabled: boolean) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN || !terminalId) return;
    ws.send(JSON.stringify({ type: 'share', enabled }));
  };

  const toggleAiShare = () => {
    sendShareWs(!sharedWithAi);
  };

  const sendAiControlWs = (enabled: boolean) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN || !terminalId) return;
    ws.send(JSON.stringify({ type: 'ai_control', enabled }));
  };

  // Live-sync xterm.js color palette whenever user switches theme without reconnecting!
  useEffect(() => {
    if (termRef.current) {
      termRef.current.options.theme = theme.xterm;
    }
  }, [theme]);

  useImperativeHandle(ref, () => ({
    sendText: (text: string) => {
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN || status !== 'connected') return false;
      ws.send(encoderRef.current.encode(text));
      termRef.current?.focus();
      return true;
    },
    getExcerpt: (source) => {
      const term = termRef.current;
      if (!term) return null;
      return terminalExcerpt(
        source,
        source === 'command' ? draft : source === 'selection' ? term.getSelection() : terminalTail(term),
      );
    },
    fillDraft: (text, expected) => {
      if (status !== 'connected' || terminalId !== expected || wsRef.current?.readyState !== WebSocket.OPEN)
        return false;
      const cleaned = text.replace(/[\r\n\t]+/g, ' ').replace(/[\x00-\x1f\x7f]/g, '');
      if (draft && draft !== cleaned) {
        setPendingDraft(cleaned);
        return true;
      }
      setDraft(cleaned);
      command.current?.focus();
      setNotice('');
      return true;
    },
    setShared: (enabled: boolean) => {
      sendShareWs(enabled);
    },
    setAiControl: (enabled: boolean) => {
      sendAiControlWs(enabled);
    },
    focus: () => {
      termRef.current?.focus();
    },
    fit: () => {
      fitVisibleTerminal(termRef.current, fitRef.current);
    },
  }));

  useEffect(() => {
    if (!visible) return;
    let frame = 0;
    const restore = () => {
      cancelAnimationFrame(frame);
      if (document.hidden) return;
      frame = requestAnimationFrame(() => {
        fitVisibleTerminal(termRef.current, fitRef.current, true);
        if (focusedRef.current && document.activeElement !== command.current) termRef.current?.focus();
      });
    };
    restore();
    document.addEventListener('visibilitychange', restore);
    window.addEventListener('pageshow', restore);
    return () => {
      cancelAnimationFrame(frame);
      document.removeEventListener('visibilitychange', restore);
      window.removeEventListener('pageshow', restore);
    };
  }, [visible]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    setStatus('connecting');
    setStatusNote(tRef.current('term.connecting'));
    setFingerprint(null);
    setTerminalId(null);
    setSharedWithAi(false);
    setAiControlEnabled(false);

    const term = new Terminal({
      cursorBlink: true,
      fontSize: 13,
      lineHeight: 1.25,
      scrollback: 10000,
      fontFamily: '"JetBrains Mono", "SFMono-Regular", Menlo, Monaco, Consolas, monospace',
      theme: xtermThemeRef.current,
    });

    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.open(container);

    let webglAddon: WebglAddon | null = null;
    try {
      webglAddon = new WebglAddon();
      webglAddon.onContextLoss(() => {
        webglAddon?.dispose();
        webglAddon = null;
      });
      term.loadAddon(webglAddon);
    } catch {
      webglAddon = null;
    }

    fitVisibleTerminal(term, fitAddon);

    termRef.current = term;
    fitRef.current = fitAddon;

    // Keep a partial UTF-8 sequence across transport reconnects for this PTY.
    let decoder = new TextDecoder('utf-8');
    let skipPartial = false;
    const flush = () => {
      const rest = decoder.decode();
      if (rest) term.write(rest);
    };

    const sendResize = (cols: number, rows: number) => {
      const ws = wsRef.current;
      if (ws?.readyState === WebSocket.OPEN && cols >= 10 && rows >= 4) {
        ws.send(JSON.stringify({ type: 'resize', cols, rows }));
      }
    };

    const dataDisposable = term.onData((data) => {
      const ws = wsRef.current;
      if (ws?.readyState === WebSocket.OPEN) {
        ws.send(encoderRef.current.encode(data));
      }
    });

    const resizeDisposable = term.onResize(({ cols, rows }) => {
      sendResize(cols, rows);
    });

    const copyToClipboard = (text: string) => {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        void navigator.clipboard.writeText(text).catch(() => {});
        return;
      }
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      } catch {
        // ignore fallback failure
      }
    };

    setDraft('');
    setSelected(false);
    const selectionListener = term.onSelectionChange(() => setSelected(term.hasSelection()));
    let selection = '';
    const capture = (e: MouseEvent) => {
      selection = '';
      if (e.button === 2 || e.ctrlKey) {
        selection = term.getSelection();
        if (selection) {
          e.preventDefault();
          e.stopPropagation();
        }
      }
    };
    const stage = (v: string) => {
      if (termRef.current !== term || !container.offsetWidth) return;
      setDraft(v.replace(/[\r\n\t]+/g, ' ').replace(/[\x00-\x1f\x7f]/g, ''));
      command.current?.focus();
      setNotice('');
    };
    const handleContextMenu = (e: MouseEvent) => {
      e.preventDefault();
      e.stopPropagation();
      const text = selection || term.getSelection();
      selection = '';
      if (text) {
        copyToClipboard(text);
        term.clearSelection();
        stage(text);
      } else if (navigator.clipboard?.readText)
        void navigator.clipboard
          .readText()
          .then(stage)
          .catch(() => setNotice('Ctrl / ⌘ + V'));
      else {
        command.current?.focus();
        setNotice('Ctrl / ⌘ + V');
      }
    };
    container.addEventListener('mousedown', capture, true);
    container.addEventListener('contextmenu', handleContextMenu, true);
    const stopConnection = connectTerminal(hostId, term, {
      data(bytes) {
        if (skipPartial) {
          let start = 0;
          while (start < bytes.length && (bytes[start] & 0xc0) === 0x80) start++;
          if (start === bytes.length) return;
          bytes = bytes.subarray(start);
          skipPartial = false;
        }
        const text = decoder.decode(bytes, { stream: true });
        if (text) term.write(text);
      },
      frame(msg, ws) {
        if (msg.type === 'ready') {
          if (msg.truncated) {
            decoder = new TextDecoder('utf-8');
            skipPartial = true;
            term.writeln(`\x18\r\n\x1b[33m[${tRef.current('term.outputGap')}]\x1b[0m`);
          }
          wsRef.current = ws;
          setStatus('connected');
          setFingerprint(msg.fingerprint ?? null);
          setTerminalId(msg.terminal_id ?? null);
          setSharedWithAi(!msg.resumed && Boolean(msg.shared));
          setAiControlEnabled(!msg.resumed && Boolean(msg.shared && msg.control_enabled));
          setStatusNote(tRef.current('term.ready', { n: msg.active_channels ?? 1 }));
          if (focusedRef.current && !document.hidden && document.activeElement !== command.current) term.focus();
          sendResize(term.cols, term.rows);
          stateCbRef.current?.();
        } else if (msg.type === 'share_state' || msg.type === 'control_state') {
          setSharedWithAi(Boolean(msg.shared));
          setAiControlEnabled(Boolean(msg.shared && msg.control_enabled));
        } else if (msg.type === 'exit' || msg.type === 'error') {
          wsRef.current = null;
          flush();
          setSharedWithAi(false);
          setAiControlEnabled(false);
          if (msg.type === 'exit') {
            setStatus('closed');
            const codeText = msg.exit_code != null ? ` (exit ${msg.exit_code})` : '';
            setStatusNote(tRef.current('term.exited', { code: codeText }));
            term.writeln(`\r\n\x1b[33m[Session closed${codeText}]\x1b[0m`);
          } else {
            setStatus('error');
            const note = redactTerminal(msg.error ?? 'SSH session error').replace(/[\r\n]/g, ' ');
            setStatusNote(note);
            term.writeln(`\r\n\x1b[31m[Error: ${note}]\x1b[0m`);
            if (msg.code === 'HOST_KEY_MISMATCH' && msg.details) {
              mismatchCbRef.current(msg.details as HostKeyMismatchDetails);
            }
          }
          stateCbRef.current?.();
        }
      },
      disconnected(retrying) {
        wsRef.current = null;
        setSharedWithAi(false);
        setAiControlEnabled(false);
        setStatus(retrying ? 'connecting' : 'closed');
        setStatusNote(tRef.current(retrying ? 'term.resuming' : 'term.disconnected'));
        if (!retrying) {
          flush();
          stateCbRef.current?.();
        }
      },
    });

    const observer = new ResizeObserver(() => fitVisibleTerminal(term, fitAddon));
    observer.observe(container);

    return () => {
      container.removeEventListener('contextmenu', handleContextMenu, true);
      container.removeEventListener('mousedown', capture, true);
      observer.disconnect();
      stopConnection();
      selectionListener.dispose();
      dataDisposable.dispose();
      resizeDisposable.dispose();
      wsRef.current = null;
      webglAddon?.dispose();
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, [hostId, reconnectKey]);

  return (
    <div className="pty-pane flex h-full w-full flex-col bg-terminal">
      <div ref={containerRef} className="min-h-0 flex-1 overflow-hidden" />
      <form
        className="command-line"
        onSubmit={(e) => {
          e.preventDefault();
          const ws = wsRef.current;
          if (!draft.trim() || status !== 'connected' || ws?.readyState !== WebSocket.OPEN) return;
          if (/[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]/.test(draft)) {
            setNotice(locale === 'zh' ? '含控制字符，请检查后重试' : 'Remove control characters first');
            return;
          }
          ws.send(encoderRef.current.encode(draft.replace(/[\x00-\x1f\x7f]/g, ' ') + '\r'));
          setDraft('');
          termRef.current?.focus();
        }}
      >
        <span>❯</span>
        <input
          ref={command}
          value={draft}
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          onChange={(e) => {
            setDraft(e.target.value);
            setNotice('');
          }}
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              setDraft('');
              termRef.current?.focus();
            }
          }}
          placeholder={
            locale === 'zh' ? '输入命令或右键粘贴选区…' : 'Type a command or right-click a selection…'
          }
        />
        {notice}
        {(selected || draft.trim()) && (
          <button
            type="button"
            className="pty-ask"
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => onAsk(selected ? 'selection' : 'command')}
            title={
              locale === 'zh'
                ? '将脱敏后的内容添加到 AI 输入框，检查后再发送'
                : 'Preview this excerpt in Copilot before sending'
            }
          >
            <Sparkles size={13} />
            {selected
              ? locale === 'zh'
                ? '选区问 AI'
                : 'Ask selection'
              : locale === 'zh'
                ? '解释命令'
                : 'Explain'}
          </button>
        )}
        <button disabled={!draft.trim() || status !== 'connected'}>
          {locale === 'zh' ? '执行' : 'Send'} ↵
        </button>
      </form>
      <div className="pty-status flex items-center justify-between border-t border-subtle bg-panel px-3 py-1 text-[11px] text-muted">
        <div className="flex min-w-0 items-center gap-2">
          <span
            className={`h-2 w-2 shrink-0 rounded-full ${
              status === 'connected'
                ? 'bg-success'
                : status === 'connecting'
                  ? 'animate-pulse bg-info'
                  : status === 'error'
                    ? 'bg-danger'
                    : 'bg-warning'
            }`}
          />
          <span className="truncate">{statusNote}</span>
        </div>
        <div className="flex shrink-0 items-center gap-2.5">
          {status === 'connected' && sharedWithAi && (
            <button
              type="button"
              onClick={toggleAiShare}
              title={locale === 'zh' ? '停止共享并撤销控制' : 'Revoke control and sharing'}
              className={'pty-revoke' + (aiControlEnabled ? ' active' : '')}
            >
              {aiControlEnabled ? <Zap size={12} /> : <Eye size={12} />}
              {aiControlEnabled
                ? locale === 'zh'
                  ? '撤销接管'
                  : 'Revoke'
                : locale === 'zh'
                  ? '停止共享'
                  : 'Stop sharing'}
            </button>
          )}
          <span className="hidden text-[10px] text-muted opacity-80 xl:inline">
            {t('term.rightClickHint')}
          </span>
          {fingerprint && (
            <span
              className="font-mono-code hidden items-center gap-1 text-[10px] text-muted lg:inline-flex"
              title={`${t('term.verifiedKey')}: ${fingerprint}`}
            >
              <ShieldCheck className="h-3 w-3 text-success" />
              {fingerprint.slice(0, 22)}…
            </span>
          )}
          {(status === 'closed' || status === 'error') && (
            <button
              onClick={onRequestReconnect}
              className="badge-accent flex items-center gap-1 rounded-md px-2 py-0.5 text-[11px] font-medium"
            >
              <RefreshCw className="h-3 w-3" />
              {t('term.reconnect')}
            </button>
          )}
        </div>
      </div>
      <ConfirmModal
        open={pendingDraft !== null}
        title={locale === 'zh' ? '替换终端命令草稿' : 'Replace terminal command draft'}
        impacts={[
          locale === 'zh'
            ? 'AI 建议的命令将替换当前未发送的草稿。'
            : 'The suggested command will replace your unsent draft.',
          locale === 'zh' ? '仅填入命令输入框，不会自动回车执行' : 'Only fills the command bar; nothing is executed automatically',
        ]}
        confirmLabel={locale === 'zh' ? '确认替换' : 'Replace'}
        onCancel={() => setPendingDraft(null)}
        onConfirm={() => {
          if (pendingDraft !== null) {
            setDraft(pendingDraft);
            setPendingDraft(null);
            command.current?.focus();
            setNotice('');
          }
        }}
      />
    </div>
  );
});
