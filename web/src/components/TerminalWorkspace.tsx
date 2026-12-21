import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ArrowLeftRight,
  BarChart3,
  Bot,
  Columns2,
  FolderOpen,
  Plus,
  Rows2,
  Sparkles,
  Square,
  Terminal as TerminalIcon,
  X,
} from 'lucide-react';
import { useI18n } from '../lib/i18n';
import type { HostDto, HostKeyMismatchDetails, SplitLayout, TerminalTab } from '../types';
import { TerminalPane, type TerminalLiveMeta, type TerminalPaneHandle } from './TerminalPane';
import { suggestedCommand, type ExcerptSource, type TerminalExcerpt } from './TerminalContext';
import { TerminalAiDrawer } from './TerminalAiDrawer';
import { Button, EmptyState } from '../ui';

interface TerminalWorkspaceProps {
  visible?: boolean;
  hosts: HostDto[];
  tabs: TerminalTab[];
  activeTabByPane: [string | null, string | null];
  focusedPane: 0 | 1;
  splitLayout: SplitLayout;
  onFocusPane: (pane: 0 | 1) => void;
  onSelectTab: (pane: 0 | 1, tabId: string) => void;
  onCloseTab: (tabId: string) => void;
  onMoveTabPane: (tabId: string) => void;
  onChooseHost: (pane: 0 | 1) => void;
  onOpenHostTab: (hostId: string, pane: 0 | 1) => void;
  onOpenSftp: (host: HostDto) => void;
  onOpenMonitor: (host: HostDto) => void;
  onOpenAi: (host: HostDto) => void;
  onOpenAiAdmin?: (tab?: string) => void;
  onToast?: (msg: string) => void;
  onReconnectTab: (tabId: string) => void;
  onSplitLayoutChange: (layout: SplitLayout) => void;
  onHostKeyMismatch: (details: HostKeyMismatchDetails, tabId: string) => void;
  onSessionStateChange: () => void;
  registerSender: (fn: (text: string) => boolean) => void;
}

export function TerminalWorkspace({
  visible = true,
  hosts,
  tabs,
  activeTabByPane,
  focusedPane,
  splitLayout,
  onFocusPane,
  onSelectTab,
  onCloseTab,
  onMoveTabPane,
  onChooseHost,
  onOpenHostTab,
  onOpenSftp,
  onOpenMonitor,
  onOpenAi,
  onOpenAiAdmin,
  onToast,
  onReconnectTab,
  onSplitLayoutChange,
  onHostKeyMismatch,
  onSessionStateChange,
  registerSender,
}: TerminalWorkspaceProps) {
  const { t, locale } = useI18n();
  const paneHandles = useRef<Map<string, TerminalPaneHandle>>(new Map());
  const [preview, setPreview] = useState<{ id: string; tid: string; excerpt: TerminalExcerpt }>();
  const [aiDrawerOpen, setAiDrawerOpen] = useState(() => {
    const saved = localStorage.getItem('opslink.terminal.aiDrawer');
    if (saved === '0') return false;
    if (saved === '1') return true;
    return false;
  });
  const [aiDrawerWidth, setAiDrawerWidth] = useState(() => {
    const saved = Number(localStorage.getItem('opslink.terminal.aiDrawerWidth'));
    return Number.isFinite(saved) && saved >= 300 && saved <= 680 ? saved : 380;
  });
  const [tabMetas, setTabMetas] = useState<Record<string, TerminalLiveMeta>>({});

  const toggleAiDrawer = useCallback(() => {
    setAiDrawerOpen((prev) => {
      const next = !prev;
      localStorage.setItem('opslink.terminal.aiDrawer', next ? '1' : '0');
      return next;
    });
  }, []);

  const handleResizeAiDrawer = useCallback((w: number) => {
    setAiDrawerWidth(w);
    localStorage.setItem('opslink.terminal.aiDrawerWidth', String(Math.round(w)));
  }, []);

  const activeFocusedTabId = splitLayout === 'single' ? activeTabByPane[0] : activeTabByPane[focusedPane];
  const activeFocusedTab = tabs.find((tb) => tb.id === activeFocusedTabId) ?? null;
  const activeFocusedHost = activeFocusedTab
    ? (hosts.find((h) => h.id === activeFocusedTab.hostId) ?? null)
    : null;
  const activeFocusedMeta = activeFocusedTabId ? (tabMetas[activeFocusedTabId] ?? null) : null;

  const currentId = activeFocusedMeta?.terminalId;
  function ask(id: string, source: ExcerptSource) {
    const excerpt = paneHandles.current.get(id)?.getExcerpt(source);
    const tid = tabMetas[id]?.terminalId;
    if (!tid || !excerpt) {
      onToast?.(
        locale === 'zh'
          ? '没有可用的终端内容，请重新选择'
          : 'Select a shorter excerpt in a connected terminal',
      );
      return;
    }
    setPreview({ id, tid, excerpt });
    setAiDrawerOpen(true);
  }
  // Revoke a late share acknowledgement as well as active control on a focus change.
  useEffect(() => {
    for (const [id, meta] of Object.entries(tabMetas)) {
      if (meta.sharedWithAi && (!aiDrawerOpen || !visible || id !== activeFocusedTabId))
        paneHandles.current.get(id)?.setShared(false);
    }
  }, [visible, activeFocusedTabId, aiDrawerOpen, tabMetas]);
  useEffect(() => {
    setPreview((prev) =>
      prev && prev.id === activeFocusedTabId && prev.tid === currentId ? prev : undefined,
    );
  }, [currentId, activeFocusedTabId]);

  useEffect(() => {
    registerSender((text: string) => {
      if (!activeFocusedTabId) return false;
      const handle = paneHandles.current.get(activeFocusedTabId);
      if (!handle) return false;
      return handle.sendText(text);
    });
  }, [activeFocusedTabId, registerSender]);

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      for (const tabId of activeTabByPane) {
        if (tabId) paneHandles.current.get(tabId)?.fit();
      }
    });
    return () => cancelAnimationFrame(id);
  }, [splitLayout, activeTabByPane, aiDrawerOpen, aiDrawerWidth]);

  const renderPane = (paneIndex: 0 | 1) => {
    const paneTabs = splitLayout === 'single' ? tabs : tabs.filter((tb) => tb.pane === paneIndex);
    const activeTabId = splitLayout === 'single' ? activeTabByPane[0] : activeTabByPane[paneIndex];
    const isFocused = splitLayout === 'single' || focusedPane === paneIndex;

    return (
      <div
        onMouseDown={() => onFocusPane(paneIndex)}
        className={`flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden ${
          splitLayout !== 'single' && isFocused ? 'ring-1 ring-inset ring-[var(--accent-ring)]' : ''
        }`}
      >
        {/* Tab Strip */}
        <div className="flex h-9 shrink-0 items-center justify-between border-b border-subtle bg-panel px-2">
          <div className="term-tab-list flex min-w-0 items-center gap-1 overflow-x-auto">
            {paneTabs.map((tab) => {
              const isActive = tab.id === activeTabId;
              return (
                <div
                  key={tab.id}
                  onClick={() => {
                    onFocusPane(paneIndex);
                    onSelectTab(paneIndex, tab.id);
                  }}
                  className={`group flex max-w-[220px] shrink-0 cursor-pointer items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs transition ${
                    isActive
                      ? 'bg-card font-semibold text-primary ring-1 ring-[var(--border-strong)]'
                      : 'hover-elevated text-muted hover:text-primary'
                  }`}
                >
                  <TerminalIcon className="h-3 w-3 shrink-0 text-accent" />
                  <span className="truncate">{tab.title}</span>
                  {splitLayout !== 'single' && (
                    <button
                      type="button"
                      title={t('term.movePane')}
                      onClick={(e) => {
                        e.stopPropagation();
                        onMoveTabPane(tab.id);
                      }}
                      className="hidden rounded p-0.5 text-muted hover:bg-elevated hover:text-primary group-hover:inline-flex"
                    >
                      <ArrowLeftRight className="h-2.5 w-2.5" />
                    </button>
                  )}
                  <button
                    type="button"
                    title={t('term.closeTab')}
                    onClick={(e) => {
                      e.stopPropagation();
                      onCloseTab(tab.id);
                    }}
                    className="rounded p-0.5 text-muted hover:bg-rose-500/20 hover:text-rose-400"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </div>
              );
            })}
          </div>
          <button
            type="button"
            aria-haspopup="dialog"
            aria-label={t('term.chooseHost')}
            title={t('term.chooseHost')}
            onClick={() => onChooseHost(paneIndex)}
            className="term-open-tab hover-elevated ml-1 mr-auto shrink-0 rounded-lg p-1.5 text-muted hover:text-accent"
          >
            <Plus className="h-4 w-4" />
          </button>

          {paneIndex === 0 && (
            <div className="ml-2 flex shrink-0 items-center gap-1.5">
              <div className="flex items-center gap-0.5 rounded-lg border border-subtle bg-canvas p-0.5">
                <button
                  type="button"
                  aria-label={t('term.singlePane')}
                  aria-pressed={splitLayout === 'single'}
                  title={t('term.singlePane')}
                  onClick={() => onSplitLayoutChange('single')}
                  className={`rounded-md p-1 transition ${
                    splitLayout === 'single' ? 'badge-accent' : 'text-muted hover:text-primary'
                  }`}
                >
                  <Square className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  aria-label={t('term.splitVertical')}
                  aria-pressed={splitLayout === 'vertical'}
                  title={t('term.splitVertical')}
                  onClick={() => onSplitLayoutChange('vertical')}
                  className={`rounded-md p-1 transition ${
                    splitLayout === 'vertical' ? 'badge-accent' : 'text-muted hover:text-primary'
                  }`}
                >
                  <Columns2 className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  aria-label={t('term.splitHorizontal')}
                  aria-pressed={splitLayout === 'horizontal'}
                  title={t('term.splitHorizontal')}
                  onClick={() => onSplitLayoutChange('horizontal')}
                  className={`rounded-md p-1 transition ${
                    splitLayout === 'horizontal' ? 'badge-accent' : 'text-muted hover:text-primary'
                  }`}
                >
                  <Rows2 className="h-3.5 w-3.5" />
                </button>
              </div>
              <button
                type="button"
                onClick={toggleAiDrawer}
                title={
                  locale === 'zh' ? '展开/收起右侧终端 AI 模型对话窗口' : 'Toggle Terminal AI Chat Drawer'
                }
                className={`flex items-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-semibold transition ${
                  aiDrawerOpen
                    ? 'badge-accent border-transparent'
                    : 'hover-elevated border-subtle bg-card text-accent'
                }`}
              >
                <Bot className="h-3.5 w-3.5" />
                <span>{locale === 'zh' ? 'Copilot' : 'AI Chat'}</span>
              </button>
            </div>
          )}
        </div>

        {/* Pane body */}
        <div className="relative min-h-0 flex-1 bg-canvas">
          {paneTabs.length === 0 ? (
            <div className="flex h-full flex-col items-center justify-center overflow-y-auto p-4 sm:p-6">
              <div className="w-full max-w-2xl">
                <EmptyState
                  icon={<TerminalIcon size={22} />}
                  title={splitLayout === 'single' ? t('term.emptyTitle') : t('term.emptyPane', { n: paneIndex + 1 })}
                  description={t('term.emptyDesc')}
                  actions={
                    <Button variant="primary" icon={<Plus size={15} />} onClick={() => onChooseHost(paneIndex)}>
                      {t('term.chooseHost')}
                    </Button>
                  }
                />
              </div>

              {hosts.length > 0 && (
                <div className="mt-6 w-full max-w-2xl">
                  <div className="mb-2.5 text-left text-[11px] font-semibold text-muted">
                    {t('term.quickLaunch')}
                  </div>
                  <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                    {hosts.slice(0, 6).map((h) => (
                      <div
                        key={h.id}
                        className="flex items-center justify-between gap-3 rounded-xl border border-subtle bg-card p-3 text-left transition hover:border-strong"
                      >
                        <button onClick={() => onOpenHostTab(h.id, paneIndex)} className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span
                              className={`h-2 w-2 rounded-full ${
                                h.connected ? 'bg-emerald-400' : 'bg-slate-500/60'
                              }`}
                            />
                            <span className="truncate text-xs font-semibold text-primary">{h.name}</span>
                          </div>
                          <div className="font-mono-code mt-0.5 truncate text-[11px] text-muted">
                            {h.username}@{h.hostname}:{h.port}
                          </div>
                        </button>
                        <div className="flex shrink-0 items-center gap-1">
                          <button
                            onClick={() => onOpenHostTab(h.id, paneIndex)}
                            title={t('sidebar.openTerminal')}
                            className="badge-accent rounded-lg p-1.5"
                          >
                            <TerminalIcon className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => onOpenSftp(h)}
                            title={t('sidebar.openSftp')}
                            className="hover-elevated rounded-lg border border-subtle p-1.5 text-muted hover:text-amber-400"
                          >
                            <FolderOpen className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => onOpenMonitor(h)}
                            title={t('sidebar.openMonitor')}
                            className="hover-elevated rounded-lg border border-subtle p-1.5 text-muted hover:text-emerald-400"
                          >
                            <BarChart3 className="h-3.5 w-3.5" />
                          </button>
                          <button
                            onClick={() => onOpenAi(h)}
                            title={t('sidebar.openAi')}
                            className="hover-elevated rounded-lg border border-subtle p-1.5 text-muted hover:text-purple-400"
                          >
                            <Sparkles className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            paneTabs.map((tab) => {
              const isVisible = tab.id === activeTabId;
              return (
                <div key={tab.id} className={isVisible ? 'h-full w-full' : 'hidden h-full w-full'}>
                  <TerminalPane
                    ref={(handle) => {
                      if (handle) {
                        paneHandles.current.set(tab.id, handle);
                      } else {
                        paneHandles.current.delete(tab.id);
                      }
                    }}
                    hostId={tab.hostId}
                    reconnectKey={tab.reconnectKey}
                    visible={isVisible && visible}
                    focused={isVisible && visible && paneIndex === focusedPane}
                    onAsk={(source) => {
                      onFocusPane(paneIndex);
                      ask(tab.id, source);
                    }}
                    onMetaChange={(m) =>
                      setTabMetas((prev) => ({
                        ...prev,
                        [tab.id]: m,
                      }))
                    }
                    onHostKeyMismatch={(details) => onHostKeyMismatch(details, tab.id)}
                    onSessionStateChange={onSessionStateChange}
                    onRequestReconnect={() => onReconnectTab(tab.id)}
                  />
                </div>
              );
            })
          )}
        </div>
      </div>
    );
  };

  return (
    <main className="pty-workspace relative flex min-h-0 min-w-0 flex-1 flex-row overflow-hidden">
      <div
        className={`flex min-h-0 min-w-0 flex-1 overflow-hidden ${
          splitLayout === 'horizontal'
            ? 'flex-col divide-y divide-[var(--border-subtle)]'
            : 'flex-row divide-x divide-[var(--border-subtle)]'
        }`}
      >
        {renderPane(0)}
        {splitLayout !== 'single' && renderPane(1)}
      </div>
      <div style={{ display: aiDrawerOpen ? 'contents' : 'none' }}>
        <TerminalAiDrawer
          visible={visible && aiDrawerOpen}
          tabId={activeFocusedTabId}
          host={activeFocusedHost}
          meta={activeFocusedMeta}
          width={aiDrawerWidth}
          onResizeWidth={handleResizeAiDrawer}
          onClose={toggleAiDrawer}
          preview={
            preview?.id === activeFocusedTabId && preview?.tid === currentId ? preview?.excerpt : undefined
          }
          onClear={() => setPreview(undefined)}
          onAsk={(source) => {
            if (activeFocusedTabId) ask(activeFocusedTabId, source);
          }}
          onShare={(value) => {
            if (activeFocusedTabId) paneHandles.current.get(activeFocusedTabId)?.setShared(value);
          }}
          onDiagnose={() => {
            if (activeFocusedHost) onOpenAi(activeFocusedHost);
          }}
          onInsertCommand={(cmd) => {
            const line = suggestedCommand(cmd);
            if (!activeFocusedTabId || !currentId || !line)
              return onToast?.(
                locale === 'zh'
                  ? '仅支持填入单行命令，请检查内容'
                  : 'Check the suggested single-line command',
              );
            if (
              paneHandles.current.get(activeFocusedTabId)?.fillDraft(line, currentId) &&
              window.innerWidth < 800
            )
              toggleAiDrawer();
          }}
          onToggleAiControl={(enabled) => {
            if (!activeFocusedTabId) return;
            paneHandles.current.get(activeFocusedTabId)?.setAiControl(enabled);
          }}
          onOpenAiAdmin={onOpenAiAdmin}
          onToast={onToast}
        />
      </div>
    </main>
  );
}
