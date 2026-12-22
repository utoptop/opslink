import './copilot-chat.css';
import { useLive, type Book } from './Operations';
import { MessageUsage, SourceCards, UsagePanel, useUsage } from './UsagePanel';
import { AgentPanel, Countdown } from './AgentPanel';
import { TaskList, states as taskStates, type Routing } from './TaskAndRouting';
import { Maximize2, Minimize2 } from 'lucide-react';
import { request as loadData } from '../lib/api';
import { BookOpen, ArrowDown, ArrowUp, Copy, Network, FileCheck2, Image as Picture } from 'lucide-react';
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from 'react';
import {
  Activity,
  AlertTriangle,
  Bot,
  Box,
  Brain,
  Check,
  CheckCircle2,
  ChevronDown,
  ClipboardList,
  Cpu,
  Download,
  Eye,
  GitBranch,
  Globe,
  HardDrive,
  History,
  Image as ImageIcon,
  Layers,
  Loader2,
  Lock,
  MemoryStick,
  MessageSquarePlus,
  Minimize,
  Ellipsis,
  ImagePlus,
  PanelLeftClose,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  FileLock2,
  Play,
  Radio,
  RefreshCw,
  Search,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Square,
  Terminal,
  Trash2,
  Wrench,
  X,
  XCircle,
  Zap,
} from 'lucide-react';
import { api, ApiError, streamSsePost } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type {
  ActionProposalRecord,
  AiAssetDto,
  AiChatSessionRecord,
  AiPermissionMode,
  AiProviderDto,
  AiSettingsResponse,
  AuditLogRecord,
  BudgetAlertDto,
  CopilotStatusResponse,
  DiscoveredModel,
  FleetSummaryResponse,
  HostDto,
  ImageTaskDto,
  PersistedToolTrace,
  StructuredGatewayError,
} from '../types';
import RichMessage, { ZoomImage } from './RichMessage';
import { FileButtons, FileList, readFiles, fileUrl } from './Attachments';
import type { ChatFile } from '../types';
import { ModelSwitcher } from './ModelSwitcher';
import { ConfirmModal } from '../ui';

interface AiWorkspaceProps {
  hosts: HostDto[];
  request?: { hostId: string; prompt: string };
  visible: boolean;
  onToast: (msg: string) => void;
  onOpenAiAdmin?: (tab?: string) => void;
  onOpenApprovals?: () => void;
}

type ImageMode = 'auto' | 'square' | 'landscape' | 'portrait';
type ChatImage = Pick<AiAssetDto, 'id' | 'name' | 'download_url'>;
interface Draft {
  input: string;
  files: ChatFile[];
  assets?: AiAssetDto[];
  imageMode?: ImageMode;
}
interface ChatItem {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  reasoning?: string;
  attachments?: ChatFile[];
  generatedAssets?: ChatImage[];
  generating?: string;
  tools: PersistedToolTrace[];
  proposalIds: string[];
  error?: string;
  errorCode?: string;
  errorDetails?: StructuredGatewayError;
  model?: string | null;
  createdAt?: string;
}

interface SessionRuntime {
  messages: ChatItem[];
  streaming: boolean;
}

function fromDetail(detail: Awaited<ReturnType<typeof api.getAiSession>>): SessionRuntime {
  return {
    streaming: detail.running,
    messages: detail.messages.map((m) => ({
      id: m.id,
      role: m.role,
      content: m.content,
      attachments: m.attachments,
      generatedAssets: Array.isArray(m.tools)
        ? m.tools.flatMap((trace: PersistedToolTrace & { images?: ChatImage[] }) =>
            trace.name === 'generate_image' && Array.isArray(trace.images) ? trace.images : [],
          )
        : [],
      tools: Array.isArray(m.tools) ? m.tools : [],
      proposalIds: m.proposal_ids ?? [],
      error: m.error ?? undefined,
      model: m.model,
      createdAt: m.created_at,
    })),
  };
}

function makeDraftKey(): string {
  return `draft-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
}

function isDraftKey(key: string): boolean {
  return key.startsWith('draft-');
}

function formatGiB(kb: number): string {
  return `${(kb / (1024 * 1024)).toFixed(1)} GiB`;
}

// Rank locally, leaving the final selection of sensitive runbook content to the operator.
function rankBooks(books: Book[], text: string, explicit: boolean) {
  const words = new Set(text.toLowerCase().match(/[a-z0-9_.-]{2,}|[\u3400-\u9fff]+/gu) || []);
  const terms = Array.from(words)
    .flatMap((w) =>
      /[\u3400-\u9fff]/u.test(w) && w.length > 2
        ? Array.from({ length: w.length - 1 }, (_, i) => w.slice(i, i + 2))
        : [w],
    )
    .slice(0, 32);
  return books
    .map((book) => {
      const title = book.title.toLowerCase(),
        body = book.body.toLowerCase();
      const score = terms.reduce(
        (s, t) => s + (title.includes(t) ? 4 : 0) + (body.includes(t) ? 1 : 0),
        0,
      );
      return { book, score };
    })
    .filter((v) => !explicit || terms.length === 0 || v.score > 0)
    .sort((a, b) => b.score - a.score)
    .map((v) => v.book);
}

/** The mark is decorative and uses the active theme's colors. */
function CopilotMark({ creating }: { creating: boolean }) {
  return (
    <svg
      className="copilot-mark"
      viewBox="0 0 88 74"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinejoin="round"
      strokeLinecap="round"
      aria-hidden="true"
    >
      <path d="m10 44 34 16 34-16v7L44 68 10 51Z" fill="var(--accent-soft)" opacity=".44" />
      <path d="m10 35 34-16 34 16v7L44 59 10 42Z" fill="var(--bg-panel)" opacity=".68" />
      <path d="m10 35 34 16 34-16M44 51v8" opacity=".68" />
      <path d="M10 25v7l34 17 34-17v-7" fill="var(--bg-panel)" />
      <path d="m10 25 34-16 34 16-34 16Z" fill="var(--accent-soft)" />
      <path d="M44 41v8M18 33l4 2m5 2.5 1 .5" />
      {creating ? (
        <path d="m44 15 4 7 12 3-12 3-4 7-4-7-12-3 12-3Z" fill="currentColor" />
      ) : (
        <path d="m39 20 9 5-10 4m9 1 5-2" strokeWidth="2.75" />
      )}
      <path d="m71 3 1.7 5.3L78 10l-5.3 1.7L71 17l-1.7-5.3L64 10l5.3-1.7Z" fill="currentColor" />
      <path d="M18 10v6m-3-3h6" opacity=".6" />
    </svg>
  );
}

export function AiWorkspace({ hosts, request, visible, onToast, onOpenAiAdmin, onOpenApprovals }: AiWorkspaceProps) {
  const { t, locale } = useI18n();
  const zh = locale === 'zh';
  const { data: live } = useLive(visible);
  const [books, showBooks] = useState<Book[]>();
  const [search, findBook] = useState('');
  const [lastReport, report] = useState('');
  const [copied, markCopied] = useState('');
  useEffect(() => {
    if (visible)
      void loadData<Array<{ kind: string; report: string; status: string }>>('/ops/history')
        .then((rows) =>
          report(rows.find((v) => v.kind === 'inspection' && v.status === 'success')?.report || ''),
        )
        .catch(() => report(''));
  }, [visible]);

  // Provider & model selection
  const [, setSettings] = useState<AiSettingsResponse>({
    has_global_proxy: false,
    global_proxy_masked: null,
    updated_at: null,
  });
  const [providers, setProviders] = useState<AiProviderDto[]>([]);
  const [selectedProviderId, setSelectedProviderId] = useState<string>('');
  const [modelErrors, setModelErrors] = useState<Record<string, string>>({});
  const [modelsByProvider, setModelsByProvider] = useState<Record<string, DiscoveredModel[]>>({});
  const [selectedModelOverride, setSelectedModelOverride] = useState<string>('');
  const [confirmDlg, setConfirmDlg] = useState<{
    title: string;
    impacts: string[];
    danger?: boolean;
    confirmLabel: string;
    onConfirm: () => Promise<void> | void;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [immersive, expand] = useState(false),
    [route, setRoute] = useState(false),
    [routing, setRouting] = useState('');
  useEffect(() => {
    if (!visible) return;
    let live = true;
    loadData<Routing>('/ai/routes')
      .then(({ policy }) => {
        if (!live) return;
        const mode = policy.strategy === 'off' ? '' : policy.strategy;
        setRouting(mode);
        if (!mode) setRoute(false);
      })
      .catch(() => {
        if (live) {
          setRouting('');
          setRoute(false);
        }
      });
    return () => {
      live = false;
    };
  }, [visible]);
  useEffect(() => {
    if (!immersive || !visible) return;
    const leave = (e: KeyboardEvent) => {
      if (
        e.key === 'Escape' &&
        !e.defaultPrevented &&
        !document.querySelector('dialog[open]') &&
        !document.querySelector('[role="dialog"]')
      )
        expand(false);
    };
    window.addEventListener('keydown', leave);
    return () => window.removeEventListener('keydown', leave);
  }, [immersive, visible]);

  // Multi-host / fleet scope selection
  const [allHostsMode, setAllHostsMode] = useState(false);
  const [selectedHostIds, setSelectedHostIds] = useState<string[]>([]);

  // Persistent chat sessions + concurrent per-session async runtimes!
  const [sessions, setSessions] = useState<AiChatSessionRecord[]>([]);
  const [activeKey, setActiveKey] = useState<string>(() => makeDraftKey());
  const [sessionRuntimes, setSessionRuntimes] = useState<Record<string, SessionRuntime>>({});
  const [historyOpen, setHistoryOpen] = useState(
    () => window.innerWidth >= 1320 && localStorage.getItem('opslink.ai.history') === '1',
  );
  const toggleHistory = (next?: boolean) => {
    setHistoryOpen((prev) => {
      const val = typeof next === 'boolean' ? next : !prev;
      if (window.innerWidth >= 1080) localStorage.setItem('opslink.ai.history', val ? '1' : '0');
      if (val && window.innerWidth < 1080) setSideOpen(false);
      return val;
    });
  };
  const [loadingSessionKey, setLoadingSessionKey] = useState<string | null>(null);

  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const {
    input,
    files,
    imageMode,
    assets: attachedAssets = [],
  } = drafts[activeKey] ?? { input: '', files: [] };
  function patchDraft(patch: Partial<Draft>) {
    setDrafts((prev) => ({
      ...prev,
      [activeKey]: { ...(prev[activeKey] ?? { input: '', files: [] }), ...patch },
    }));
  }
  function setInput(input: string) {
    patchDraft({ input });
  }
  function setFiles(files: ChatFile[]) {
    patchDraft({ files });
  }
  function setAttachedAssets(fn: (before: AiAssetDto[]) => AiAssetDto[]) {
    setDrafts((prev) => {
      const draft = prev[activeKey] ?? { input: '', files: [] };
      return { ...prev, [activeKey]: { ...draft, assets: fn(draft.assets ?? []) } };
    });
  }
  const [moreOpen, setMoreOpen] = useState(false);
  const [optionsOpen, setOptionsOpen] = useState(false);
  const optionsRef = useRef<HTMLDivElement>(null);
  const libraryRef = useRef<HTMLDivElement>(null);
  const moreRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    setMoreOpen(false);
    setOptionsOpen(false);
    showBooks(undefined);
    findBook('');
  }, [activeKey, visible, imageMode]);
  useEffect(() => {
    if (!moreOpen && !optionsOpen && !books) return;
    const close = (e: PointerEvent) => {
      if (!moreRef.current?.contains(e.target as Node)) setMoreOpen(false);
      if (!optionsRef.current?.contains(e.target as Node)) setOptionsOpen(false);
      if (!libraryRef.current?.contains(e.target as Node)) showBooks(undefined);
    };
    const escape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        setMoreOpen(false);
        setOptionsOpen(false);
        showBooks(undefined);
        if (books || optionsOpen) promptRef.current?.focus();
      }
    };
    document.addEventListener('pointerdown', close);
    document.addEventListener('keydown', escape);
    return () => {
      document.removeEventListener('pointerdown', close);
      document.removeEventListener('keydown', escape);
    };
  }, [moreOpen, optionsOpen, books]);
  const [reading, setReading] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [historySearch, setHistorySearch] = useState('');
  const follow = useRef(true);
  const lastScrollTop = useRef(0);
  const sessionEpoch = useRef(0);
  const promptRef = useRef<HTMLTextAreaElement>(null);
  // Older Safari and Firefox versions do not honor field-sizing: content.
  useLayoutEffect(() => {
    const field = promptRef.current;
    if (!field || !visible || CSS.supports('field-sizing', 'content')) return;
    const resize = () => {
      field.style.height = 'auto';
      field.style.height = `${field.scrollHeight}px`;
    };
    resize();
    let lastWidth = field.clientWidth;
    const observer = new ResizeObserver(() => {
      if (field.clientWidth === lastWidth) return;
      lastWidth = field.clientWidth;
      resize();
    });
    observer.observe(field);
    return () => observer.disconnect();
  }, [visible, input]);
  async function addFiles(incoming: File[]) {
    if (reading || !incoming.length) return;
    if (imageMode) {
      onToast(zh ? '生成图片模式仅接收文字，请先切回对话' : 'Switch to chat to attach files.');
      return;
    }
    setReading(true);
    try {
      setFiles(await readFiles(incoming, files, zh));
    } catch (e) {
      onToast((e as Error).message);
    } finally {
      setReading(false);
    }
  }
  async function reuseFile(f: ChatFile) {
    try {
      const res = await fetch(fileUrl(f));
      if (!res.ok) throw Error();
      await addFiles([new File([await res.blob()], f.name, { type: f.mime })]);
    } catch {
      onToast(zh ? '无法读取附件' : 'Unable to read file');
    }
  }
  useEffect(() => {
    if (!request) return;
    if (window.innerWidth < 1080) {
      setSideOpen(false);
      setHistoryOpen(false);
    }
    sessionEpoch.current++;
    const key = makeDraftKey();
    setActiveKey(key);
    setDrafts((prev) => ({ ...prev, [key]: { files: [], input: request.prompt } }));
    setAllHostsMode(false);
    setSelectedHostIds([request.hostId]);
    setWatchEnabled(false);
    setFleetOpen(false);
    promptRef.current?.focus();
  }, [request]);

  // Continuous fleet watch & summary
  const [fleetOpen, setFleetOpen] = useState(false);
  const [fleetSummary, setFleetSummary] = useState<FleetSummaryResponse | null>(null);
  const [fleetLoading, setFleetLoading] = useState(false);
  const [watchEnabled, setWatchEnabled] = useState(false);
  const [watchIntervalSecs, setWatchIntervalSecs] = useState(30);

  // Compact Right Control & Inspector Panel (Controls / Proposals / Audit)
  const [proposals, setProposals] = useState<Record<string, ActionProposalRecord>>({});
  const [executingProposalIds, setExecutingProposalIds] = useState<Set<string>>(() => new Set());
  const [sideTab, setSideTab] = useState<'control' | 'proposals' | 'audit'>('control');
  const [sideOpen, setSideOpen] = useState(
    () => window.innerWidth >= 1080 && localStorage.getItem('opslink.ai.right') === '1',
  );
  const toggleSide = (next?: boolean) => {
    setSideOpen((prev) => {
      const val = typeof next === 'boolean' ? next : !prev;
      if (window.innerWidth >= 1080) localStorage.setItem('opslink.ai.right', val ? '1' : '0');
      if (val && window.innerWidth < 1080) setHistoryOpen(false);
      return val;
    });
  };
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [copilotStatus, setCopilotStatus] = useState<CopilotStatusResponse | null>(null);
  const [permBusyHost, setPermBusyHost] = useState<string | null>(null);
  const [liveDenial, setLiveDenial] = useState<{
    tool: string;
    hostName: string;
    reason: string;
  } | null>(null);

  // Copilot 2.0: capability toggles, encrypted asset uploads, live context meter, budget alerts & session ops
  const [enableThinking, setEnableThinking] = useState(false);
  const [enableWebSearch, setEnableWebSearch] = useState(false);
  const [enablePromptCaching, setEnablePromptCaching] = useState(true);
  const [uploadingAsset, setUploadingAsset] = useState(false);
  const assetInputRef = useRef<HTMLInputElement>(null);
  const [contextUsage, setContextUsage] = useState<{
    used: number;
    window: number;
    model: string;
  } | null>(null);
  const [budgetAlert, setBudgetAlert] = useState<BudgetAlertDto | null>(null);
  const [compacting, setCompacting] = useState(false);
  const [branching, setBranching] = useState(false);

  const handleUploadChatAssets = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setUploadingAsset(true);
    try {
      const sid = isDraftKey(activeKey) ? undefined : activeKey;
      const uploaded: AiAssetDto[] = [];
      for (const file of Array.from(fileList).slice(0, 4)) {
        const asset = await api.uploadAiAsset(file, sid);
        uploaded.push(asset);
      }
      setAttachedAssets((prev) => [...prev, ...uploaded].slice(0, 6));
      onToast(
        zh
          ? `已加密上传 ${uploaded.length} 个素材文件`
          : `Uploaded ${uploaded.length} encrypted asset(s)`,
      );
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Asset upload failed');
    } finally {
      setUploadingAsset(false);
      if (assetInputRef.current) assetInputRef.current.value = '';
    }
  };

  const handleCompactSession = async () => {
    if (isDraftKey(activeKey) || compacting) return;
    setCompacting(true);
    try {
      const res = await api.compactAiSession(activeKey);
      if (res.compacted_messages > 0) {
        onToast(
          zh
            ? `已压缩 ${res.compacted_messages} 条较早历史消息并生成上下文摘要`
            : `Compacted ${res.compacted_messages} older messages`,
        );
        await openSession(activeKey);
      } else {
        onToast(zh ? '当前消息较少（≤6 条），无需压缩' : 'Session is already compact');
      }
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Compact session failed');
    } finally {
      setCompacting(false);
    }
  };

  const handleBranchSession = async () => {
    if (isDraftKey(activeKey) || branching) return;
    setBranching(true);
    try {
      const res = await api.branchAiSession(activeKey);
      onToast(
        zh
          ? `已从当前会话创建分支 (${res.copied_messages} 条历史消息)`
          : `Branched session (${res.copied_messages} messages)`,
      );
      await loadSessions();
      await openSession(res.session_id);
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Branch session failed');
    } finally {
      setBranching(false);
    }
  };

  const feedRef = useRef<HTMLDivElement>(null);
  const [showLatest, setShowLatest] = useState(false);
  const followLatest = useCallback(() => {
    const feed = feedRef.current;
    if (follow.current && feed) {
      feed.scrollTop = feed.scrollHeight;
      lastScrollTop.current = feed.scrollTop;
    }
  }, []);
  const scrollToLatest = useCallback(() => {
    follow.current = true;
    setShowLatest(false);
    followLatest();
  }, [followLatest]);
  const abortControllersRef = useRef<Map<string, AbortController>>(new Map());
  const runtimesRef = useRef(sessionRuntimes);
  runtimesRef.current = sessionRuntimes;
  const fetchedProvidersRef = useRef<Set<string>>(new Set());
  const initializedSessionsRef = useRef(false);

  useEffect(() => {
    const screen = window.matchMedia('(max-width:1079px)');
    const close = () => {
      if (screen.matches) {
        setHistoryOpen(false);
        setSideOpen(false);
      }
    };
    screen.addEventListener('change', close);
    return () => screen.removeEventListener('change', close);
  }, []);
  const hostNameMap = useMemo(() => {
    const m = new Map<string, string>();
    for (const h of hosts) m.set(h.id, h.name);
    return m;
  }, [hosts]);

  useEffect(() => {
    if (hosts.length) setSelectedHostIds((curr) => curr.filter((id) => hosts.some((h) => h.id === id)));
  }, [hosts]);

  const effectiveHostIds = useMemo(() => {
    if (allHostsMode) return hosts.map((h) => h.id);
    return selectedHostIds;
  }, [allHostsMode, hosts, selectedHostIds]);

  const currentRuntime = sessionRuntimes[activeKey] ?? { messages: [], streaming: false };
  const messages = currentRuntime.messages;
  const [running, setRunning] = useState<string[]>([]);
  const pendingExecution = Object.values(proposals).some((p) => p.status === 'executing');
  const needsSync = useRef(new Set<string>());
  const isCurrentStreaming = currentRuntime.streaming || running.includes(activeKey);
  const runningKeysCount = new Set([
    ...running,
    ...Object.keys(sessionRuntimes).filter((id) => sessionRuntimes[id].streaming),
  ]).size;

  const loadCopilotStatus = useCallback(async () => {
    if (!visible) return;
    try {
      const sid = isDraftKey(activeKey) ? undefined : activeKey;
      const st = await api.copilotStatus(effectiveHostIds, sid);
      setCopilotStatus(st);
    } catch {
      // non-fatal status polling error
    }
  }, [visible, effectiveHostIds, activeKey]);

  useEffect(() => {
    if (!visible) return;
    void loadCopilotStatus();
    const ms = isCurrentStreaming ? 3000 : 12000;
    const timer = window.setInterval(() => {
      void loadCopilotStatus();
    }, ms);
    return () => window.clearInterval(timer);
  }, [visible, isCurrentStreaming, loadCopilotStatus]);

  const handleChangeHostPermMode = async (hostId: string, mode: AiPermissionMode) => {
    setPermBusyHost(hostId);
    setLiveDenial(null);
    try {
      await api.setAiPermission({ host_id: hostId, mode });
      onToast(
        zh
          ? `已切换主机 AI 权限为「${
              mode === 'basic_monitor'
                ? '基础监控模式'
                : mode === 'deep_diagnostic'
                  ? '深度诊断模式'
                  : mode === 'collab_terminal'
                    ? '人工协同终端模式'
                    : '⚡ Turbo 全自动模式 (免审批)'
            }」`
          : `Updated AI mode to ${mode}`,
      );
      await loadCopilotStatus();
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Failed updating AI permission mode');
    } finally {
      setPermBusyHost(null);
    }
  };

  const allTargetsTurbo = Boolean(
    copilotStatus &&
    copilotStatus.hosts.length > 0 &&
    copilotStatus.hosts.every((h) => h.permission_mode === 'turbo'),
  );

  const commitToggleTurboScope = async (targets: string[], nextMode: AiPermissionMode) => {
    setPermBusyHost('__turbo_batch__');
    setLiveDenial(null);
    try {
      await Promise.all(targets.map((hid) => api.setAiPermission({ host_id: hid, mode: nextMode })));
      onToast(
        nextMode === 'turbo'
          ? zh
            ? `⚡ 已对当前 ${targets.length} 台主机开启 Turbo 全自动模式（所有操作无需审批，由 AI 自动执行）`
            : `⚡ Turbo mode enabled for ${targets.length} host(s)`
          : zh
            ? '已关闭 Turbo 模式，恢复为「深度诊断模式」'
            : 'Turbo mode disabled (Deep Diagnostic restored)',
      );
      await loadCopilotStatus();
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Failed toggling Turbo mode');
    } finally {
      setPermBusyHost(null);
    }
  };

  const handleToggleTurboScope = async () => {
    const targets = effectiveHostIds;
    if (targets.length === 0) {
      onToast(zh ? '请先选择至少一台目标主机再开启 Turbo 模式' : 'Select a target host first');
      setSideTab('control');
      toggleSide(true);
      return;
    }
    const nextMode: AiPermissionMode = allTargetsTurbo ? 'deep_diagnostic' : 'turbo';
    if (nextMode === 'turbo') {
      const names = targets.map((id) => hostNameMap.get(id) || id).join('、');
      setConfirmDlg({
        title: zh ? `为 ${targets.length} 台主机开启免审批 Turbo 模式` : `Enable Turbo mode for ${targets.length} host(s)`,
        impacts: [
          zh ? `受影响主机：${names}` : `Affected hosts: ${names}`,
          zh ? '开启后 AI 可直接修改并重启以下主机上的服务，无需逐次审批，此权限持续有效' : 'AI may modify and restart services autonomously without approval until disabled',
        ],
        danger: true,
        confirmLabel: zh ? '确认开启 Turbo' : 'Enable Turbo',
        onConfirm: () => commitToggleTurboScope(targets, nextMode),
      });
      return;
    }
    await commitToggleTurboScope(targets, nextMode);
  };

  const handleCloseDiagSession = async (sessionId: string) => {
    try {
      await api.closeDiagSession(sessionId);
      onToast(zh ? '已关闭受控 SSH 诊断会话' : 'Closed SSH diagnostic session');
      await loadCopilotStatus();
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Failed closing session');
    }
  };

  const loadConfig = useCallback(async () => {
    try {
      const [s, pList] = await Promise.all([api.getAiSettings(), api.listAiProviders()]);
      setSettings(s);
      setProviders(pList);
      setSelectedProviderId((curr) => {
        if (curr && pList.some((p) => p.id === curr)) return curr;
        return pList.find((p) => p.is_default)?.id ?? pList[0]?.id ?? '';
      });
    } catch {
      // ignore if locked
    }
  }, []);

  const loadSessions = useCallback(async () => {
    try {
      const list = await api.listAiSessions();
      setSessions(list);
      return list;
    } catch {
      return [] as AiChatSessionRecord[];
    }
  }, []);

  const openSession = useCallback(
    async (sessionId: string) => {
      const epoch = ++sessionEpoch.current;
      if (window.innerWidth < 1080) setHistoryOpen(false);
      setActiveKey(sessionId);
      setAllHostsMode(false);
      setSelectedHostIds([]);
      setWatchEnabled(false);

      setLoadingSessionKey(sessionId);
      try {
        const detail = await api.getAiSession(sessionId);
        if (epoch !== sessionEpoch.current) return;
        if (detail.running) needsSync.current.add(sessionId);
        setWatchEnabled(detail.session.watch_enabled);
        setWatchIntervalSecs(detail.session.watch_interval_secs || 30);
        if (detail.session.scope_mode === 'all') {
          setAllHostsMode(true);
        } else {
          setAllHostsMode(false);
          setSelectedHostIds(detail.session.host_ids);
        }
        if (detail.session.provider_id) {
          setRoute(false);
          setSelectedProviderId(detail.session.provider_id);
        }
        if (detail.session.model) {
          setSelectedModelOverride(detail.session.model);
        }

        // Only hydrate from DB if a background stream didn't start on this session while fetching.
        setSessionRuntimes((prev) => {
          if (abortControllersRef.current.has(sessionId)) return prev;
          return {
            ...prev,
            [sessionId]: {
              ...fromDetail(detail),
            },
          };
        });
      } catch (err) {
        onToast(err instanceof ApiError ? err.message : 'Failed to load chat session.');
      } finally {
        setLoadingSessionKey((curr) => (curr === sessionId ? null : curr));
      }
    },
    [onToast],
  );

  const loadProposalsAndAudit = useCallback(async () => {
    try {
      const filterHost = !allHostsMode && effectiveHostIds.length === 1 ? effectiveHostIds[0] : undefined;
      const [propList, logs] = await Promise.all([
        api.listProposals(filterHost, 60),
        api.listAuditLogs(filterHost, 100),
      ]);
      const map: Record<string, ActionProposalRecord> = {};
      for (const p of propList) map[p.id] = p;
      setProposals(map);
      setAuditLogs(logs);
    } catch {
      // ignore
    }
  }, [allHostsMode, effectiveHostIds]);

  const refreshFleet = useCallback(
    async (forceRefresh = false) => {
      if (!effectiveHostIds.length) {
        setFleetSummary(null);
        return;
      }
      setFleetLoading(true);
      try {
        const ids = allHostsMode ? undefined : effectiveHostIds;
        const summary = await api.fleetSummary(ids, forceRefresh);
        setFleetSummary(summary);
      } catch {
        // ignore transient error
      } finally {
        setFleetLoading(false);
      }
    },
    [hosts.length, allHostsMode, effectiveHostIds],
  );

  // Initial load: config + persisted sessions (auto-open most recent session!)
  useEffect(() => {
    void loadConfig();
    if (!initializedSessionsRef.current) {
      initializedSessionsRef.current = true;
      void (async () => {
        const list = await loadSessions();
        if (list.length > 0 && !sessionEpoch.current) {
          const last = sessionStorage.getItem('opslink.chat');
          await openSession(list.find((s) => s.id === last)?.id ?? list[0].id);
        }
      })();
    }
  }, [loadConfig, loadSessions, openSession]);

  useEffect(() => {
    if (visible) void loadProposalsAndAudit();
  }, [visible, loadProposalsAndAudit]);

  useEffect(() => {
    if (visible && fleetOpen && hosts.length > 0) {
      void refreshFleet(false);
    }
  }, [visible, fleetOpen, hosts.length, allHostsMode, effectiveHostIds.join(','), refreshFleet]);

  useEffect(() => {
    if (!watchEnabled || hosts.length === 0) return;
    const ms = Math.max(10, watchIntervalSecs) * 1000;
    const timer = window.setInterval(() => {
      void refreshFleet(true);
    }, ms);
    return () => window.clearInterval(timer);
  }, [watchEnabled, watchIntervalSecs, hosts.length, refreshFleet]);

  useEffect(() => {
    if (!isDraftKey(activeKey)) sessionStorage.setItem('opslink.chat', activeKey);
    if (!visible) return;
    let disposed = false,
      timer: number,
      busy = false;
    const observe = async () => {
      if (disposed || busy) return;
      busy = true;
      clearTimeout(timer);
      let next = 4000;
      try {
        const { sessions: ids } = await loadData<{ sessions: string[] }>('/ai/runs', {
          signal: AbortSignal.timeout(8000),
        });
        if (disposed) return;
        setRunning(ids);
        const pending = needsSync.current;
        for (const id of ids) pending.add(id);
        for (const id of pending) {
          if (abortControllersRef.current.has(id)) {
            next = 1600;
            continue;
          }
          if (ids.includes(id) && id !== activeKey) continue;
          if (id !== activeKey) {
            pending.delete(id);
            setSessionRuntimes((prev) =>
              prev[id] ? { ...prev, [id]: { ...prev[id], streaming: false } } : prev,
            );
            void loadSessions();
            continue;
          }
          const epoch = sessionEpoch.current;
          const detail = await loadData<Awaited<ReturnType<typeof api.getAiSession>>>(
            '/ai/sessions/' + encodeURIComponent(id),
            { signal: AbortSignal.timeout(8000) },
          );
          if (disposed || epoch !== sessionEpoch.current || abortControllersRef.current.has(id)) return;
          setSessionRuntimes((prev) => ({ ...prev, [id]: fromDetail(detail) }));
          if (!detail.running) {
            pending.delete(id);
            setRunning((list) => list.filter((k) => k !== id));
            void loadSessions();
            void loadProposalsAndAudit();
          } else next = 850;
        }
        if (
          !executingProposalIds.size &&
          ((sideOpen && sideTab !== 'control') || ids.length || pendingExecution)
        )
          void loadProposalsAndAudit();
        if (ids.length) next = Math.min(next, 1600);
      } catch {
        /* Reconnect on the next tick. Never replay a prompt. */
      } finally {
        busy = false;
        if (!disposed) timer = window.setTimeout(observe, next);
      }
    };
    const resume = () => {
      if (document.hidden) return;
      for (const [id, reader] of abortControllersRef.current) {
        if (!isDraftKey(id)) {
          needsSync.current.add(id);
          reader.abort();
        }
      }
      void observe();
    };
    if (!isDraftKey(activeKey) && runtimesRef.current[activeKey]?.streaming)
      needsSync.current.add(activeKey);
    void observe();
    window.addEventListener('online', resume);
    window.addEventListener('pageshow', resume);
    document.addEventListener('visibilitychange', resume);
    return () => {
      disposed = true;
      clearTimeout(timer);
      window.removeEventListener('online', resume);
      window.removeEventListener('pageshow', resume);
      document.removeEventListener('visibilitychange', resume);
    };
  }, [
    activeKey,
    visible,
    loadSessions,
    loadProposalsAndAudit,
    sideOpen,
    sideTab,
    executingProposalIds,
    pendingExecution,
  ]);

  const activeProvider = providers.find((p) => p.id === selectedProviderId) ?? null;
  const activeProviderId = activeProvider?.id ?? '';

  const fetchProviderModels = useCallback(async (prov: AiProviderDto) => {
    fetchedProvidersRef.current.add(prov.id);
    setModelErrors((v) => ({ ...v, [prov.id]: '' }));
    try {
      const res = await api.discoverModels({
        provider_id: prov.id,
        provider_type: prov.provider_type,
        proxy_mode: prov.proxy_mode,
      });
      setModelsByProvider((prev) => ({ ...prev, [prov.id]: res.models }));
    } catch (err) {
      if (prov.provider_type === 'nexus') {
        setModelsByProvider((v) => ({ ...v, [prov.id]: [] }));
        setModelErrors((v) => ({
          ...v,
          [prov.id]: err instanceof ApiError ? err.message : String(err),
        }));
      }
    }
  }, []);

  useEffect(() => {
    if (!visible || !activeProviderId) return;
    const prov = providers.find((p) => p.id === activeProviderId);
    if (prov && !fetchedProvidersRef.current.has(prov.id)) {
      void fetchProviderModels(prov);
    }
  }, [visible, activeProviderId, providers, fetchProviderModels]);

  useLayoutEffect(() => {
    if (visible) scrollToLatest();
  }, [activeKey, visible, scrollToLatest]);
  useLayoutEffect(() => {
    const feed = feedRef.current;
    if (!visible || !feed || !messages.length) return;
    followLatest();
    // Embedded diagrams, images and font loading can finish after a streamed turn.
    const observer = new ResizeObserver(followLatest);
    observer.observe(feed);
    if (feed.firstElementChild) observer.observe(feed.firstElementChild);
    return () => observer.disconnect();
  }, [visible, activeKey, messages.length, loadingSessionKey, followLatest]);
  useEffect(
    () => () => {
      for (const ctrl of abortControllersRef.current.values()) ctrl.abort();
    },
    [],
  );

  // Starting a new chat creates a fresh draft slot WITHOUT stopping any currently running conversation!
  function startNewSession() {
    sessionEpoch.current++;
    setWatchEnabled(false);
    setSelectedHostIds([]);
    setAllHostsMode(false);
    if (window.innerWidth < 1080) setHistoryOpen(false);
    const freshKey = makeDraftKey();
    setActiveKey(freshKey);
    promptRef.current?.focus();
  }

  async function stopCurrentSession() {
    if (isDraftKey(activeKey)) return;
    try {
      await loadData('/ai/sessions/' + encodeURIComponent(activeKey) + '/stop', { method: 'POST' });
      needsSync.current.add(activeKey);
    } catch (e) {
      onToast(e instanceof ApiError ? e.message : 'Failed to stop response');
    }
  }

  function handleDeleteSession(sess: AiChatSessionRecord) {
    if (sessionRuntimes[sess.id]?.streaming || running.includes(sess.id)) {
      onToast(zh ? '请先停止生成' : 'Stop this reply first');
      return;
    }
    setConfirmDlg({
      title: zh ? `删除会话「${sess.title}」` : `Delete session "${sess.title}"`,
      impacts: [
        zh ? '该会话的历史对话记录将被永久移除，无法恢复' : 'Conversation history in this session will be permanently deleted',
        zh ? '已执行的审计记录仍会保留' : 'Audit history remains preserved',
      ],
      danger: true,
      confirmLabel: zh ? '确认删除' : 'Delete',
      onConfirm: async () => {
        try {
          await api.deleteAiSession(sess.id);
          const nextList = sessions.filter((s) => s.id !== sess.id);
          setSessions(nextList);
          setSessionRuntimes((prev) => {
            const copy = { ...prev };
            delete copy[sess.id];
            return copy;
          });
          if (activeKey === sess.id) {
            if (nextList.length > 0) {
              void openSession(nextList[0].id);
            } else {
              startNewSession();
            }
          }
        } catch (err) {
          onToast(err instanceof ApiError ? err.message : 'Failed to delete session.');
        }
      },
    });
  }

  function toggleHostInScope(hostId: string) {
    if (allHostsMode) {
      setAllHostsMode(false);
      setSelectedHostIds([hostId]);
      return;
    }
    setSelectedHostIds((curr) => {
      if (curr.includes(hostId)) {
        const next = curr.filter((id) => id !== hostId);
        return next;
      }
      return [...curr, hostId];
    });
  }

  async function toggleWatch() {
    const next = !watchEnabled;
    setWatchEnabled(next);
    if (next) {
      void refreshFleet(true);
    }
    if (!isDraftKey(activeKey)) {
      try {
        await api.updateAiSession(activeKey, {
          watch_enabled: next,
          watch_interval_secs: watchIntervalSecs,
        });
      } catch {
        // non-fatal
      }
    }
  }

  async function handleWatchIntervalChange(secs: number) {
    setWatchIntervalSecs(secs);
    if (!isDraftKey(activeKey)) {
      try {
        await api.updateAiSession(activeKey, {
          watch_enabled: watchEnabled,
          watch_interval_secs: secs,
        });
      } catch {
        // non-fatal
      }
    }
  }

  async function sendPrompt(promptText: string) {
    const slashImage = /^\s*\/(?:image|画图|生图)(?:\s+|$)/i;
    const mode = imageMode ?? (slashImage.test(promptText) ? 'auto' : undefined);
    const trimmed = mode
      ? promptText.replace(slashImage, '').trim()
      : promptText.trim() ||
        (files.length || attachedAssets.length
          ? zh
            ? '请分析附件'
            : 'Please analyze the attachments'
          : '');
    if (
      mode &&
      (!trimmed ||
        files.length ||
        attachedAssets.length ||
        new TextEncoder().encode(trimmed).length > 8000)
    ) {
      onToast(
        zh
          ? '请移除附件，并输入不超过 8000 字节的图片描述'
          : 'Remove attachments and describe the image in 1–8000 bytes.',
      );
      return;
    }
    if (!trimmed || isCurrentStreaming || reading || uploadingAsset || loadingSessionKey === activeKey)
      return;
    follow.current = true;
    sessionEpoch.current++;
    if (!selectedProviderId) {
      onOpenAiAdmin?.('providers');
      onToast(t('ai.configureFirstToast'));
      return;
    }

    if (abortControllersRef.current.has(activeKey)) return;
    let streamKey = activeKey;
    let finished = false;
    const existingMsgs = runtimesRef.current[streamKey]?.messages ?? [];
    const activeModelName = activeModel;
    if (
      !route &&
      activeProvider?.provider_type === 'nexus' &&
      !detectedForActive.some((m) => m.id === activeModelName)
    ) {
      onToast(
        modelErrors[activeProvider.id] ||
          (zh ? '请刷新并选择已授权的 Nexus AI 模型' : 'Refresh and select an authorized Nexus AI model'),
      );
      return;
    }

    const userMsg: ChatItem = {
      id: `u-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      role: 'user',
      content: trimmed,
      attachments: files,
      tools: [],
      proposalIds: [],
    };
    const assistantId = `a-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const assistantPlaceholder: ChatItem = {
      id: assistantId,
      role: 'assistant',
      content: '',
      tools: [],
      proposalIds: [],
      model: activeModelName,
      generating: mode ? (zh ? '正在生成图片…' : 'Creating image…') : undefined,
    };

    const historyPayload = [{ role: userMsg.role, content: userMsg.content }];
    let historySize = trimmed.length;
    for (const m of existingMsgs.slice(-40).reverse()) {
      if (!m.content || m.error) continue;
      historySize += m.content.length;
      if (historySize > 125000) break;
      historyPayload.unshift({ role: m.role, content: m.content });
    }
    while (historyPayload[0].role !== 'user') historyPayload.shift();
    const missing = existingMsgs.slice(0, existingMsgs.length - historyPayload.length + 1);
    const pinned = missing.filter(
      (m, i) =>
        m.role === 'user' &&
        !m.error &&
        (i === 0 || /不要|禁止|同意|确认|拒绝|必须|不得|never |do not |must |approved/i.test(m.content)),
    );
    for (const m of pinned.reverse()) {
      if (historyPayload.length >= 100 || historySize + m.content.length > 128000) break;
      historySize += m.content.length;
      historyPayload.unshift({ role: m.role, content: m.content });
    }

    setSessionRuntimes((prev) => ({
      ...prev,
      [streamKey]: {
        messages: [...(prev[streamKey]?.messages ?? []), userMsg, assistantPlaceholder],
        streaming: true,
      },
    }));
    const pendingAssetIds = attachedAssets.map((a) => a.id);
    setMoreOpen(false);
    setDrafts((prev) => ({ ...prev, [activeKey]: { input: '', files: [] } }));

    const controller = new AbortController();
    abortControllersRef.current.set(streamKey, controller);

    const mutateAssistant = (key: string, fn: (m: ChatItem) => ChatItem) => {
      setSessionRuntimes((prev) => {
        const cur = prev[key];
        if (!cur) return prev;
        return {
          ...prev,
          [key]: {
            ...cur,
            messages: cur.messages.map((m) => (m.id === assistantId ? fn(m) : m)),
          },
        };
      });
    };

    try {
      await streamSsePost(
        '/ai/chat',
        {
          session_id: isDraftKey(streamKey) ? undefined : streamKey,
          host_ids: allHostsMode ? [] : effectiveHostIds,
          all_hosts: allHostsMode,
          provider_id: selectedProviderId,
          route,
          request_id: crypto.randomUUID?.(),
          model_override:
            !route && activeModelName && activeModelName !== activeProvider?.model
              ? activeModelName
              : undefined,
          image_mode: mode,
          asset_ids: pendingAssetIds,
          enable_thinking: enableThinking,
          enable_web_search: enableWebSearch,
          enable_prompt_caching: enablePromptCaching,
          messages: mode ? historyPayload.slice(-1) : historyPayload,
          attachments: files.map(({ name, mime, data }) => ({ name, mime, data })),
        },
        (evt) => {
          const type = String(evt.type ?? '');
          if (type === 'session' && evt.session) {
            const sess = evt.session as AiChatSessionRecord;
            needsSync.current.add(sess.id);
            const prevKey = streamKey;
            setSessionRuntimes((prev) => {
              const rt = prev[prevKey];
              if (!rt) return prev;
              return {
                ...prev,
                [prevKey]: {
                  ...rt,
                  messages: rt.messages.map((m) =>
                    m.id === userMsg.id
                      ? { ...m, id: String(evt.user_id), attachments: evt.attachments as ChatFile[] }
                      : m,
                  ),
                },
              };
            });
            if (prevKey !== sess.id) {
              streamKey = sess.id;
              setDrafts((prev) => {
                const copy = { ...prev, [sess.id]: prev[prevKey] ?? { input: '', files: [] } };
                delete copy[prevKey];
                return copy;
              });
              const ctrl = abortControllersRef.current.get(prevKey);
              if (ctrl) {
                abortControllersRef.current.delete(prevKey);
                abortControllersRef.current.set(sess.id, ctrl);
              }
              setSessionRuntimes((prev) => {
                const moved = prev[prevKey];
                if (!moved) return prev;
                const copy = { ...prev };
                delete copy[prevKey];
                copy[sess.id] = moved;
                return copy;
              });
              // Only follow the session ID if user is still viewing this exact draft!
              setActiveKey((curr) => (curr === prevKey ? sess.id : curr));
            }
            setSessions((prev) => {
              const without = prev.filter((s) => s.id !== sess.id);
              return [sess, ...without];
            });
          } else if (type === 'route') {
            mutateAssistant(streamKey, (m) => ({ ...m, model: String(evt.model) }));
          } else if (type === 'usage') {
            const cUsed = Number(evt.context_used ?? 0);
            const cWin = Number(evt.context_window ?? 0);
            if (cWin > 0) {
              setContextUsage({
                used: cUsed,
                window: cWin,
                model: String(evt.model ?? activeModelName),
              });
            }
          } else if (type === 'budget_alert' && evt.alert) {
            const al = evt.alert as BudgetAlertDto;
            setBudgetAlert(al);
            onToast(
              zh
                ? `⚠️ 预算预警 (${al.scope}): 已用 ${al.percent.toFixed(0)}% (${al.used}/${al.limit})`
                : `Budget alert (${al.scope}): ${al.percent.toFixed(0)}% used`,
            );
          } else if (type === 'reasoning_summary_delta') {
            const delta = String(evt.delta ?? '');
            if (delta) {
              mutateAssistant(streamKey, (m) => ({
                ...m,
                reasoning: (m.reasoning ?? '') + delta,
              }));
            }
          } else if (type === 'image_generation_start') {
            const mdl = String(evt.model_id ?? '');
            const del = Boolean(evt.delegated);
            mutateAssistant(streamKey, (m) => ({
              ...m,
              model: mode ? mdl : m.model,
              generating: zh
                ? `正在生成图片 · ${mdl}${del ? ' · 授权路由' : ''}`
                : `Creating image · ${mdl}${del ? ' · delegated' : ''}`,
            }));
          } else if (type === 'image_generation_complete') {
            mutateAssistant(streamKey, (m) => ({ ...m, generating: undefined }));
            const task = evt.task as ImageTaskDto | undefined;
            if (task?.assets?.length) {
              mutateAssistant(streamKey, (m) => {
                const prev = m.generatedAssets ?? [];
                const merged = [...prev];
                for (const a of task.assets) {
                  if (!merged.some((x) => x.id === a.id)) merged.push(a);
                }
                return { ...m, generatedAssets: merged };
              });
            }
          } else if (type === 'file_created' && evt.asset) {
            const asset = evt.asset as AiAssetDto;
            mutateAssistant(streamKey, (m) => {
              const prev = m.generatedAssets ?? [];
              if (prev.some((x) => x.id === asset.id)) return m;
              return { ...m, generatedAssets: [...prev, asset] };
            });
          } else if (type === 'text') {
            const delta = String(evt.delta ?? '');
            mutateAssistant(streamKey, (m) => ({ ...m, content: m.content + delta }));
          } else if (type === 'tool_start') {
            const trace: PersistedToolTrace = {
              call_id: String(evt.call_id ?? ''),
              name: String(evt.name ?? ''),
              arguments: evt.arguments,
              status: 'running',
            };
            mutateAssistant(streamKey, (m) => ({ ...m, tools: [...m.tools, trace] }));
          } else if (type === 'tool_result') {
            const cid = String(evt.call_id ?? '');
            const ok = Boolean(evt.ok);
            const preview = String(evt.preview ?? '');
            mutateAssistant(streamKey, (m) => ({
              ...m,
              tools: m.tools.map((tr) =>
                tr.call_id === cid && tr.status === 'running'
                  ? {
                      ...tr,
                      evidence_id: typeof evt.evidence_id === 'string' ? evt.evidence_id : undefined,
                      status: evt.status === 'pending' ? 'pending' : ok ? 'ok' : 'failed',
                      preview,
                    }
                  : tr,
              ),
            }));
          } else if (type === 'permission_denied') {
            const reason = String(evt.reason ?? 'Permission denied');
            const tool = String(evt.tool ?? '');
            const hname = String(evt.host_name ?? '');
            setLiveDenial({ tool, hostName: hname, reason });
            onToast(reason);
            void loadCopilotStatus();
          } else if (type === 'proposal' && evt.proposal) {
            const prop = evt.proposal as ActionProposalRecord;
            setProposals((prev) => ({ ...prev, [prop.id]: prop }));
            mutateAssistant(streamKey, (m) =>
              m.proposalIds.includes(prop.id) ? m : { ...m, proposalIds: [...m.proposalIds, prop.id] },
            );
          } else if (type === 'done') {
            finished = evt.status !== 'stopped';
            const doneErrCode = typeof evt.error_code === 'string' ? evt.error_code : undefined;
            const doneErrDetails =
              evt.error_details && typeof evt.error_details === 'object'
                ? (evt.error_details as StructuredGatewayError)
                : undefined;
            mutateAssistant(streamKey, (m) => ({
              ...m,
              generating: undefined,
              content: String(evt.content ?? m.content),
              error: evt.error ? String(evt.error) : m.error,
              errorCode: doneErrCode ?? m.errorCode,
              errorDetails: doneErrDetails ?? m.errorDetails,
              attachments: evt.attachments as ChatFile[],
            }));
            if (evt.saved !== false && evt.message_id)
              mutateAssistant(streamKey, (m) => ({ ...m, id: String(evt.message_id) }));
            if (evt.saved === false) onToast(zh ? '回复未能保存' : 'Response could not be saved');
          } else if (type === 'error') {
            const errMsg = String(evt.error ?? 'AI error');
            const errCode = typeof evt.code === 'string' ? evt.code : undefined;
            const errDetails =
              evt.details && typeof evt.details === 'object'
                ? (evt.details as StructuredGatewayError)
                : undefined;
            mutateAssistant(streamKey, (m) => ({
              ...m,
              generating: undefined,
              error: errMsg,
              errorCode: errCode,
              errorDetails: errDetails,
            }));
          }
        },
        controller.signal,
      );
    } catch (err) {
      if ((err as Error).name !== 'AbortError') {
        const msg = err instanceof ApiError ? err.message : 'Streaming request failed';
        mutateAssistant(streamKey, (m) => ({ ...m, generating: undefined, error: msg }));
      }
    } finally {
      abortControllersRef.current.delete(streamKey);
      if (!finished && !isDraftKey(streamKey)) needsSync.current.add(streamKey);
      if (finished) {
        needsSync.current.delete(streamKey);
        setRunning((prev) => prev.filter((id) => id !== streamKey));
      }
      const reconnecting = !finished && needsSync.current.has(streamKey);
      setSessionRuntimes((prev) => {
        const cur = prev[streamKey];
        if (!cur) return prev;
        return { ...prev, [streamKey]: { ...cur, streaming: reconnecting } };
      });
      void loadSessions();
      void loadProposalsAndAudit();
      void loadCopilotStatus();
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void sendPrompt(input);
  }

  async function handleApproveProposal(proposal: ActionProposalRecord, confirmed = false) {
    if (executingProposalIds.has(proposal.id)) return;
    if (['high', 'critical'].includes(proposal.risk_level) && !confirmed) {
      const targetName = hostNameMap.get(proposal.host_id) || proposal.host_id;
      setConfirmDlg({
        title: zh ? `确认执行高风险提案 · ${proposal.title}` : `Confirm high-risk proposal · ${proposal.title}`,
        impacts: [
          zh ? `目标主机：${targetName}（风险等级：${proposal.risk_level}）` : `Target host: ${targetName} (risk: ${proposal.risk_level})`,
          zh ? `待执行命令：${proposal.command}` : `Command: ${proposal.command}`,
          zh ? `回滚方案：${proposal.rollback_plan || '无自动回滚，请人工核实'}` : `Rollback: ${proposal.rollback_plan || 'Manual verification required'}`,
        ],
        danger: true,
        confirmLabel: zh ? '确认执行' : 'Execute',
        onConfirm: () => handleApproveProposal(proposal, true),
      });
      return;
    }
    setExecutingProposalIds((prev) => new Set(prev).add(proposal.id));

    try {
      await streamSsePost(
        `/ai/proposals/${encodeURIComponent(proposal.id)}/approve`,
        undefined,
        (evt) => {
          const type = String(evt.type ?? '');
          if (type === 'output') {
            const chunk = String(evt.data ?? '');
            setProposals((prev) => {
              const cur = prev[proposal.id];
              if (!cur) return prev;
              return {
                ...prev,
                [proposal.id]: { ...cur, output_log: cur.output_log + chunk },
              };
            });
          } else if (type === 'done' && evt.proposal) {
            const updated = evt.proposal as ActionProposalRecord;
            setProposals((prev) => ({ ...prev, [updated.id]: updated }));
          } else if (type === 'done' && evt.error) onToast(String(evt.error));
        },
        undefined,
        proposal.id,
      );
      needsSync.current.add(activeKey);
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Failed to execute approved proposal.');
    } finally {
      setExecutingProposalIds((prev) => {
        const next = new Set(prev);
        next.delete(proposal.id);
        return next;
      });
      void loadProposalsAndAudit();
    }
  }

  async function handleRejectProposal(proposal: ActionProposalRecord) {
    try {
      const updated = await api.rejectProposal(proposal.id);
      setProposals((prev) => ({ ...prev, [updated.id]: updated }));
      onToast(t('ai.proposalRejectToast', { title: proposal.title }));
      void loadProposalsAndAudit();
    } catch (err) {
      onToast(err instanceof ApiError ? err.message : 'Failed to reject proposal.');
    }
  }

  const activeModel = selectedModelOverride || activeProvider?.model || '';
  const detectedForActive = activeProvider ? (modelsByProvider[activeProvider.id] ?? []) : [];
  const [usageTick, signalUsage] = useState(0);
  const usage = useUsage(
    activeKey,
    !route && activeProvider?.provider_type === 'nexus' ? activeProviderId : '',
    visible,
    isCurrentStreaming,
    String(messages.at(-1)?.id) + '-' + usageTick,
  );
  const costs = useMemo(
    () => new Map(usage.local?.messages?.map((row) => [row.key, row])),
    [usage.local],
  );
  const proposalList = Object.values(proposals).sort((a, b) => b.created_at.localeCompare(a.created_at));
  const pendingProposalsCount = proposalList.filter((p) => p.status === 'pending').length;
  const activeSession = sessions.find((s) => s.id === activeKey);
  const activeSessionTitle = activeSession?.title || (zh ? '新对话' : 'New chat');
  const scopeBadgeText = allHostsMode
    ? zh
      ? `全部 ${hosts.length} 台`
      : `All ${hosts.length}`
    : effectiveHostIds.length > 0
      ? effectiveHostIds.length === 1
        ? (hostNameMap.get(effectiveHostIds[0]) ?? '1')
        : zh
          ? `${effectiveHostIds.length} 台主机`
          : `${effectiveHostIds.length} hosts`
      : zh
        ? '仅对话'
        : 'Chat only';

  const welcome = messages.length === 0 && loadingSessionKey !== activeKey;
  const starters = imageMode
    ? [
        {
          icon: Box,
          title: zh ? '等距插画' : 'Isometric',
          prompt: zh
            ? '为云服务控制台绘制等距插画，青蓝色主机集群悬浮在深色背景上，光线柔和。'
            : 'An isometric cloud console illustration with teal servers and soft lighting on a dark background.',
        },
        {
          icon: Picture,
          title: zh ? '产品海报' : 'Poster',
          prompt: zh
            ? '设计一张云原生运维平台的极简海报，保留标题区，以数据流作为视觉中心。'
            : 'Design a minimal cloud operations poster with data flows and room for a headline.',
        },
        {
          icon: Sparkles,
          title: zh ? '应用图标' : 'App icon',
          prompt: zh
            ? '设计一枚运维应用图标，将终端光标与云朵融为一个简洁清晰的图形。'
            : 'Design an operations app icon combining a terminal prompt with a simple cloud shape.',
        },
      ]
    : [
        { icon: Activity, title: zh ? '资源巡检' : 'Health check', prompt: t('ai.starter1') },
        { icon: Box, title: zh ? '故障排查' : 'Troubleshoot', prompt: t('ai.starter2') },
        {
          icon: Network,
          title: zh ? '架构梳理' : 'Architecture',
          prompt: zh
            ? '根据附件中的服务与依赖绘制 Mermaid 架构图，标出故障点。'
            : 'Map the services in the attached files in a Mermaid architecture diagram.',
        },
        {
          icon: FileCheck2,
          title: zh ? '变更审查' : 'Review changes',
          prompt: zh
            ? '审查附件中的配置变更，逐项列出部署风险、验证与回退步骤。'
            : 'Review the attached configuration changes for risk, verification and rollback.',
        },
      ];
  const activeIncidents = live?.hosts?.reduce((a, h) => a + h.alerts, 0) ?? 0;
  const sendLabel = imageMode ? (zh ? '生成' : 'Create') : t('ai.send');

  return (
    <div
      className={
        'ai-space relative flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-canvas' +
        (immersive && visible ? ' immersive' : '')
      }
      onDragOver={(e) => {
        if (e.dataTransfer.types.includes('Files')) {
          e.preventDefault();
          setDragging(true);
        }
      }}
      onDragLeave={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node)) setDragging(false);
      }}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        void addFiles(Array.from(e.dataTransfer.files));
      }}
    >
      {dragging && <div className="drop-mask">{zh ? '松开以添加附件' : 'Drop to attach'}</div>}

      {/* Main 3-Column Layout: Slim Left Sessions | Maximized Chat Column | Compact Right Control & Inspector Panel */}
      <div className="chat-body relative flex min-h-0 flex-1 overflow-hidden">
        {(historyOpen || sideOpen) && (
          <button
            className="chat-mask"
            aria-label="Close"
            onClick={() => {
              setHistoryOpen(false);
              setSideOpen(false);
            }}
          />
        )}

        {/* Slim, Cleanly Aligned Left Persisted Chat Sessions Rail */}
        {historyOpen && (
          <aside className="ai-history-rail flex shrink-0 flex-col overflow-hidden border-r border-subtle bg-panel">
            <div className="flex h-10 shrink-0 items-center justify-between gap-1 border-b border-subtle px-2.5 text-xs">
              <div className="flex min-w-0 items-center gap-1.5">
                <History className="h-3.5 w-3.5 shrink-0 text-accent" />
                <span className="truncate font-semibold text-primary">
                  {zh ? '历史会话' : 'Sessions'}
                </span>
                {sessions.length > 0 && (
                  <span className="rounded bg-elevated px-1.5 py-0.5 text-[10px] tabular-nums text-muted">
                    {sessions.length}
                  </span>
                )}
              </div>
              <div className="flex shrink-0 items-center gap-0.5">
                <button
                  type="button"
                  onClick={startNewSession}
                  title={t('ai.newSession')}
                  className="hover-elevated rounded-md p-1 text-accent"
                >
                  <MessageSquarePlus className="h-3.5 w-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => toggleHistory(false)}
                  title={zh ? '收起会话栏' : 'Collapse sessions'}
                  className="hover-elevated rounded-md p-1 text-muted hover:text-primary"
                >
                  <PanelLeftClose className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>

            <div className="shrink-0 border-b border-subtle px-2 py-1.5">
              <div className="relative">
                <Search className="pointer-events-none absolute top-1/2 left-2 h-3 w-3 -translate-y-1/2 text-muted" />
                <input
                  value={historySearch}
                  onChange={(e) => setHistorySearch(e.target.value)}
                  placeholder={zh ? '搜索会话…' : 'Search…'}
                  className="input-themed h-7 w-full rounded-lg pr-2 pl-6.5 text-[11px]"
                />
              </div>
            </div>

            <div className="flex-1 space-y-1 overflow-y-auto p-1.5 text-xs">
              {sessions.length === 0 ? (
                <div className="mt-6 px-2 text-center text-[11px] leading-relaxed text-muted">
                  {t('ai.noSessions')}
                </div>
              ) : (
                sessions
                  .filter((s) =>
                    (s.title + ' ' + (s.last_message_preview || ''))
                      .toLowerCase()
                      .includes(historySearch.toLowerCase()),
                  )
                  .map((sess) => {
                    const active = sess.id === activeKey;
                    const runningInBg =
                      running.includes(sess.id) || Boolean(sessionRuntimes[sess.id]?.streaming);
                    return (
                      <div
                        key={sess.id}
                        className={`ai-sess-item group flex items-center gap-1 rounded-lg border px-2 py-1.5 transition ${
                          active
                            ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                            : 'hover-elevated border-transparent bg-transparent hover:border-subtle'
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => void openSession(sess.id)}
                          className="min-w-0 flex-1 text-left"
                        >
                          <div className="flex items-center gap-1.5">
                            {runningInBg && (
                              <Loader2 className="h-3 w-3 shrink-0 animate-spin text-accent" />
                            )}
                            <span className="truncate text-[11.5px] font-medium text-primary">
                              {sess.title}
                            </span>
                          </div>
                          <div className="mt-0.5 flex items-center justify-between gap-1 text-[10px] text-muted">
                            {runningInBg ? (
                              <span className="truncate rounded bg-[var(--accent-soft)] px-1 text-accent">
                                {t('ai.bgRunning')}
                              </span>
                            ) : (
                              <span className="truncate rounded bg-elevated px-1">
                                {sess.scope_mode === 'all'
                                  ? 'ALL'
                                  : sess.host_ids.length
                                    ? sess.host_ids.length + (zh ? ' 台' : 'h')
                                    : zh
                                      ? '仅对话'
                                      : 'Chat'}
                              </span>
                            )}
                            <span className="shrink-0 tabular-nums">
                              {sess.message_count}
                              {zh ? '条' : ''} ·{' '}
                              {new Date(sess.updated_at).toLocaleTimeString([], {
                                hour: '2-digit',
                                minute: '2-digit',
                              })}
                            </span>
                          </div>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteSession(sess)}
                          title={t('common.delete')}
                          className="shrink-0 rounded p-1 text-muted opacity-0 transition group-hover:opacity-100 focus:opacity-100 hover-text-danger"
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    );
                  })
              )}
            </div>
          </aside>
        )}

        {/* Maximized Center Chat Column */}
        <div className="copilot-main flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
          <header className="ai-topbar flex h-10 shrink-0 items-center justify-between gap-2 border-b border-subtle bg-panel/80 px-2.5 text-xs">
            <div className="copilot-context flex min-w-0 flex-1 items-center gap-1.5">
              {!historyOpen && (
                <button
                  type="button"
                  title={zh ? '展开历史会话' : 'Show sessions'}
                  onClick={() => toggleHistory(true)}
                  className="hover-elevated flex h-7 items-center gap-1 rounded-lg px-1.5 text-muted hover:text-primary"
                >
                  <PanelLeftOpen size={16} />
                </button>
              )}
              <button
                type="button"
                title={t('ai.newSession')}
                onClick={startNewSession}
                className="hover-elevated flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-accent"
              >
                <MessageSquarePlus className="h-4 w-4" />
              </button>
              <div className="copilot-model" title={activeSessionTitle}>
                {' '}
                <ModelSwitcher
                  providers={providers}
                  selectedProviderId={selectedProviderId}
                  selectedModel={activeModel}
                  routeEnabled={route}
                  routingLabel={
                    routing
                      ? routing === 'balance'
                        ? zh
                          ? '轮询'
                          : 'Balance'
                        : zh
                          ? '主备'
                          : 'Fallback'
                      : undefined
                  }
                  discoveredByProvider={modelsByProvider}
                  onSelect={(pid, mid) => {
                    setRoute(false);
                    setSelectedProviderId(pid);
                    setSelectedModelOverride(mid);
                  }}
                  onSelectAutoRoute={routing ? () => setRoute(true) : undefined}
                  onOpenAdmin={onOpenAiAdmin}
                  onRefreshModels={(prov) => void fetchProviderModels(prov)}
                />
              </div>
              <button
                className="scope-strip"
                type="button"
                onClick={() => {
                  setSideTab('control');
                  toggleSide(true);
                }}
                aria-label={zh ? `选择主机范围，${scopeBadgeText}` : `Select hosts, ${scopeBadgeText}`}
                title={zh ? `选择主机范围 · ${scopeBadgeText}` : `Select hosts · ${scopeBadgeText}`}
              >
                <Server size={14} />
                <span className="text-primary truncate">{scopeBadgeText}</span>
              </button>
              {immersive && effectiveHostIds.length > 0 && (
                <span className="copilot-target" title={scopeBadgeText}>
                  {scopeBadgeText}
                </span>
              )}
              {runningKeysCount > 0 && (
                <span
                  className="copilot-running inline-flex shrink-0 items-center gap-1 text-[11px] text-accent"
                  title={t('ai.bgCountBadge', { n: runningKeysCount })}
                >
                  <Loader2 className="h-3 w-3 animate-spin" />
                  <span>{t('ai.bgCountBadge', { n: runningKeysCount })}</span>
                </span>
              )}
            </div>

            <div className="copilot-tools flex shrink-0 items-center gap-1">
              <div ref={moreRef} className="relative">
                <button
                  className="copilot-icon"
                  type="button"
                  title={zh ? '更多操作' : 'More actions'}
                  aria-expanded={moreOpen}
                  onClick={() => setMoreOpen(!moreOpen)}
                >
                  <Ellipsis size={16} />
                </button>
                {moreOpen && (
                  <div className="copilot-more surface-modal" onClick={() => setMoreOpen(false)}>
                    <button type="button" onClick={() => onOpenAiAdmin?.('providers')}>
                      <Settings2 size={14} />
                      {zh ? 'AI 管理中心' : 'AI admin'}
                    </button>
                    {effectiveHostIds.length > 0 && (
                      <button
                        type="button"
                        disabled={permBusyHost === '__turbo_batch__'}
                        onClick={() => void handleToggleTurboScope()}
                        title={
                          allTargetsTurbo
                            ? zh
                              ? 'Turbo 全自动模式已开启（点击关闭并恢复深度诊断模式）'
                              : 'Turbo mode active (click to disable)'
                            : zh
                              ? '开启 Turbo 全自动模式：所有操作无需审批确认，由 AI 直接执行完成'
                              : 'Enable Turbo autonomous mode (no approval required)'
                        }
                        className={`flex h-7 items-center gap-1 rounded-lg border px-2 text-[11px] font-semibold transition disabled:opacity-50 ${
                          allTargetsTurbo
                            ? 'border-warning bg-warning-soft text-warning shadow-[0_0_12px_rgba(245,158,11,0.22)] hover-bg-warning-soft'
                            : 'hover-elevated border-subtle bg-card text-secondary hover-text-warning'
                        }`}
                      >
                        <Zap
                          className={`h-3.5 w-3.5 ${allTargetsTurbo ? 'fill-amber-400 text-warning' : ''}`}
                        />
                        <span>{allTargetsTurbo ? (zh ? 'Turbo 开启' : 'Turbo ON') : 'Turbo'}</span>
                      </button>
                    )}
                    {!isDraftKey(activeKey) && (
                      <>
                        <button
                          type="button"
                          disabled={compacting || isCurrentStreaming}
                          onClick={() => void handleCompactSession()}
                          title={zh ? '压缩较早历史消息以节省上下文窗口' : 'Compact older context'}
                          className="hover-elevated hidden h-7 items-center gap-1 rounded-lg border border-subtle bg-card px-2 text-[10.5px] text-secondary hover:text-primary disabled:opacity-45 lg:flex"
                        >
                          <Minimize className="h-3 w-3" />
                          <span>{zh ? '压缩' : 'Compact'}</span>
                        </button>
                        <button
                          type="button"
                          disabled={branching || isCurrentStreaming}
                          onClick={() => void handleBranchSession()}
                          title={zh ? '从当前会话创建独立分支' : 'Branch session'}
                          className="hover-elevated hidden h-7 items-center gap-1 rounded-lg border border-subtle bg-card px-2 text-[10.5px] text-secondary hover:text-primary disabled:opacity-45 lg:flex"
                        >
                          <GitBranch className="h-3 w-3" />
                          <span>{zh ? '分支' : 'Branch'}</span>
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>
              <button
                className="copilot-icon"
                type="button"
                aria-label={zh ? 'AI 管理中心' : 'AI Admin'}
                title={zh ? 'AI 管理中心' : 'AI Admin'}
                onClick={() =>
                  onOpenAiAdmin
                    ? onOpenAiAdmin('providers')
                    : onToast(zh ? '请前往「设置 → AI 管理中心」配置模型' : 'Open Settings → AI Admin')
                }
              >
                <Settings2 size={16} />
              </button>
              {pendingProposalsCount > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setSideTab('proposals');
                    toggleSide(true);
                  }}
                  aria-label={
                    zh ? `${pendingProposalsCount} 项待审批` : `${pendingProposalsCount} awaiting review`
                  }
                  className="pending-action flex h-7 items-center gap-1 rounded-lg border border-warning bg-warning-soft px-2 text-[11px] font-medium text-warning hover-bg-warning-soft"
                >
                  <ClipboardList className="h-3.5 w-3.5" />
                  <span>{pendingProposalsCount}</span>
                </button>
              )}
              <button
                type="button"
                title={
                  immersive ? (zh ? '退出沉浸模式' : 'Exit focus mode') : zh ? '沉浸模式' : 'Focus mode'
                }
                aria-pressed={immersive}
                aria-label={zh ? '沉浸模式' : 'Focus mode'}
                onClick={() => {
                  if (!immersive) {
                    setHistoryOpen(false);
                    setSideOpen(false);
                  }
                  expand(!immersive);
                }}
                className={`hover-elevated flex h-7 w-7 items-center justify-center rounded-lg transition ${
                  immersive ? 'badge-accent' : 'text-muted hover:text-primary'
                }`}
              >
                {immersive ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
              </button>
              <button
                type="button"
                title={
                  sideOpen
                    ? zh
                      ? '收起右侧控制台'
                      : 'Hide inspector'
                    : zh
                      ? '展开右侧控制台'
                      : 'Show inspector'
                }
                aria-label={zh ? '运维面板' : 'Copilot panel'}
                aria-expanded={sideOpen}
                onClick={() => toggleSide()}
                className={`hover-elevated flex h-7 items-center gap-1 rounded-lg px-2 text-[11px] font-medium transition ${
                  sideOpen
                    ? 'badge-accent'
                    : 'border border-subtle bg-card text-secondary hover:text-primary'
                }`}
              >
                {sideOpen ? <PanelRightClose size={14} /> : <PanelRightOpen size={14} />}
                <span className="hidden md:inline">{zh ? '运维面板' : 'Copilot Panel'}</span>
              </button>
            </div>
          </header>

          {/* Context Window Usage Bar + Budget Alert Banner */}
          {((contextUsage && sideOpen) || budgetAlert) && (
            <div className="shrink-0 space-y-1 border-b border-subtle bg-panel/50 px-3 py-1.5 text-[10.5px]">
              {contextUsage && sideOpen && (
                <div className="flex items-center gap-2">
                  <span className="shrink-0 text-muted">{zh ? '上下文窗口' : 'Context'}</span>
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-elevated">
                    <div
                      className={`h-full rounded-full transition-all ${
                        contextUsage.used / contextUsage.window >= 0.85
                          ? 'bg-danger'
                          : contextUsage.used / contextUsage.window >= 0.65
                            ? 'bg-warning'
                            : 'bg-[var(--accent)]'
                      }`}
                      style={{
                        width: `${Math.min(
                          100,
                          Math.max(2, Math.round((contextUsage.used / contextUsage.window) * 100)),
                        )}%`,
                      }}
                    />
                  </div>
                  <span className="font-mono-code shrink-0 tabular-nums text-secondary">
                    {contextUsage.used.toLocaleString()} / {contextUsage.window.toLocaleString()} (
                    {Math.round((contextUsage.used / contextUsage.window) * 100)}%)
                  </span>
                </div>
              )}
              {budgetAlert && (
                <div className="flex items-center justify-between gap-2 rounded-lg border border-warning bg-warning-soft px-2.5 py-1 text-warning">
                  <span className="flex items-center gap-1.5">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                    {zh
                      ? `预算预警 [${budgetAlert.scope}]: ${budgetAlert.metric} 已达 ${budgetAlert.percent.toFixed(0)}% (${budgetAlert.used} / ${budgetAlert.limit})`
                      : `Budget alert [${budgetAlert.scope}]: ${budgetAlert.percent.toFixed(0)}% used`}
                  </span>
                  <div className="flex items-center gap-1.5">
                    {onOpenAiAdmin && (
                      <button
                        type="button"
                        onClick={() => onOpenAiAdmin('budgets')}
                        className="rounded bg-warning-soft px-1.5 py-0.5 font-semibold text-warning hover-bg-warning-soft"
                      >
                        {zh ? '调整预算' : 'Adjust'}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setBudgetAlert(null)}
                      className="text-warning hover-text-warning"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}

          <div className={welcome ? 'copilot-stage copilot-intro' : 'copilot-stage'}>
            {welcome ? (
              <section className="copilot-welcome">
                <CopilotMark creating={!!imageMode} />
                <h2>
                  {imageMode
                    ? zh
                      ? '想画一张怎样的图片？'
                      : 'What would you like to create?'
                    : zh
                      ? '今天要处理什么？'
                      : 'What needs attention?'}
                </h2>
                {!activeProvider ? (
                  <button
                    type="button"
                    onClick={() =>
                      onOpenAiAdmin
                        ? onOpenAiAdmin('providers')
                        : onToast(t('ai.configureFirstToast'))
                    }
                    className="btn-accent rounded-xl px-4 py-1.5 text-xs font-semibold"
                  >
                    {t('ai.configureFirstBtn')}
                  </button>
                ) : imageMode ? (
                  <p>
                    {zh
                      ? '描述画面和风格，图片将保存在当前对话中。'
                      : 'Describe a scene and style. Your images will stay in this chat.'}
                  </p>
                ) : live && live.hosts.length ? (
                  <div className="copilot-signal">
                    <span>
                      <b>
                        {live.hosts.filter((h) => h.live).length} / {live.hosts.length}
                      </b>{' '}
                      {zh ? '在线' : 'online'}
                    </span>
                    <span className={activeIncidents ? 'alerting' : ''}>
                      <b>{activeIncidents}</b> {zh ? '待处理事件' : 'incidents'}
                    </span>
                    <span>
                      <b>{live.scheduler.active}</b> {zh ? '执行中' : 'running'}
                    </span>
                  </div>
                ) : (
                  <p>
                    {zh
                      ? '选择主机开始诊断，或添加文件直接提问。'
                      : 'Select hosts to diagnose, or attach files and ask a question.'}
                  </p>
                )}
              </section>
            ) : (
              <div
                className="chat-feed"
                ref={feedRef}
                onScroll={(e) => {
                  const el = e.currentTarget;
                  // A delayed diagram can grow between a scripted scroll and its event.
                  // Only detach when the reader actually moves up the thread.
                  const nearEnd = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
                  follow.current =
                    nearEnd || (follow.current && el.scrollTop >= lastScrollTop.current - 1);
                  lastScrollTop.current = el.scrollTop;
                  setShowLatest(!follow.current);
                }}
              >
                <div className="chat-thread">
                  {loadingSessionKey === activeKey ? (
                    <div className="flex items-center justify-center py-12 text-xs text-muted">
                      <Loader2 className="mr-2 h-4 w-4 animate-spin text-accent" />
                      {t('app.loading')}
                    </div>
                  ) : (
                    messages.map((m) => (
                      <div
                        key={m.id}
                        className={`mx-auto w-full ${m.role === 'user' ? 'flex justify-end' : ''}`}
                      >
                        {m.role === 'user' ? (
                          <div className="ops-message max-w-[88%] rounded-2xl px-3.5 py-2.5 text-sm leading-relaxed break-words">
                            {m.attachments?.length ? (
                              <FileList files={m.attachments} reuse={reuseFile} />
                            ) : null}
                            <div className="whitespace-pre-wrap">{m.content}</div>
                          </div>
                        ) : (
                          <div className="min-w-0 space-y-2.5 text-sm">
                            <div className="copilot-byline">
                              <span className="copilot-avatar">
                                <Bot size={16} />
                              </span>
                              <strong>{activeProvider?.name ?? 'Copilot'}</strong>
                              {(m.model || activeModel) && (
                                <span className="copilot-model-name" title={m.model || activeModel}>
                                  {m.model || activeModel}
                                </span>
                              )}
                              {m.content && (
                                <button
                                  type="button"
                                  title={zh ? '复制全文' : 'Copy response'}
                                  aria-label={zh ? '复制全文' : 'Copy response'}
                                  onClick={async () => {
                                    let ok = false;
                                    try {
                                      await navigator.clipboard.writeText(m.content);
                                      ok = true;
                                    } catch {
                                      try {
                                        const ta = document.createElement('textarea');
                                        ta.value = m.content;
                                        ta.setAttribute('readonly', '');
                                        ta.style.position = 'fixed';
                                        ta.style.opacity = '0';
                                        document.body.appendChild(ta);
                                        ta.select();
                                        ok = document.execCommand('copy');
                                        document.body.removeChild(ta);
                                      } catch {
                                        ok = false;
                                      }
                                    }
                                    if (ok) {
                                      markCopied(m.id);
                                      setTimeout(() => markCopied(''), 1800);
                                    } else {
                                      onToast(zh ? '复制失败，请手动选中复制' : 'Clipboard unavailable');
                                    }
                                  }}
                                >
                                  {copied === m.id ? (
                                    <Check size={15} className="text-accent" />
                                  ) : (
                                    <Copy size={15} />
                                  )}
                                </button>
                              )}
                            </div>

                            {m.tools.length > 0 && (
                              <div className="space-y-1">
                                {m.tools
                                  .filter(
                                    (tr) =>
                                      tr.name !== 'generate_image' ||
                                      !(m.generatedAssets?.length || m.generating),
                                  )
                                  .map((tr, index) => (
                                    <div
                                      key={m.id + '-' + index + '-' + tr.call_id}
                                      className="flex items-center justify-between gap-2 rounded-lg border border-subtle bg-panel px-2.5 py-1 text-[11px]"
                                    >
                                      <div className="flex min-w-0 items-center gap-2">
                                        {tr.status === 'running' ? (
                                          <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-accent" />
                                        ) : tr.status === 'pending' ? (
                                          <span className="shrink-0 text-warning">
                                            {zh ? '待审批' : 'Pending'}
                                          </span>
                                        ) : tr.status === 'ok' ? (
                                          <Wrench className="h-3.5 w-3.5 shrink-0 text-success" />
                                        ) : (
                                          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warning" />
                                        )}
                                        <span className="font-mono-code font-semibold text-primary truncate shrink-0 max-w-[55%]">
                                          {tr.name}
                                        </span>
                                        <span className="truncate text-muted">
                                          {tr.preview ?? JSON.stringify(tr.arguments)}
                                        </span>
                                      </div>
                                      <span
                                        className={`shrink-0 rounded-md px-1.5 py-0.5 text-[10px] ${
                                          tr.name === 'propose_action'
                                            ? 'bg-warning-soft text-warning'
                                            : 'bg-elevated text-muted'
                                        }`}
                                      >
                                        {tr.name === 'propose_action'
                                          ? t('ai.l1StageBadge')
                                          : t('ai.l0Badge')}
                                      </span>
                                    </div>
                                  ))}
                              </div>
                            )}

                            {m.reasoning && (
                              <details className="rounded-xl border border-purple bg-purple-soft px-3 py-2 text-[11.5px] text-secondary">
                                <summary className="flex cursor-pointer select-none items-center gap-1.5 font-medium text-purple">
                                  <Brain className="h-3.5 w-3.5" />
                                  {zh ? '思考摘要 (Reasoning Summary)' : 'Reasoning Summary'}
                                </summary>
                                <div className="mt-1.5 whitespace-pre-wrap leading-relaxed text-muted">
                                  {m.reasoning}
                                </div>
                              </details>
                            )}

                            {m.generating && (
                              <div role="status" className="inline-flex items-center gap-2 text-accent">
                                <Loader2 className="animate-spin" size={16} />
                                {m.generating}
                              </div>
                            )}
                            {m.attachments?.map((f) => (
                              <div key={f.id} className="model-image">
                                <ZoomImage src={fileUrl(f)} alt={f.name} />
                                <a className="text-xs text-accent" href={fileUrl(f)} download={f.name}>
                                  ↓ {f.name}
                                </a>
                              </div>
                            ))}
                            {m.generatedAssets && m.generatedAssets.length > 0 && (
                              <div className="generated-images">
                                {m.generatedAssets.map((a) => (
                                  <div
                                    key={a.id}
                                    className="overflow-hidden rounded-xl border border-subtle bg-panel p-2"
                                  >
                                    <ZoomImage src={a.download_url} alt={a.name} />
                                    <div className="mt-1.5 flex items-center justify-between text-[11px] text-muted">
                                      <span className="truncate">{a.name}</span>
                                      <a
                                        href={a.download_url}
                                        download={a.name}
                                        className="flex items-center gap-1 text-accent hover:underline"
                                      >
                                        <Download className="h-3 w-3" />
                                        {zh ? '下载' : 'Download'}
                                      </a>
                                    </div>
                                  </div>
                                ))}
                              </div>
                            )}
                            {m.content && (
                              <RichMessage
                                content={m.content}
                                showCopy={false}
                                sources={m.tools}
                                streaming={isCurrentStreaming && m === messages.at(-1)}
                              />
                            )}
                            {!m.id.startsWith('a-') && (
                              <SourceCards task={m.id} traces={m.tools} onOpenAiAdmin={onOpenAiAdmin} />
                            )}
                            <MessageUsage row={costs.get(m.id)} />
                            {!m.content && !m.error && isCurrentStreaming && m === messages.at(-1) && (
                              <div className="animate-pulse text-xs text-muted">
                                {zh ? '正在分析…' : 'Analyzing…'}
                              </div>
                            )}

                            {m.proposalIds.map((pid) => {
                              const prop = proposals[pid];
                              if (!prop) return null;
                              return (
                                <ProposalCard
                                  key={pid}
                                  proposal={prop}
                                  hostName={hostNameMap.get(prop.host_id)}
                                  busy={executingProposalIds.has(prop.id)}
                                  onApprove={() => void handleApproveProposal(prop)}
                                  onReject={() => void handleRejectProposal(prop)}
                                />
                              );
                            })}

                            {m.error && (
                              <div className="space-y-2 rounded-xl border border-danger bg-danger-soft p-3 text-xs text-danger">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <div className="flex items-center gap-1.5 font-semibold text-danger">
                                    <AlertTriangle className="h-4 w-4 shrink-0" />
                                    <span>
                                      {m.errorCode ?? m.errorDetails?.code ?? (zh ? '执行错误' : 'Error')}
                                    </span>
                                  </div>
                                  {onOpenAiAdmin && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        const sp = m.errorDetails?.settings_path ?? '';
                                        const targetTab = sp.includes('budgets')
                                          ? 'budgets'
                                          : sp.includes('routing')
                                            ? 'routing'
                                            : sp.includes('models')
                                              ? 'models'
                                              : sp.includes('providers')
                                                ? 'providers'
                                                : 'budgets';
                                        onOpenAiAdmin(targetTab);
                                      }}
                                      className="rounded-lg border border-danger bg-danger-soft px-2.5 py-0.5 text-[11px] font-semibold text-danger hover-bg-danger-soft"
                                    >
                                      {zh ? '前往 AI 管理中心调整' : 'Open AI Admin'}
                                    </button>
                                  )}
                                </div>
                                <div className="leading-relaxed">{m.error}</div>
                                {m.errorDetails && (
                                  <div className="font-mono-code flex flex-wrap gap-x-4 gap-y-1 rounded-lg bg-black/20 px-2.5 py-1.5 text-[10.5px] text-danger">
                                    {m.errorDetails.scope && <span>scope: {m.errorDetails.scope}</span>}
                                    {m.errorDetails.metric && (
                                      <span>metric: {m.errorDetails.metric}</span>
                                    )}
                                    {m.errorDetails.used != null && m.errorDetails.limit != null && (
                                      <span>
                                        used/limit: {m.errorDetails.used} / {m.errorDetails.limit}
                                        {m.errorDetails.currency ? ` ${m.errorDetails.currency}` : ''}
                                      </span>
                                    )}
                                    {m.errorDetails.remaining != null && (
                                      <span>remaining: {m.errorDetails.remaining}</span>
                                    )}
                                    {m.errorDetails.reset_at && (
                                      <span>reset: {m.errorDetails.reset_at}</span>
                                    )}
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>
              </div>
            )}
            <form onSubmit={handleSubmit} className="composer">
              {!welcome && showLatest && (
                <button
                  type="button"
                  className="copilot-latest"
                  aria-label={zh ? '回到最新消息' : 'Jump to latest'}
                  title={zh ? '回到最新消息' : 'Jump to latest'}
                  onClick={scrollToLatest}
                >
                  <ArrowDown size={16} />
                </button>
              )}
              {books && (
                <div className="kb-box surface-modal" ref={libraryRef}>
                  <div className="copilot-library-title">
                    {zh ? '知识库与巡检' : 'Runbooks and inspections'}
                    <button
                      type="button"
                      aria-label={zh ? '关闭知识库' : 'Close runbooks'}
                      onClick={() => showBooks(undefined)}
                    >
                      <X size={15} />
                    </button>
                  </div>
                  <input
                    autoFocus
                    value={search}
                    onChange={(e) => findBook(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') e.preventDefault();
                    }}
                    placeholder={zh ? '检索知识库，点击文档作为本轮附件' : 'Search and attach a runbook'}
                  />
                  {lastReport && (
                    <button
                      type="button"
                      onClick={() => {
                        void addFiles([new File([lastReport], 'inspection.md')]);
                        showBooks(undefined);
                      }}
                    >
                      {zh ? '最近巡检报告' : 'Latest inspection'}
                    </button>
                  )}
                  {rankBooks(books, search || input, !!search.trim()).map((v) => (
                    <button
                      type="button"
                      key={v.id}
                      onClick={() => {
                        void addFiles([new File([v.body], v.title + '.md')]);
                        showBooks(undefined);
                      }}
                    >
                      {v.title}
                    </button>
                  ))}
                  {!books.length && (
                    <p>{zh ? '可在运维中心添加操作手册' : 'Add runbooks in Operations'}</p>
                  )}
                </div>
              )}
              {!!files.length && (
                <FileList files={files} remove={(id) => setFiles(files.filter((f) => f.id !== id))} />
              )}
              {attachedAssets.length > 0 && (
                <div className="copilot-assets mb-1.5 flex flex-wrap gap-1.5 px-1">
                  {attachedAssets.map((a) => (
                    <span
                      key={a.id}
                      className="inline-flex items-center gap-1 rounded-lg border border-[var(--accent-ring)] bg-[var(--accent-soft)] px-2 py-0.5 text-[10.5px] text-primary"
                    >
                      <ImageIcon className="h-3 w-3 text-accent" />
                      <span className="max-w-[140px] truncate">{a.name}</span>
                      <button
                        type="button"
                        aria-label={zh ? `移除 ${a.name}` : `Remove ${a.name}`}
                        onClick={() => setAttachedAssets((prev) => prev.filter((x) => x.id !== a.id))}
                        className="text-muted hover-text-danger"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </span>
                  ))}
                </div>
              )}
              <div className="composer-actions">
                {!imageMode && <FileButtons key={activeKey} add={addFiles} busy={reading} />}
                <textarea
                  rows={1}
                  aria-label={
                    imageMode ? (zh ? '图片描述' : 'Image prompt') : zh ? '输入消息' : 'Message'
                  }
                  title={
                    zh ? 'Enter 发送，Shift + Enter 换行' : 'Enter to send, Shift + Enter for a new line'
                  }
                  ref={promptRef}
                  value={input}
                  maxLength={60000}
                  onPaste={(e) => {
                    if (e.clipboardData.files.length) {
                      e.preventDefault();
                      void addFiles(Array.from(e.clipboardData.files));
                    }
                  }}
                  onChange={(e) => setInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (
                      e.key === 'Enter' &&
                      !e.shiftKey &&
                      !e.nativeEvent.isComposing &&
                      e.keyCode !== 229
                    ) {
                      e.preventDefault();
                      void sendPrompt(input);
                    }
                  }}
                  placeholder={
                    imageMode
                      ? zh
                        ? '描述图片与风格…'
                        : 'Describe an image…'
                      : zh
                        ? '提问或粘贴截图…'
                        : 'Ask or paste…'
                  }
                />
                <button
                  type="button"
                  className="image-toggle"
                  title={
                    imageMode ? (zh ? '切回对话' : 'Back to chat') : zh ? '生成图片' : 'Create image'
                  }
                  aria-label={zh ? '生成图片' : 'Create image'}
                  aria-pressed={!!imageMode}
                  disabled={!!files.length || !!attachedAssets.length || uploadingAsset}
                  onClick={() => {
                    patchDraft({ imageMode: imageMode ? undefined : 'auto' });
                    showBooks(undefined);
                    promptRef.current?.focus();
                  }}
                >
                  <ImagePlus size={17} />
                  <span>{zh ? '生成图片' : 'Create image'}</span>
                  {imageMode && <X size={12} />}
                </button>
                {imageMode ? (
                  <select
                    value={imageMode}
                    aria-label={zh ? '画幅' : 'Aspect ratio'}
                    onChange={(e) => patchDraft({ imageMode: e.target.value as ImageMode })}
                  >
                    <option value="auto">{zh ? '自动' : 'Auto'}</option>
                    <option value="square">1:1</option>
                    <option value="landscape">3:2</option>
                    <option value="portrait">2:3</option>
                  </select>
                ) : (
                  <>
                    <input
                      ref={assetInputRef}
                      type="file"
                      multiple
                      accept="image/*,application/pdf,text/*,.md,.json,.yaml,.yml,.log,.csv"
                      className="hidden"
                      onChange={(e) => void handleUploadChatAssets(e.target.files)}
                    />

                    <div className="relative" ref={optionsRef}>
                      <button
                        type="button"
                        aria-expanded={optionsOpen}
                        className="copilot-options-button"
                        aria-label={zh ? '对话选项' : 'Chat options'}
                        onClick={() => setOptionsOpen((v) => !v)}
                        title={zh ? '对话选项' : 'Chat options'}
                      >
                        {uploadingAsset ? (
                          <Loader2 size={17} className="animate-spin" />
                        ) : (
                          <SlidersHorizontal size={17} />
                        )}
                        {(enableThinking || enableWebSearch) && (
                          <span className="copilot-option-active" />
                        )}
                      </button>
                      {optionsOpen && (
                        <div className="copilot-options surface-modal">
                          <button
                            type="button"
                            onClick={() => {
                              setOptionsOpen(false);
                              findBook('');
                              void loadData<Book[]>('/ops/runbooks')
                                .then(showBooks)
                                .catch((e) => onToast(e.message));
                            }}
                          >
                            <BookOpen size={14} />
                            {zh ? '知识库与巡检' : 'Runbooks'}
                          </button>
                          <button
                            type="button"
                            disabled={uploadingAsset}
                            onClick={() => {
                              setOptionsOpen(false);
                              assetInputRef.current?.click();
                            }}
                            title={
                              zh
                                ? '上传加密多模态素材（PDF/图片/日志，持久化到素材库）'
                                : 'Upload encrypted asset'
                            }
                            className="hover-elevated rounded-md p-1 text-muted hover:text-accent"
                          >
                            {uploadingAsset ? (
                              <Loader2 size={14} className="animate-spin" />
                            ) : (
                              <FileLock2 size={14} />
                            )}
                            {zh ? '加密素材' : 'Encrypted asset'}
                          </button>

                          <button
                            type="button"
                            aria-pressed={enableThinking}
                            onClick={() => setEnableThinking((v) => !v)}
                          >
                            <Brain size={14} />
                            {zh ? '深度思考' : 'Thinking'}
                            {enableThinking && <Check size={14} />}
                          </button>
                          <button
                            type="button"
                            aria-pressed={enableWebSearch}
                            onClick={() => setEnableWebSearch((v) => !v)}
                          >
                            <Globe size={14} />
                            {zh ? '联网搜索' : 'Web search'}
                            {enableWebSearch && <Check size={14} />}
                          </button>
                          <button
                            type="button"
                            aria-pressed={enablePromptCaching}
                            onClick={() => setEnablePromptCaching((v) => !v)}
                          >
                            <Layers size={14} />
                            {zh ? '提示词缓存' : 'Prompt caching'}
                            {enablePromptCaching && <Check size={14} />}
                          </button>
                          <small>{zh ? '按当前模型支持的能力生效' : 'Depends on model support'}</small>
                        </div>
                      )}
                    </div>
                  </>
                )}
                {isCurrentStreaming ? (
                  <button
                    type="button"
                    disabled={isDraftKey(activeKey)}
                    onClick={stopCurrentSession}
                    aria-label={t('ai.stopGen')}
                    title={t('ai.stopGen')}
                    className="copilot-stop text-danger"
                  >
                    <Square size={13} fill="currentColor" />
                  </button>
                ) : (
                  <button
                    type="submit"
                    disabled={
                      reading ||
                      uploadingAsset ||
                      (!input.trim() && !files.length && !attachedAssets.length) ||
                      loadingSessionKey === activeKey
                    }
                    className="btn-accent"
                    aria-label={sendLabel}
                    title={sendLabel}
                  >
                    <ArrowUp size={18} strokeWidth={2.4} />
                  </button>
                )}
              </div>
              {files.length > 0 && (
                <div className="copilot-file-hint">
                  {zh
                    ? '仅发送本轮附件，请先检查敏感信息'
                    : 'Attachments for this turn only. Check for secrets before sending.'}
                </div>
              )}
            </form>
            {welcome && (
              <div className="copilot-suggestions">
                {starters.map(({ icon: Icon, title, prompt }) => (
                  <button
                    type="button"
                    key={title}
                    title={prompt}
                    onClick={() => {
                      setInput(input.trim() ? input.trimEnd() + '\n' + prompt : prompt);
                      promptRef.current?.focus();
                    }}
                  >
                    <Icon size={15} />
                    {title}
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Compact Narrow Right Control & Inspector Panel */}
        {sideOpen && (
          <aside className="ai-right-rail flex shrink-0 flex-col overflow-hidden border-l border-subtle bg-panel">
            <div className="flex h-10 shrink-0 items-center justify-between gap-1 border-b border-subtle px-1.5 text-[11px]">
              <div className="grid flex-1 grid-cols-3 gap-0.5 rounded-lg bg-canvas p-0.5">
                <button
                  type="button"
                  onClick={() => setSideTab('control')}
                  className={`flex items-center justify-center gap-1 rounded-md py-1 font-medium transition ${
                    sideTab === 'control' ? 'badge-accent' : 'text-muted hover:text-primary'
                  }`}
                >
                  <SlidersHorizontal className="h-3 w-3" />
                  {zh ? '控制' : 'Ctrl'}
                </button>
                <button
                  type="button"
                  onClick={() => setSideTab('proposals')}
                  className={`flex items-center justify-center gap-1 rounded-md py-1 font-medium transition ${
                    sideTab === 'proposals'
                      ? 'bg-warning-soft text-warning'
                      : 'text-muted hover:text-primary'
                  }`}
                >
                  <span>{zh ? '审批' : 'Appr'}</span>
                  {proposalList.length > 0 && (
                    <span
                      className={`rounded px-1 text-[9.5px] tabular-nums ${
                        pendingProposalsCount > 0
                          ? 'bg-warning-soft text-warning'
                          : 'bg-elevated text-muted'
                      }`}
                    >
                      {proposalList.length}
                    </span>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setSideTab('audit')}
                  className={`flex items-center justify-center gap-1 rounded-md py-1 font-medium transition ${
                    sideTab === 'audit' ? 'badge-accent' : 'text-muted hover:text-primary'
                  }`}
                >
                  <span>{zh ? '审计' : 'Log'}</span>
                  {auditLogs.length > 0 && (
                    <span className="rounded bg-elevated px-1 text-[9.5px] tabular-nums text-muted">
                      {auditLogs.length}
                    </span>
                  )}
                </button>
              </div>
              {sideTab !== 'control' && (
                <button
                  type="button"
                  onClick={() => void loadProposalsAndAudit()}
                  title={t('common.refresh')}
                  className="hover-elevated shrink-0 rounded-md p-1 text-muted hover:text-primary"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            <div className="ai-right-body flex-1 space-y-2.5 overflow-y-auto p-2 text-xs">
              {sideTab === 'control' ? (
                <>
                  <section className="ai-card space-y-2">
                    <span className="ai-card-title">{zh ? '任务与用量' : 'Tasks & usage'}</span>
                    {!route &&
                      activeProvider?.provider_type === 'nexus' &&
                      modelErrors[activeProvider.id] && (
                        <p
                          className="break-words text-[10.5px] text-danger"
                          role="alert"
                          title={modelErrors[activeProvider.id]}
                        >
                          {modelErrors[activeProvider.id]}
                        </p>
                      )}

                    <div className="ai-card-actions grid grid-cols-2 gap-1.5 pt-0.5">
                      <TaskList
                        onOpen={async (id) => {
                          await loadSessions();
                          await openSession(id);
                        }}
                      />
                      <button
                        type="button"
                        onClick={() =>
                          onOpenAiAdmin
                            ? onOpenAiAdmin('budgets')
                            : onToast(zh ? '请前往「设置 → AI 管理中心」' : 'Open Settings → AI Admin')
                        }
                        className="hover-elevated flex items-center justify-center gap-1 rounded-lg border border-subtle bg-panel px-2 py-1 text-[11px] font-medium text-secondary hover:text-primary"
                      >
                        <Settings2 className="h-3 w-3 text-accent" />
                        {onOpenAiAdmin
                          ? zh
                            ? '预算与路由'
                            : 'Budgets'
                          : zh
                            ? '代理与模型'
                            : 'Providers'}
                      </button>
                    </div>
                  </section>

                  {/* Card 2: Target Hosts Scope */}
                  <section className="ai-card space-y-2">
                    <div className="flex items-center justify-between gap-1">
                      <span className="ai-card-title">{zh ? '目标主机范围' : 'Target Hosts'}</span>
                      <span className="text-[10px] text-accent">{scopeBadgeText}</span>
                    </div>

                    {loadingSessionKey === activeKey ? (
                      <span className="flex items-center gap-1.5 text-[11px] text-muted" role="status">
                        <Loader2 className="h-3 w-3 animate-spin" />
                        {zh ? '正在恢复主机范围…' : 'Restoring…'}
                      </span>
                    ) : (
                      <>
                        <div className="grid grid-cols-2 gap-1">
                          <button
                            type="button"
                            className={`rounded-lg border px-2 py-1 text-[11px] font-medium transition ${
                              !effectiveHostIds.length && !allHostsMode
                                ? 'badge-accent border-transparent'
                                : 'hover-elevated border-subtle bg-panel text-muted hover:text-primary'
                            }`}
                            aria-pressed={!effectiveHostIds.length && !allHostsMode}
                            onClick={() => {
                              setAllHostsMode(false);
                              setSelectedHostIds([]);
                              setWatchEnabled(false);
                            }}
                          >
                            {zh ? '仅对话' : 'Chat only'}
                          </button>
                          <button
                            type="button"
                            disabled={!hosts.length}
                            aria-pressed={allHostsMode}
                            onClick={() => setAllHostsMode(true)}
                            className={`flex items-center justify-center gap-1 rounded-lg border px-2 py-1 text-[11px] font-medium transition ${
                              allHostsMode
                                ? 'badge-accent border-transparent'
                                : 'hover-elevated border-subtle bg-panel text-secondary'
                            }`}
                          >
                            <Server className="h-3 w-3" />
                            {zh ? `全部 (${hosts.length})` : `All (${hosts.length})`}
                          </button>
                        </div>

                        {hosts.length > 0 && (
                          <div className="flex max-h-32 flex-wrap gap-1 overflow-y-auto pt-0.5">
                            {hosts.map((h) => {
                              const active = !allHostsMode && selectedHostIds.includes(h.id);
                              return (
                                <button
                                  key={h.id}
                                  type="button"
                                  aria-pressed={active}
                                  onClick={() => toggleHostInScope(h.id)}
                                  className={`flex max-w-full items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium transition ${
                                    active
                                      ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-primary'
                                      : 'hover-elevated border-subtle bg-panel text-muted hover:text-primary'
                                  }`}
                                >
                                  <span
                                    className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                      h.connected ? 'bg-success' : 'bg-muted-dot'
                                    }`}
                                  />
                                  <span className="truncate">{h.name}</span>
                                </button>
                              );
                            })}
                          </div>
                        )}
                      </>
                    )}
                  </section>

                  {/* Card 2b: Copilot Live SSH, Permission Mode, Tools, Diagnostic Session & Progress Status */}
                  {copilotStatus && (
                    <section className="ai-card space-y-2">
                      <div className="flex items-center justify-between gap-1">
                        <span className="ai-card-title flex items-center gap-1">
                          <Terminal className="h-3 w-3 text-accent" />
                          {zh ? 'SSH 诊断与权限状态' : 'SSH & AI Mode'}
                        </span>
                        <span className="rounded bg-elevated px-1.5 py-0.5 text-[10px] tabular-nums text-accent">
                          {copilotStatus.authorized_tools_count} {zh ? '工具' : 'tools'}
                        </span>
                      </div>

                      {/* Target Host SSH status + Per-Host AI Permission Mode switcher */}
                      {copilotStatus.hosts.length === 0 ? (
                        <p className="text-[10.5px] text-muted">
                          {zh
                            ? '当前为仅对话模式；选择目标主机后启用对应主机诊断工具。'
                            : 'Chat-only mode; select a target server to authorize host tools.'}
                        </p>
                      ) : (
                        <div className="space-y-1.5">
                          {copilotStatus.hosts.map((hs) => (
                            <div
                              key={hs.host_id}
                              className="space-y-1 rounded-lg border border-subtle bg-panel p-1.5"
                            >
                              <div className="flex items-center justify-between gap-1 text-[10.5px]">
                                <span className="flex min-w-0 items-center gap-1 font-semibold text-primary">
                                  <span
                                    className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                      hs.ssh_connected ? 'bg-success' : 'bg-muted-dot'
                                    }`}
                                  />
                                  <span className="truncate">{hs.host_name}</span>
                                </span>
                                <span className="shrink-0 text-[9.5px] text-muted">
                                  {hs.ssh_connected
                                    ? zh
                                      ? `SSH 复用 · ${hs.ssh_active_channels}ch`
                                      : `SSH ${hs.ssh_active_channels}ch`
                                    : zh
                                      ? 'SSH 待连接'
                                      : 'SSH idle'}
                                </span>
                              </div>
                              <select
                                aria-label={`AI mode for ${hs.host_name}`}
                                disabled={permBusyHost === hs.host_id}
                                value={hs.permission_mode}
                                onChange={(e) =>
                                  void handleChangeHostPermMode(
                                    hs.host_id,
                                    e.target.value as AiPermissionMode,
                                  )
                                }
                                className="input-themed h-6.5 w-full rounded-md px-1.5 text-[10.5px]"
                              >
                                <option value="basic_monitor">
                                  {zh ? '1. 基础监控模式' : '1. Basic Monitor'}
                                </option>
                                <option value="deep_diagnostic">
                                  {zh ? '2. 深度诊断模式 (14 Profile)' : '2. Deep Diagnostic'}
                                </option>
                                <option value="collab_terminal">
                                  {zh ? '3. 人工协同终端模式 (只读)' : '3. Collab Terminal (RO)'}
                                </option>
                                <option value="turbo">
                                  {zh ? '4. ⚡ Turbo 全自动模式 (免审批)' : '4. ⚡ Turbo Autonomous'}
                                </option>
                              </select>
                              {hs.permission_mode === 'turbo' && (
                                <div className="flex items-center gap-1 text-[10px] font-medium text-warning">
                                  <Zap className="h-2.5 w-2.5 fill-amber-400" />
                                  {zh
                                    ? 'Turbo 已启用：免审批直执行所有操作'
                                    : 'Turbo active: auto-executing all ops'}
                                </div>
                              )}
                              {hs.shared_terminals_count > 0 && (
                                <div className="flex items-center gap-1 text-[10px] text-success">
                                  <Eye className="h-2.5 w-2.5" />
                                  {zh
                                    ? `已共享 ${hs.shared_terminals_count} 个只读协同终端`
                                    : `${hs.shared_terminals_count} shared RO terminal(s)`}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}

                      {/* Active Controlled SSH Diagnostic Sessions */}
                      <div className="space-y-1">
                        <div className="flex items-center justify-between text-[10px] text-muted">
                          <span>{zh ? '受控 SSH 诊断会话' : 'SSH Diag Sessions'}</span>
                          <span className="tabular-nums">
                            {copilotStatus.diagnostic_sessions.length > 0
                              ? `${copilotStatus.diagnostic_sessions.length} ${zh ? '活跃' : 'open'}`
                              : zh
                                ? '空闲'
                                : 'Idle'}
                          </span>
                        </div>
                        {copilotStatus.diagnostic_sessions.map((ds) => (
                          <div
                            key={ds.session_id}
                            className="flex items-center justify-between gap-1 rounded-md border border-subtle bg-panel px-1.5 py-1 text-[10px]"
                          >
                            <div className="min-w-0">
                              <div className="font-mono-code truncate text-primary">
                                {ds.host_name} · {ds.session_id.slice(0, 8)}
                              </div>
                              <div className="tabular-nums text-[9.5px] text-muted">
                                {ds.command_count} {zh ? '次' : 'ops'} · {ds.remaining_secs}s
                              </div>
                            </div>
                            <button
                              type="button"
                              onClick={() => void handleCloseDiagSession(ds.session_id)}
                              title={zh ? '立即关闭并释放会话' : 'Close diagnostic session'}
                              className="hover-elevated shrink-0 rounded p-1 text-muted hover-text-danger"
                            >
                              <X className="h-3 w-3" />
                            </button>
                          </div>
                        ))}
                      </div>

                      {/* Active Task & Progress */}
                      {copilotStatus.active_task && (
                        <div className="space-y-1 rounded-md border border-subtle bg-panel px-2 py-1.5 text-[10px]">
                          <div className="flex items-center justify-between gap-1">
                            <span className="font-semibold text-primary">
                              {zh ? '当前任务' : 'Task'} ·{' '}
                              <span className="text-accent">
                                {taskStates[copilotStatus.active_task.status] ||
                                  copilotStatus.active_task.status}
                              </span>
                            </span>
                            <span className="tabular-nums text-muted">
                              {copilotStatus.active_task.rounds}/{copilotStatus.limits.max_rounds}{' '}
                              {zh ? '轮' : 'r'} · {copilotStatus.active_task.calls}{' '}
                              {zh ? '调用' : 'calls'}
                            </span>
                          </div>
                          <div className="h-1.5 w-full overflow-hidden rounded-full bg-elevated">
                            <div
                              className="h-full rounded-full bg-[var(--accent)] transition-all"
                              style={{
                                width: `${Math.min(
                                  100,
                                  Math.max(
                                    copilotStatus.active_task.rounds > 0 ? 12 : 4,
                                    Math.round(
                                      (copilotStatus.active_task.rounds /
                                        Math.max(1, copilotStatus.limits.max_rounds)) *
                                        100,
                                    ),
                                  ),
                                )}%`,
                              }}
                            />
                          </div>
                        </div>
                      )}

                      {/* Pending Approvals Quick Link */}
                      {copilotStatus.pending_proposals_count > 0 && (
                        <button
                          type="button"
                          onClick={() => setSideTab('proposals')}
                          className="flex w-full items-center justify-between rounded-lg border border-warning bg-warning-soft px-2 py-1 text-[10.5px] font-medium text-warning hover-bg-warning-soft"
                        >
                          <span className="flex items-center gap-1">
                            <Lock className="h-3 w-3" />
                            {zh ? '待人工审批操作' : 'Pending L1 approvals'}
                          </span>
                          <span className="tabular-nums font-bold">
                            {copilotStatus.pending_proposals_count}
                          </span>
                        </button>
                      )}

                      {/* Permission Denial Reason Alert */}
                      {(liveDenial || copilotStatus.recent_denials.length > 0) && (
                        <div className="space-y-1 rounded-lg border border-danger bg-danger-soft p-2 text-[10px] text-danger">
                          <div className="flex items-center justify-between gap-1 font-semibold text-danger">
                            <span className="flex items-center gap-1">
                              <ShieldAlert className="h-3 w-3 shrink-0" />
                              {zh ? '最近权限拦截' : 'Permission Denied'}
                            </span>
                            {liveDenial && (
                              <button
                                type="button"
                                onClick={() => setLiveDenial(null)}
                                className="text-danger hover-text-danger"
                              >
                                <X className="h-2.5 w-2.5" />
                              </button>
                            )}
                          </div>
                          <p className="break-words leading-snug">
                            {liveDenial
                              ? liveDenial.reason
                              : `${copilotStatus.recent_denials[0].action}: ${copilotStatus.recent_denials[0].reason}`}
                          </p>
                        </div>
                      )}

                      {/* Expandable Authorized API Tools List */}
                      <details className="text-[10px] text-muted">
                        <summary className="cursor-pointer select-none hover:text-primary">
                          {zh
                            ? `查看已注入模型 API 的 ${copilotStatus.authorized_tools_count} 个工具`
                            : `Inspect ${copilotStatus.authorized_tools_count} registered API tools`}
                        </summary>
                        <div className="mt-1 flex flex-wrap gap-1">
                          {copilotStatus.authorized_tools.map((toolName) => (
                            <span
                              key={toolName}
                              className="font-mono-code rounded bg-panel px-1 py-0.5 text-[9.5px] text-secondary"
                            >
                              {toolName}
                            </span>
                          ))}
                        </div>
                      </details>
                    </section>
                  )}

                  {/* Card 3: Collapsible Multi-Host Fleet Monitor & Watch */}
                  <section className="ai-card space-y-2">
                    <button
                      type="button"
                      onClick={() => setFleetOpen((v) => !v)}
                      className="flex w-full items-center justify-between gap-1 text-left"
                    >
                      <span className="ai-card-title flex items-center gap-1.5">
                        <Radio
                          className={`h-3.5 w-3.5 ${
                            watchEnabled ? 'animate-pulse text-success' : 'text-accent'
                          }`}
                        />
                        {t('ai.fleetPanelBtn')}
                      </span>
                      <ChevronDown
                        className={`h-3.5 w-3.5 text-muted transition-transform ${
                          fleetOpen ? 'rotate-180' : ''
                        }`}
                      />
                    </button>

                    {fleetOpen &&
                      (!effectiveHostIds.length ? (
                        <p className="text-[11px] leading-relaxed text-muted">
                          {zh
                            ? '请先在上方选择一台或多台主机以查看资源与告警。'
                            : 'Select one or more hosts above to inspect metrics.'}
                        </p>
                      ) : (
                        <div className="space-y-2 pt-0.5">
                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => void toggleWatch()}
                              className={`flex flex-1 items-center justify-center gap-1 rounded-lg border px-1.5 py-1 text-[10.5px] font-medium transition ${
                                watchEnabled
                                  ? 'border-success bg-success-soft text-success'
                                  : 'hover-elevated border-subtle bg-panel text-secondary'
                              }`}
                            >
                              <Activity className={`h-3 w-3 ${watchEnabled ? 'animate-pulse' : ''}`} />
                              {watchEnabled ? t('ai.watchOn') : t('ai.watchOff')}
                            </button>
                            <select
                              value={watchIntervalSecs}
                              onChange={(e) => void handleWatchIntervalChange(Number(e.target.value))}
                              className="input-themed h-6.5 rounded-lg px-1 text-[10px]"
                            >
                              <option value={15}>15s</option>
                              <option value={30}>30s</option>
                              <option value={60}>60s</option>
                            </select>
                            <button
                              type="button"
                              onClick={() => void refreshFleet(true)}
                              disabled={fleetLoading}
                              title={t('ai.sampleNow')}
                              className="hover-elevated flex h-6.5 w-6.5 shrink-0 items-center justify-center rounded-lg border border-subtle bg-panel text-secondary disabled:opacity-50"
                            >
                              <RefreshCw
                                className={`h-3 w-3 ${fleetLoading ? 'animate-spin text-accent' : ''}`}
                              />
                            </button>
                          </div>

                          <button
                            type="button"
                            disabled={isCurrentStreaming || !activeProvider || hosts.length === 0}
                            onClick={() => setInput(t('ai.fleetBriefPrompt'))}
                            className="btn-accent flex w-full items-center justify-center gap-1 rounded-lg py-1 text-[11px] font-semibold disabled:opacity-45"
                          >
                            <Sparkles className="h-3 w-3" />
                            {t('ai.fleetBriefBtn')}
                          </button>

                          {fleetSummary && (
                            <>
                              <div className="grid grid-cols-2 gap-1.5">
                                <div className="rounded-lg border border-subtle bg-panel px-2 py-1.5">
                                  <div className="text-[9.5px] text-muted">{t('ai.fleetOnline')}</div>
                                  <div className="font-mono-code text-xs font-bold text-primary">
                                    {fleetSummary.online_hosts}/{fleetSummary.total_hosts}
                                  </div>
                                </div>
                                <div className="rounded-lg border border-subtle bg-panel px-2 py-1.5">
                                  <div className="flex items-center gap-1 text-[9.5px] text-muted">
                                    <Cpu className="h-2.5 w-2.5 text-accent" />
                                    CPU
                                  </div>
                                  <div className="font-mono-code text-xs font-bold text-primary">
                                    {fleetSummary.avg_cpu_percent !== null
                                      ? `${fleetSummary.avg_cpu_percent}%`
                                      : '—'}
                                    <span className="ml-0.5 text-[10px] font-normal text-muted">
                                      /
                                      {fleetSummary.max_cpu_percent !== null
                                        ? `${fleetSummary.max_cpu_percent}%`
                                        : '—'}
                                    </span>
                                  </div>
                                </div>
                                <div className="rounded-lg border border-subtle bg-panel px-2 py-1.5">
                                  <div className="flex items-center gap-1 text-[9.5px] text-muted">
                                    <MemoryStick className="h-2.5 w-2.5 text-purple" />
                                    RAM
                                  </div>
                                  <div className="font-mono-code text-xs font-bold text-primary">
                                    {fleetSummary.mem_used_percent}%
                                    <span className="block text-[9.5px] font-normal text-muted">
                                      {formatGiB(fleetSummary.used_mem_kb)}/
                                      {formatGiB(fleetSummary.total_mem_kb)}
                                    </span>
                                  </div>
                                </div>
                                <div className="rounded-lg border border-subtle bg-panel px-2 py-1.5">
                                  <div className="flex items-center gap-1 text-[9.5px] text-muted">
                                    <HardDrive className="h-2.5 w-2.5 text-warning" />
                                    {zh ? '峰值磁盘' : 'Disk'}
                                  </div>
                                  <div
                                    className={`font-mono-code text-xs font-bold ${
                                      fleetSummary.max_disk_percent >= 85
                                        ? 'text-danger'
                                        : 'text-primary'
                                    }`}
                                  >
                                    {fleetSummary.max_disk_percent}%
                                  </div>
                                </div>
                                <div className="rounded-lg border border-subtle bg-panel px-2 py-1.5">
                                  <div className="flex items-center gap-1 text-[9.5px] text-muted">
                                    <Box className="h-2.5 w-2.5 text-success" />
                                    Docker
                                  </div>
                                  <div className="font-mono-code text-xs font-bold text-primary">
                                    {fleetSummary.containers_running}/{fleetSummary.containers_total}
                                  </div>
                                </div>
                                <div
                                  className={`rounded-lg border px-2 py-1.5 ${
                                    fleetSummary.alerts.length > 0
                                      ? 'border-warning bg-warning-soft'
                                      : 'border-success bg-success-soft'
                                  }`}
                                >
                                  <div className="text-[9.5px] text-muted">{zh ? '状态' : 'Health'}</div>
                                  <div
                                    className={`truncate text-[11px] font-semibold ${
                                      fleetSummary.alerts.length > 0
                                        ? 'text-warning'
                                        : 'text-success'
                                    }`}
                                  >
                                    {fleetSummary.alerts.length > 0
                                      ? t('ai.fleetAlertsCount', { n: fleetSummary.alerts.length })
                                      : t('ai.fleetHealthy')}
                                  </div>
                                </div>
                              </div>

                              {fleetSummary.hosts.length > 0 && (
                                <div className="space-y-1">
                                  {fleetSummary.hosts.map((fh) => {
                                    const snap = fh.snapshot;
                                    const maxDisk = snap
                                      ? Math.max(0, ...snap.disks.map((d) => d.used_percent))
                                      : null;
                                    return (
                                      <div
                                        key={fh.host_id}
                                        className="rounded-lg border border-subtle bg-panel px-2 py-1 text-[10.5px]"
                                      >
                                        <div className="flex items-center gap-1.5">
                                          <span
                                            className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                              snap
                                                ? 'bg-success'
                                                : fh.error
                                                  ? 'bg-danger'
                                                  : 'bg-muted-dot'
                                            }`}
                                          />
                                          <span className="truncate font-semibold text-primary">
                                            {fh.name}
                                          </span>
                                        </div>
                                        {snap ? (
                                          <div className="font-mono-code mt-0.5 text-[9.5px] text-muted">
                                            CPU{' '}
                                            {snap.cpu_percent !== null
                                              ? `${snap.cpu_percent.toFixed(0)}%`
                                              : '—'}{' '}
                                            · RAM {snap.mem_used_percent.toFixed(0)}% · Disk{' '}
                                            {maxDisk !== null ? `${maxDisk.toFixed(0)}%` : '—'}
                                          </div>
                                        ) : (
                                          <div className="mt-0.5 truncate text-[9.5px] text-danger">
                                            {fh.error ?? 'Not sampled'}
                                          </div>
                                        )}
                                      </div>
                                    );
                                  })}
                                </div>
                              )}

                              {fleetSummary.alerts.length > 0 && (
                                <div className="space-y-1">
                                  {fleetSummary.alerts.slice(0, 4).map((al, idx) => (
                                    <div
                                      key={`${al.host_id}-${idx}`}
                                      className={`flex items-start gap-1 rounded-lg px-2 py-1 text-[10px] ${
                                        al.severity === 'critical'
                                          ? 'bg-danger-soft text-danger'
                                          : 'bg-warning-soft text-warning'
                                      }`}
                                    >
                                      <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                                      <span className="break-words">
                                        <strong>{al.host_name}:</strong> {al.message}
                                      </span>
                                    </div>
                                  ))}
                                </div>
                              )}
                            </>
                          )}
                        </div>
                      ))}
                  </section>

                  {/* Card 4: Usage & Model Capabilities (moved from chat top into right rail) */}
                  {visible && (usage.provider || !isDraftKey(activeKey)) && (
                    <section className="ai-card ai-card-embedded">
                      <UsagePanel
                        stats={usage}
                        model={detectedForActive.find((m) => m.id === activeModel)}
                      />
                    </section>
                  )}

                  {/* Card 5: Agent Task Progress (moved from chat top into right rail) */}
                  {visible && !isDraftKey(activeKey) && (
                    <div className="ai-agent-slot">
                      <AgentPanel
                        key={activeKey}
                        session={activeKey}
                        refresh={String(messages.at(-1)?.id)}
                        onSync={() => {
                          signalUsage((n) => n + 1);
                          needsSync.current.add(activeKey);
                          void loadProposalsAndAudit();
                        }}
                      />
                    </div>
                  )}

                  {/* Compact Safety Guarantee Badge */}
                  <div className="flex items-center gap-1.5 rounded-lg border border-success bg-success-soft px-2.5 py-1.5 text-[10.5px] text-success">
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
                    <span className="leading-snug">{t('ai.safetyBadge')}</span>
                  </div>
                </>
              ) : sideTab === 'proposals' ? (
                <div className="space-y-2">
                  {onOpenApprovals && (
                    <div className="flex items-center justify-between gap-2 rounded-lg border border-subtle bg-panel px-2.5 py-1.5 text-[11px]">
                      <span className="text-muted">
                        {zh
                          ? `${pendingProposalsCount} 项待审批`
                          : `${pendingProposalsCount} pending`}
                      </span>
                      <button
                        type="button"
                        onClick={() => onOpenApprovals()}
                        className="font-semibold text-accent hover:underline"
                      >
                        {zh ? '查看全部审批' : 'All Approvals'}
                      </button>
                    </div>
                  )}
                  {proposalList.length === 0 ? (
                    <div className="mt-6 px-3 text-center text-[11px] leading-relaxed text-muted">
                      {t('ai.noProposals')}
                    </div>
                  ) : (
                    proposalList.map((prop) => (
                      <ProposalCard
                        key={prop.id}
                        proposal={prop}
                        hostName={hostNameMap.get(prop.host_id)}
                        busy={executingProposalIds.has(prop.id)}
                        onApprove={() => void handleApproveProposal(prop)}
                        onReject={() => void handleRejectProposal(prop)}
                      />
                    ))
                  )}
                </div>
              ) : auditLogs.length === 0 ? (
                <div className="mt-8 text-center text-[11px] text-muted">{t('ai.noAudit')}</div>
              ) : (
                auditLogs.map((log) => (
                  <div key={log.id} className="rounded-lg border border-subtle bg-card p-2 text-[11px]">
                    <div className="flex items-center justify-between gap-1.5">
                      <span className="font-mono-code truncate font-semibold text-accent">
                        {log.category}
                      </span>
                      <span
                        className={`shrink-0 rounded px-1.5 py-0.5 text-[9.5px] ${
                          log.status === 'ok'
                            ? 'bg-success-soft text-success'
                            : log.status === 'blocked' || log.status === 'failed'
                              ? 'bg-danger-soft text-danger'
                              : 'bg-warning-soft text-warning'
                        }`}
                      >
                        {log.status}
                      </span>
                    </div>
                    <div className="mt-1 break-words text-primary">{log.summary}</div>
                    <div className="mt-1 flex items-center justify-between gap-1 text-[10px] text-muted">
                      <span className="truncate">{log.host_name ?? log.host_id ?? 'global'}</span>
                      <span className="shrink-0 tabular-nums">
                        {new Date(log.timestamp).toLocaleTimeString()}
                      </span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </aside>
        )}
      </div>

      <ConfirmModal
        open={Boolean(confirmDlg)}
        title={confirmDlg?.title || ''}
        impacts={confirmDlg?.impacts || []}
        danger={confirmDlg?.danger}
        confirmLabel={confirmDlg?.confirmLabel}
        busy={confirmBusy}
        onCancel={() => {
          if (!confirmBusy) setConfirmDlg(null);
        }}
        onConfirm={async () => {
          if (!confirmDlg) return;
          setConfirmBusy(true);
          try {
            await confirmDlg.onConfirm();
            setConfirmDlg(null);
          } finally {
            setConfirmBusy(false);
          }
        }}
      />
    </div>
  );
}

interface ProposalCardProps {
  proposal: ActionProposalRecord;
  hostName?: string;
  busy: boolean;
  onApprove: () => void;
  onReject: () => void;
}

function ProposalCard({ proposal, hostName, busy, onApprove, onReject }: ProposalCardProps) {
  const { t } = useI18n();
  const riskBadge =
    proposal.risk_level === 'critical'
      ? 'bg-danger-soft text-danger ring-danger'
      : proposal.risk_level === 'high'
        ? 'bg-warning-soft text-warning ring-warning'
        : proposal.risk_level === 'medium'
          ? 'bg-warning-soft text-warning ring-warning'
          : 'bg-success-soft text-success ring-success';

  return (
    <div className="rounded-xl border border-warning bg-card p-3.5 text-xs">
      <div className="flex flex-wrap items-center gap-1.5">
        {hostName && (
          <span className="badge-accent rounded-md px-1.5 py-0.5 text-[10px] font-semibold">
            {hostName}
          </span>
        )}
        <span
          className={`rounded-md px-1.5 py-0.5 text-[10px] font-semibold uppercase ring-1 ${riskBadge}`}
        >
          {proposal.risk_level} {t('ai.risk')}
        </span>
        <span className="rounded-md bg-elevated px-1.5 py-0.5 text-[10px] text-secondary">
          {proposal.action_kind}
        </span>
        <span
          className={`rounded-md px-1.5 py-0.5 text-[10px] font-medium uppercase ${
            proposal.status === 'succeeded'
              ? 'bg-success-soft text-success'
              : proposal.status === 'failed'
                ? 'bg-danger-soft text-danger'
                : proposal.status === 'rejected'
                  ? 'bg-elevated text-muted'
                  : proposal.status === 'executing'
                    ? 'badge-accent'
                    : 'bg-warning-soft text-warning'
          }`}
        >
          {proposal.status}
        </span>
      </div>
      <div className="mt-1.5 font-semibold text-primary">{proposal.title}</div>
      <p className="mt-1.5 text-[11px] leading-relaxed text-secondary">{proposal.reason}</p>

      {proposal.payload_hash && (
        <details className="mt-2 break-all text-[11px] text-muted">
          <summary className="cursor-pointer">审批范围 · {proposal.payload_hash.slice(0, 12)}</summary>
          <p>主机 {proposal.host_id}</p>
          <p>
            任务 {proposal.task_id} · 第 {proposal.step} 轮
          </p>
          <p>审批 {proposal.id}</p>
          <p>操作摘要 BLAKE3 {proposal.payload_hash}</p>
          {proposal.expires && <p>有效至 {new Date(proposal.expires * 1000).toLocaleString()}</p>}
        </details>
      )}
      {proposal.status === 'unknown' && (
        <p role="alert" className="mt-2 text-warning">
          执行结果未知。请先核对目标状态，禁止直接重发。
        </p>
      )}
      {proposal.target_path && (
        <div className="font-mono-code mt-2 text-[11px] text-accent">
          {t('ai.target')}
          {proposal.target_path}
        </div>
      )}

      <div className="mt-2">
        <div className="mb-1 text-[10px] font-medium uppercase tracking-wider text-muted">
          {t('ai.command')}
        </div>
        <pre className="font-mono-code overflow-x-auto rounded-lg bg-terminal px-2.5 py-2 text-[11px] text-warning">
          {proposal.command}
        </pre>
      </div>

      {proposal.config_diff && (
        <div className="mt-2">
          <div className="mb-1 text-[10px] font-medium uppercase tracking-wider text-muted">
            {t('ai.configDiff')}
          </div>
          <pre className="font-mono-code max-h-40 overflow-auto rounded-lg bg-terminal px-2.5 py-2 text-[11px] text-secondary">
            {proposal.config_diff}
          </pre>
        </div>
      )}

      <div className="mt-2 rounded-lg border border-subtle bg-panel px-2.5 py-1.5 text-[11px] text-muted">
        <strong className="text-secondary">{t('ai.rollback')}</strong>
        {proposal.rollback_plan}
      </div>

      {proposal.output_log && (
        <div className="mt-2">
          <div className="mb-1 flex items-center justify-between text-[10px] uppercase tracking-wider text-muted">
            <span>{t('ai.execOutput')}</span>
            {proposal.exit_code !== null && <span>exit {proposal.exit_code}</span>}
          </div>
          <pre className="font-mono-code max-h-44 overflow-auto rounded-lg bg-terminal px-2.5 py-2 text-[11px] text-success">
            {proposal.output_log}
          </pre>
        </div>
      )}

      {proposal.status === 'pending' && (
        <div className="mt-3 flex items-center justify-end gap-2">
          {proposal.expires && <Countdown expires={proposal.expires} />}
          <button
            onClick={onReject}
            disabled={busy}
            className="hover-elevated flex items-center gap-1 rounded-lg border border-subtle bg-panel px-3 py-1.5 text-[11px] font-medium text-secondary hover-border-danger hover-text-danger"
          >
            <XCircle className="h-3.5 w-3.5" />
            {t('ai.reject')}
          </button>
          <button
            onClick={onApprove}
            disabled={busy}
            className="flex items-center gap-1 rounded-lg bg-success px-3 py-1.5 text-[11px] font-semibold text-on-solid hover-bg-success disabled:opacity-50"
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            {t('ai.approveExec')}
          </button>
        </div>
      )}

      {proposal.status === 'succeeded' && (
        <div className="mt-2 flex items-center gap-1 text-[11px] text-success">
          <CheckCircle2 className="h-3.5 w-3.5" />
          {t('ai.executedOk')} · 业务核验见任务面板
        </div>
      )}
      {proposal.status === 'executing' && (
        <div className="mt-2 flex items-center gap-1 text-[11px] text-accent">
          <Check className="h-3.5 w-3.5 animate-pulse" />
          {t('ai.streamingExec')}
        </div>
      )}
    </div>
  );
}
