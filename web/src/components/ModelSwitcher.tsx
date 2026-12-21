import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Brain,
  ChevronDown,
  Eye,
  FileText,
  Globe,
  Image as ImageIcon,
  Layers,
  RefreshCw,
  Search,
  Settings2,
  Sparkles,
  Star,
  Wrench,
  Zap,
} from 'lucide-react';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { AiProviderDto, DiscoveredModel, RegisteredModelDto } from '../types';

interface ModelSwitcherProps {
  providers: AiProviderDto[];
  selectedProviderId: string;
  selectedModel: string;
  routeEnabled?: boolean;
  routingLabel?: string;
  discoveredByProvider?: Record<string, DiscoveredModel[]>;
  onSelect: (providerId: string, modelId: string) => void;
  onSelectAutoRoute?: () => void;
  onOpenAdmin?: (tab?: string) => void;
  onRefreshModels?: (provider: AiProviderDto) => void;
  compact?: boolean;
}

export function formatContextWindow(tokens?: number | null): string | null {
  if (!tokens || tokens <= 0) return null;
  if (tokens >= 1_000_000) return `${(tokens / 1_000_000).toFixed(tokens % 1_000_000 === 0 ? 0 : 1)}M`;
  if (tokens >= 1_000) return `${Math.round(tokens / 1_000)}K`;
  return String(tokens);
}

const CAP_BADGES: Array<{ key: string; label: string; icon: typeof Eye; cls: string }> = [
  { key: 'vision', label: 'Vision', icon: Eye, cls: 'text-sky-400 bg-sky-500/12 border-sky-500/25' },
  { key: 'function_calling', label: 'Tools', icon: Wrench, cls: 'text-emerald-400 bg-emerald-500/12 border-emerald-500/25' },
  { key: 'reasoning', label: 'Think', icon: Brain, cls: 'text-purple-400 bg-purple-500/12 border-purple-500/25' },
  { key: 'text_to_image', label: 'ImgGen', icon: ImageIcon, cls: 'text-pink-400 bg-pink-500/12 border-pink-500/25' },
  { key: 'pdf_input', label: 'PDF', icon: FileText, cls: 'text-amber-400 bg-amber-500/12 border-amber-500/25' },
  { key: 'web_search', label: 'Search', icon: Globe, cls: 'text-cyan-400 bg-cyan-500/12 border-cyan-500/25' },
  { key: 'prompt_caching', label: 'Cache', icon: Layers, cls: 'text-teal-400 bg-teal-500/12 border-teal-500/25' },
];

export function ModelSwitcher({
  providers,
  selectedProviderId,
  selectedModel,
  routeEnabled = false,
  routingLabel,
  discoveredByProvider,
  onSelect,
  onSelectAutoRoute,
  onOpenAdmin,
  onRefreshModels,
  compact = false,
}: ModelSwitcherProps) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const [onlyStarred, setOnlyStarred] = useState(false);
  const [capFilter, setCapFilter] = useState<string>('');
  const [registered, setRegistered] = useState<RegisteredModelDto[]>([]);
  const [loading, setLoading] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);

  const loadRegistered = async () => {
    setLoading(true);
    try {
      const res = await api.listRegisteredModels();
      setRegistered(res.models);
    } catch {
      // non-fatal
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadRegistered();
  }, [providers.length]);

  useEffect(() => {
    if (!open) return;
    void loadRegistered();
    const onDocClick = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onDocClick);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDocClick);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const activeProvider = providers.find((p) => p.id === selectedProviderId) ?? null;

  // Build unified model entries per provider combining DB registered models + live discovered + provider default
  const entries = useMemo(() => {
    const map = new Map<string, RegisteredModelDto>();
    for (const m of registered) {
      if (!m.enabled) continue;
      map.set(`${m.provider_id}::${m.model_id}`, m);
    }
    for (const p of providers) {
      if (p.enabled === false) continue;
      const discovered = discoveredByProvider?.[p.id] ?? [];
      for (const dm of discovered) {
        const key = `${p.id}::${dm.id}`;
        if (!map.has(key)) {
          map.set(key, {
            id: key,
            provider_id: p.id,
            provider_name: p.name,
            provider_type: p.provider_type,
            model_id: dm.id,
            display_name: dm.display_name || dm.id,
            description: dm.description || '',
            context_window: dm.input_token_limit ?? null,
            max_output_tokens: dm.output_token_limit ?? null,
            max_image_count: null,
            max_upload_size: null,
            supported_mime_types: [],
            supported_image_sizes: [],
            supported_parameters: {},
            enabled: true,
            priority: 100,
            is_default: dm.id === p.model,
            starred: false,
            last_verified_at: null,
            capabilities: {},
            price: null,
          });
        }
      }
      if (p.model) {
        const key = `${p.id}::${p.model}`;
        if (!map.has(key)) {
          map.set(key, {
            id: key,
            provider_id: p.id,
            provider_name: p.name,
            provider_type: p.provider_type,
            model_id: p.model,
            display_name: p.model,
            description: '',
            context_window: null,
            max_output_tokens: null,
            max_image_count: null,
            max_upload_size: null,
            supported_mime_types: [],
            supported_image_sizes: [],
            supported_parameters: {},
            enabled: true,
            priority: 100,
            is_default: true,
            starred: false,
            last_verified_at: null,
            capabilities: {},
            price: null,
          });
        }
      }
    }
    return Array.from(map.values());
  }, [registered, providers, discoveredByProvider]);

  const activeEntry = useMemo(
    () =>
      entries.find((e) => e.provider_id === selectedProviderId && e.model_id === selectedModel) ??
      null,
    [entries, selectedProviderId, selectedModel],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return entries
      .filter((m) => {
        if (onlyStarred && !m.starred) return false;
        if (capFilter && m.capabilities[capFilter]?.state !== 'supported') return false;
        if (!q) return true;
        return (
          m.model_id.toLowerCase().includes(q) ||
          m.display_name.toLowerCase().includes(q) ||
          m.provider_name.toLowerCase().includes(q) ||
          m.provider_type.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => Number(b.starred) - Number(a.starred) || a.priority - b.priority);
  }, [entries, query, onlyStarred, capFilter]);

  const grouped = useMemo(() => {
    const byProv = new Map<string, { provider: AiProviderDto | null; items: RegisteredModelDto[] }>();
    for (const m of filtered) {
      const grp = byProv.get(m.provider_id) ?? {
        provider: providers.find((p) => p.id === m.provider_id) ?? null,
        items: [],
      };
      grp.items.push(m);
      byProv.set(m.provider_id, grp);
    }
    return Array.from(byProv.entries());
  }, [filtered, providers]);

  const toggleStar = async (m: RegisteredModelDto, e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await api.upsertModel({
        provider_id: m.provider_id,
        model_id: m.model_id,
        display_name: m.display_name,
        starred: !m.starred,
      });
      await loadRegistered();
    } catch {
      // ignore
    }
  };

  const activeCtx = formatContextWindow(activeEntry?.context_window);

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className={`hover-elevated flex w-full items-center justify-between gap-1.5 rounded-lg border border-subtle bg-panel text-left transition ${
          compact ? 'h-7 px-2 text-[10.5px]' : 'h-8 px-2.5 text-[11px]'
        }`}
        title={
          routeEnabled
            ? zh
              ? '自动路由已启用'
              : 'Auto route enabled'
            : `${activeProvider?.name ?? ''} · ${selectedModel}`
        }
      >
        <div className="flex min-w-0 items-center gap-1.5">
          <Sparkles className="h-3.5 w-3.5 shrink-0 text-accent" />
          <span className="font-mono-code truncate font-medium text-primary">
            {routeEnabled
              ? `${zh ? '自动路由' : 'Auto'}${routingLabel ? ` · ${routingLabel}` : ''}`
              : selectedModel || activeProvider?.name || (zh ? '选择模型' : 'Select model')}
          </span>
          {!routeEnabled && activeCtx && (
            <span className="shrink-0 rounded bg-elevated px-1 py-0.5 text-[9.5px] tabular-nums text-muted">
              {activeCtx}
            </span>
          )}
        </div>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 text-muted transition-transform ${open ? 'rotate-180' : ''}`}
        />
      </button>

      {open && (
        <div className="surface-modal absolute right-0 z-50 mt-1.5 flex w-[340px] max-w-[92vw] flex-col overflow-hidden rounded-xl border border-subtle shadow-2xl">
          <div className="space-y-1.5 border-b border-subtle bg-panel p-2">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                autoFocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={zh ? '搜索模型、供应商或能力…' : 'Search models or vendors…'}
                className="input-themed h-7.5 w-full rounded-lg pr-2 pl-7 text-[11px]"
              />
            </div>
            <div className="flex flex-wrap items-center gap-1">
              <button
                type="button"
                onClick={() => setOnlyStarred((v) => !v)}
                className={`flex items-center gap-0.5 rounded-md border px-1.5 py-0.5 text-[10px] font-medium transition ${
                  onlyStarred
                    ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                    : 'border-subtle bg-card text-muted hover:text-primary'
                }`}
              >
                <Star className={`h-2.5 w-2.5 ${onlyStarred ? 'fill-amber-400' : ''}`} />
                {zh ? '收藏' : 'Starred'}
              </button>
              {CAP_BADGES.slice(0, 4).map((c) => (
                <button
                  key={c.key}
                  type="button"
                  onClick={() => setCapFilter((cur) => (cur === c.key ? '' : c.key))}
                  className={`rounded-md border px-1.5 py-0.5 text-[10px] font-medium transition ${
                    capFilter === c.key
                      ? c.cls
                      : 'border-subtle bg-card text-muted hover:text-primary'
                  }`}
                >
                  {c.label}
                </button>
              ))}
            </div>
          </div>

          <div className="max-h-80 overflow-y-auto p-1.5">
            {onSelectAutoRoute && routingLabel && (
              <button
                type="button"
                onClick={() => {
                  onSelectAutoRoute();
                  setOpen(false);
                }}
                className={`mb-1.5 flex w-full items-center justify-between rounded-lg border px-2.5 py-1.5 text-left text-[11px] transition ${
                  routeEnabled
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-primary'
                    : 'hover-elevated border-subtle bg-panel text-secondary'
                }`}
              >
                <span className="flex items-center gap-1.5 font-medium">
                  <Zap className="h-3.5 w-3.5 text-accent" />
                  {zh ? `自动智能路由 (${routingLabel})` : `Auto Route (${routingLabel})`}
                </span>
                <span className="text-[10px] text-accent">Router</span>
              </button>
            )}

            {grouped.length === 0 ? (
              <div className="py-6 text-center text-[11px] text-muted">
                {loading
                  ? zh
                    ? '正在加载模型目录…'
                    : 'Loading models…'
                  : zh
                    ? '没有匹配的模型，可前往 AI 管理中心添加或同步模型'
                    : 'No matching models found'}
              </div>
            ) : (
              grouped.map(([pid, grp]) => (
                <div key={pid} className="mb-2 last:mb-0">
                  <div className="flex items-center justify-between px-1.5 py-1 text-[10px] font-semibold uppercase tracking-wide text-muted">
                    <span className="truncate">
                      {grp.provider?.name ?? grp.items[0].provider_name} ·{' '}
                      <span className="font-mono-code lowercase opacity-80">
                        {grp.provider?.provider_type ?? grp.items[0].provider_type}
                      </span>
                    </span>
                    {grp.provider && onRefreshModels && (
                      <button
                        type="button"
                        onClick={() => onRefreshModels(grp.provider!)}
                        title={zh ? '拉取此供应商模型列表' : 'Refresh models'}
                        className="rounded p-0.5 hover:text-accent"
                      >
                        <RefreshCw className="h-2.5 w-2.5" />
                      </button>
                    )}
                  </div>
                  <div className="space-y-0.5">
                    {grp.items.map((m) => {
                      const isSel =
                        !routeEnabled &&
                        m.provider_id === selectedProviderId &&
                        m.model_id === selectedModel;
                      const ctx = formatContextWindow(m.context_window);
                      const supportedBadges = CAP_BADGES.filter(
                        (cb) => m.capabilities[cb.key]?.state === 'supported',
                      );
                      const sym = m.price?.currency === 'CNY' ? '¥' : '$';
                      return (
                        <div
                          key={`${m.provider_id}::${m.model_id}`}
                          onClick={() => {
                            onSelect(m.provider_id, m.model_id);
                            setOpen(false);
                          }}
                          role="button"
                          tabIndex={0}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              onSelect(m.provider_id, m.model_id);
                              setOpen(false);
                            }
                          }}
                          className={`flex cursor-pointer flex-col gap-1 rounded-lg border px-2 py-1.5 transition ${
                            isSel
                              ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                              : 'hover-elevated border-transparent hover:border-subtle'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1.5">
                            <span className="font-mono-code truncate text-[11px] font-semibold text-primary">
                              {m.model_id}
                            </span>
                            <div className="flex shrink-0 items-center gap-1">
                              {ctx && (
                                <span className="rounded bg-elevated px-1 py-0.5 text-[9.5px] tabular-nums text-secondary">
                                  {ctx}
                                </span>
                              )}
                              {m.price && (
                                <span className="text-[9.5px] tabular-nums text-muted">
                                  {sym}
                                  {m.price.input_price}/{sym}
                                  {m.price.output_price}
                                </span>
                              )}
                              <button
                                type="button"
                                onClick={(e) => void toggleStar(m, e)}
                                title={zh ? '收藏模型' : 'Star model'}
                                className="rounded p-0.5 text-muted hover:text-amber-400"
                              >
                                <Star
                                  className={`h-3 w-3 ${
                                    m.starred ? 'fill-amber-400 text-amber-400' : ''
                                  }`}
                                />
                              </button>
                            </div>
                          </div>
                          {supportedBadges.length > 0 && (
                            <div className="flex flex-wrap items-center gap-1">
                              {supportedBadges.map((b) => (
                                <span
                                  key={b.key}
                                  className={`rounded border px-1 py-0 text-[9px] font-medium ${b.cls}`}
                                >
                                  {b.label}
                                </span>
                              ))}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="flex items-center justify-between border-t border-subtle bg-panel px-2.5 py-1.5 text-[10.5px]">
            <span className="text-muted">
              {filtered.length} {zh ? '个可用模型' : 'models'}
            </span>
            {onOpenAdmin && (
              <button
                type="button"
                onClick={() => {
                  setOpen(false);
                  onOpenAdmin('models');
                }}
                className="flex items-center gap-1 font-medium text-accent hover:underline"
              >
                <Settings2 className="h-3 w-3" />
                {zh ? '管理模型与能力矩阵' : 'Manage Models'}
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
