import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  GitPullRequest,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  XCircle,
} from 'lucide-react';
import { api, request, streamSsePost } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { ActionProposalRecord, HostDto } from '../types';
import type { Change } from './ClientActivity';
import {
  Button,
  ConfirmModal,
  EmptyState,
  ErrorBanner,
  SearchInput,
  Select,
  Skeleton,
  StatusBadge,
  useToast,
} from '../ui';
import './approval-center.css';

type SourceKind = 'all' | 'client' | 'workspace' | 'ai' | 'ops';

interface WorkspacePlanRow {
  id: string;
  version: string;
  actor: string;
  action: string;
  status: string;
  approvals: number;
  required: number;
  summary?: string;
  target?: string;
  created?: number;
  payload?: unknown;
}

interface OpsReviewRow {
  id: string;
  title: string;
  host: string;
  kind: string;
  risk: string;
  details: string;
  decision?: string;
  by?: string;
}

interface UnifiedApproval {
  uid: string;
  source: Exclude<SourceKind, 'all'>;
  id: string;
  title: string;
  subtitle: string;
  summary: string;
  details: string;
  status: string;
  pending: boolean;
  risk: string;
  createdTs: number;
  impacts: string[];
  // Source-specific payload for execution
  clientReq?: Change;
  wsPlan?: { workspaceId: string; workspaceName: string; plan: WorkspacePlanRow };
  aiProposal?: ActionProposalRecord;
  opsReview?: OpsReviewRow;
}

function fmtTime(ts: number) {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString(undefined, {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  });
}

export default function ApprovalCenter({
  hosts,
  onCountChange,
  onNavigate,
}: {
  hosts: HostDto[];
  onCountChange?: (pendingCount: number) => void;
  onNavigate?: (target: 'access' | 'workspaces' | 'ai' | 'ops') => void;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const t = useCallback((a: string, b: string) => (zh ? a : b), [zh]);
  const toast = useToast();

  const [items, setItems] = useState<UnifiedApproval[]>([]);
  const [loading, setLoading] = useState(true);
  const [errors, setErrors] = useState<string[]>([]);
  const [source, setSource] = useState<SourceKind>('all');
  const [statusFilter, setStatusFilter] = useState<'pending' | 'all'>('pending');
  const [query, setQuery] = useState('');
  const [busyUid, setBusyUid] = useState('');
  const [confirmDlg, setConfirmDlg] = useState<{
    item: UnifiedApproval;
    decision: 'approve' | 'reject' | 'cancel';
  } | null>(null);

  const hostName = useCallback(
    (id: string) => hosts.find((h) => h.id === id)?.name || id,
    [hosts],
  );

  const loadAll = useCallback(async () => {
    setLoading(true);
    const errs: string[] = [];
    const collected: UnifiedApproval[] = [];

    const [clientRes, wsIndexRes, aiRes, opsRes] = await Promise.allSettled([
      request<{ requests?: Change[] }>('/access-center/overview', { cache: 'no-store' }),
      request<{ spaces?: Array<{ id: string; name: string; permissions: string[] }> }>('/workspaces', {
        cache: 'no-store',
      }),
      api.listProposals(undefined, 50),
      request<OpsReviewRow[]>('/ops/reviews', { cache: 'no-store' }),
    ]);

    // 1. Access Center client operation requests
    if (clientRes.status === 'fulfilled') {
      for (const r of clientRes.value.requests || []) {
        const isPending = r.status === 'pending' || r.status === 'pending_approval';
        const isQueued = r.status === 'queued';
        const hName = hostName(r.host_id);
        collected.push({
          uid: `client:${r.id}`,
          source: 'client',
          id: r.id,
          title: `${r.key_name} · ${r.tool}`,
          subtitle: `${t('客户端操作', 'Client action')} · ${hName}`,
          summary: `${r.mode}${r.svc ? t(' · 后台独立运行', ' · Unattended') : ''}`,
          details: JSON.stringify(r.arguments || {}, null, 2),
          status: r.status,
          pending: isPending || isQueued,
          risk: r.tool.includes('exec') || r.tool.includes('delete') ? 'high' : 'medium',
          createdTs: r.created || 0,
          impacts: [
            t(`目标主机 / 资源：${hName}`, `Target host/resource: ${hName}`),
            t(`客户端密钥：${r.key_name}，调用工具：${r.tool}`, `Key: ${r.key_name}, tool: ${r.tool}`),
            t('批准后立即派发执行，已产生的远端变更不可自动回滚', 'Executes immediately upon approval; remote changes are not auto-rolled back'),
          ],
          clientReq: r,
        });
      }
    } else {
      errs.push(t('客户端审批加载失败：', 'Client approvals failed: ') + String(clientRes.reason));
    }

    // 2. Workspace change plans
    if (wsIndexRes.status === 'fulfilled') {
      const spaces = (wsIndexRes.value.spaces || []).filter((s) => s.permissions.includes('plan.read'));
      const planResults = await Promise.allSettled(
        spaces.map(async (s) => {
          const data = await request<{ items?: WorkspacePlanRow[]; plans?: WorkspacePlanRow[] }>(
            `/workspaces/${encodeURIComponent(s.id)}/plans`,
            { cache: 'no-store' },
          );
          return { space: s, plans: data.items || data.plans || [] };
        }),
      );
      for (const pr of planResults) {
        if (pr.status === 'fulfilled') {
          for (const plan of pr.value.plans) {
            const isPending = plan.status === 'pending_approval' || plan.status === 'queued';
            collected.push({
              uid: `workspace:${pr.value.space.id}:${plan.id}`,
              source: 'workspace',
              id: plan.id,
              title: `${pr.value.space.name} · ${plan.action}`,
              subtitle: `${t('工作空间变更计划', 'Workspace plan')} · ${plan.actor} · ${plan.approvals}/${plan.required}`,
              summary: plan.summary || plan.target || plan.id,
              details: JSON.stringify(plan, null, 2),
              status: plan.status,
              pending: isPending,
              risk: plan.action === 'cloud' ? 'high' : 'medium',
              createdTs: plan.created || 0,
              impacts: [
                t(`工作空间：${pr.value.space.name}（操作类型：${plan.action}）`, `Workspace: ${pr.value.space.name} (${plan.action})`),
                t(`当前审批进度：${plan.approvals}/${plan.required}`, `Approvals: ${plan.approvals}/${plan.required}`),
                plan.action === 'cloud'
                  ? t('包含外部云资源变更，批准后将触发实际云 API 执行', 'Includes external cloud mutation executed upon approval')
                  : t('达到审批人数阈值后计划将进入执行队列', 'Queued for execution once approval threshold is met'),
              ],
              wsPlan: { workspaceId: pr.value.space.id, workspaceName: pr.value.space.name, plan },
            });
          }
        }
      }
    } else {
      errs.push(t('工作空间计划加载失败：', 'Workspace plans failed: ') + String(wsIndexRes.reason));
    }

    // 3. AI Copilot L1 proposals
    if (aiRes.status === 'fulfilled') {
      for (const p of aiRes.value || []) {
        const isPending = p.status === 'pending';
        const hName = hostName(p.host_id);
        collected.push({
          uid: `ai:${p.id}`,
          source: 'ai',
          id: p.id,
          title: p.title,
          subtitle: `AI Copilot · ${hName} · ${p.action_kind}`,
          summary: p.reason || p.command,
          details: [
            p.command ? `# Command\n${p.command}` : '',
            p.target_path ? `# Target path\n${p.target_path}` : '',
            p.config_diff ? `# Diff\n${p.config_diff}` : '',
            p.rollback_plan ? `# Rollback\n${p.rollback_plan}` : '',
          ]
            .filter(Boolean)
            .join('\n\n'),
          status: p.status,
          pending: isPending,
          risk: p.risk_level || 'medium',
          createdTs: p.created_at ? Math.floor(new Date(p.created_at).getTime() / 1000) : 0,
          impacts: [
            t(`目标主机：${hName}（风险等级：${p.risk_level}）`, `Target host: ${hName} (risk: ${p.risk_level})`),
            t(`变更命令：${p.command || p.target_path || p.action_kind}`, `Action: ${p.command || p.target_path || p.action_kind}`),
            p.rollback_plan
              ? t(`回滚方案：${p.rollback_plan}`, `Rollback: ${p.rollback_plan}`)
              : t('批准后将在目标主机执行该 AI 变更提案', 'Executes this AI change proposal on the target host'),
          ],
          aiProposal: p,
        });
      }
    } else {
      errs.push(t('AI 提案加载失败：', 'AI proposals failed: ') + String(aiRes.reason));
    }

    // 4. Ops / Duty independent reviews
    if (opsRes.status === 'fulfilled') {
      for (const r of opsRes.value || []) {
        const isPending = !r.decision;
        collected.push({
          uid: `ops:${r.id}`,
          source: 'ops',
          id: r.id,
          title: `${r.host} · ${r.title}`,
          subtitle: `${t('运维独立审批', 'Ops review')} · ${r.kind}`,
          summary: r.decision ? `${r.by || ''} · ${r.decision}` : t('等待独立复核', 'Awaiting independent review'),
          details: r.details || '',
          status: r.decision ? (r.decision === 'accept' ? 'approved' : 'rejected') : 'pending',
          pending: isPending,
          risk: r.risk || 'medium',
          createdTs: 0,
          impacts: [
            t(`目标主机：${r.host}（风险等级：${r.risk}）`, `Target host: ${r.host} (risk: ${r.risk})`),
            t('独立复核通过后允许管理员在控制台确认执行；拒绝后该提案永久终止', 'Approving unlocks execution confirmation; rejecting permanently terminates'),
          ],
          opsReview: r,
        });
      }
    } else {
      errs.push(t('运维审批加载失败：', 'Ops reviews failed: ') + String(opsRes.reason));
    }

    collected.sort((a, b) => Number(b.pending) - Number(a.pending) || b.createdTs - a.createdTs);
    setItems(collected);
    setErrors(errs);
    setLoading(false);
    onCountChange?.(collected.filter((i) => i.pending).length);
  }, [hostName, onCountChange, t]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const counts = useMemo(() => {
    const pending = items.filter((i) => i.pending);
    return {
      all: pending.length,
      client: pending.filter((i) => i.source === 'client').length,
      workspace: pending.filter((i) => i.source === 'workspace').length,
      ai: pending.filter((i) => i.source === 'ai').length,
      ops: pending.filter((i) => i.source === 'ops').length,
    };
  }, [items]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((i) => {
      if (source !== 'all' && i.source !== source) return false;
      if (statusFilter === 'pending' && !i.pending) return false;
      if (q && ![i.title, i.subtitle, i.summary, i.details].join(' ').toLowerCase().includes(q)) return false;
      return true;
    });
  }, [items, source, statusFilter, query]);

  const executeDecision = async (item: UnifiedApproval, decision: 'approve' | 'reject' | 'cancel') => {
    if (busyUid) return;
    setBusyUid(item.uid);
    try {
      if (item.source === 'client' && item.clientReq) {
        if (decision === 'cancel') {
          await request(`/clients/requests/${encodeURIComponent(item.id)}/cancel`, { method: 'POST' });
        } else {
          await request(`/clients/requests/${encodeURIComponent(item.id)}`, {
            method: 'POST',
            body: JSON.stringify({ approve: decision === 'approve' }),
          });
        }
      } else if (item.source === 'workspace' && item.wsPlan) {
        const { workspaceId, plan } = item.wsPlan;
        const action = decision === 'approve' ? 'approve' : 'cancel';
        await request(`/workspaces/${encodeURIComponent(workspaceId)}/plans/${encodeURIComponent(plan.id)}`, {
          method: 'POST',
          body: JSON.stringify({
            action,
            version: plan.version,
            ...(plan.action === 'cloud' && action === 'approve' ? { confirm_external: true } : {}),
          }),
        });
      } else if (item.source === 'ai' && item.aiProposal) {
        if (decision === 'approve') {
          await streamSsePost(`/ai/proposals/${encodeURIComponent(item.id)}/approve`, undefined, () => {});
        } else {
          await api.rejectProposal(item.id);
        }
      } else if (item.source === 'ops' && item.opsReview) {
        await request('/ops/reviews', {
          method: 'POST',
          body: JSON.stringify({ id: item.id, decision: decision === 'approve' ? 'accept' : 'reject' }),
        });
      }
      toast.push(
        decision === 'approve'
          ? t('已批准该审批项', 'Approved')
          : decision === 'cancel'
            ? t('已取消排队任务', 'Cancelled')
            : t('已拒绝该审批项', 'Rejected'),
        'success',
      );
      setConfirmDlg(null);
      await loadAll();
    } catch (err) {
      toast.push(err instanceof Error ? err.message : String(err), 'danger');
    } finally {
      setBusyUid('');
    }
  };

  const sourceMeta: Record<Exclude<SourceKind, 'all'>, { label: string; icon: typeof KeyRound; nav: 'access' | 'workspaces' | 'ai' | 'ops' }> = {
    client: { label: t('客户端操作', 'Client API'), icon: KeyRound, nav: 'access' },
    workspace: { label: t('工作空间计划', 'Workspace Plans'), icon: GitPullRequest, nav: 'workspaces' },
    ai: { label: t('AI 变更提案', 'AI Proposals'), icon: Sparkles, nav: 'ai' },
    ops: { label: t('运维独立审批', 'Ops Reviews'), icon: ShieldAlert, nav: 'ops' },
  };

  return (
    <div className="appr-shell">
      <div className="appr-bar">
        <div className="appr-bar-group">
          <div className="appr-tabs" role="tablist" aria-label={t('审批来源筛选', 'Approval sources')}>
            {([
              ['all', t('全部', 'All')],
              ['client', t('客户端操作', 'Client API')],
              ['workspace', t('工作空间计划', 'Workspace Plans')],
              ['ai', t('AI 提案', 'AI Proposals')],
              ['ops', t('运维值班', 'Ops Reviews')],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                type="button"
                aria-pressed={source === key}
                onClick={() => setSource(key)}
              >
                <span>{label}</span>
                {counts[key] > 0 && <span className="appr-count">{counts[key]}</span>}
              </button>
            ))}
          </div>
        </div>
        <div className="appr-bar-group">
          <SearchInput
            value={query}
            onChange={setQuery}
            placeholder={t('搜索主机、操作、密钥或计划…', 'Search host, action, key, or plan…')}
          />
          <Select
            selectSize="sm"
            aria-label={t('按审批状态筛选', 'Filter by approval state')}
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as 'pending' | 'all')}
            style={{ width: 'auto' }}
          >
            <option value="pending">{t('仅待审批', 'Pending only')}</option>
            <option value="all">{t('全部记录', 'All records')}</option>
          </Select>
          <Button
            size="sm"
            variant="secondary"
            icon={<RefreshCw size={14} />}
            loading={loading}
            onClick={() => void loadAll()}
          >
            {t('刷新', 'Refresh')}
          </Button>
        </div>
      </div>

      <div className="appr-body">
        {errors.length > 0 && (
          <ErrorBanner
            tone="warning"
            title={t('部分审批数据源暂不可用', 'Some approval sources failed to load')}
            message={errors.join(' · ')}
            onRetry={() => void loadAll()}
          />
        )}

        {loading && !items.length ? (
          <Skeleton rows={4} label={t('正在聚合全站审批项…', 'Aggregating pending approvals…')} />
        ) : !visible.length ? (
          <EmptyState
            icon={<ShieldCheck size={24} />}
            title={
              statusFilter === 'pending'
                ? t('当前无待审批事项', 'No pending approvals')
                : t('无匹配的审批记录', 'No matching approval records')
            }
            description={t(
              '客户端操作审批、工作空间变更计划、AI Copilot 变更提案与运维独立审批均在此统一汇总处理。',
              'Client API requests, workspace change plans, AI Copilot proposals, and independent ops reviews are aggregated here.',
            )}
            actions={
              statusFilter === 'pending' && items.length > 0 ? (
                <Button variant="secondary" onClick={() => setStatusFilter('all')}>
                  {t('查看历史审批记录', 'Show all history')}
                </Button>
              ) : undefined
            }
          />
        ) : (
          <div className="appr-list">
            {visible.map((item) => {
              const meta = sourceMeta[item.source];
              const Icon = meta.icon;
              const isQueuedOnly =
                (item.source === 'client' && item.status === 'queued') ||
                (item.source === 'workspace' && item.status === 'queued');
              return (
                <article className="appr-card" key={item.uid} data-pending={item.pending}>
                  <div className="appr-card-head">
                    <div className="appr-card-title">
                      <StatusBadge tone={item.pending ? 'warning' : 'neutral'} label={meta.label} />
                      <Icon size={15} />
                      <strong>{item.title}</strong>
                      <StatusBadge
                        status={item.status}
                        label={item.pending ? t('待处理', 'Pending') : item.status}
                      />
                      {item.risk && <StatusBadge status={item.risk} label={item.risk} />}
                    </div>
                    <div className="appr-meta">
                      <span>{item.subtitle}</span>
                      {item.createdTs > 0 && <span>{fmtTime(item.createdTs)}</span>}
                    </div>
                  </div>
                  <p className="appr-card-desc">{item.summary}</p>
                  {item.details && (
                    <details className="appr-details">
                      <summary>{t('查看详情与影响参数', 'Inspect payload & details')}</summary>
                      <pre>{item.details}</pre>
                    </details>
                  )}
                  <div className="appr-card-actions">
                    {item.pending && !isQueuedOnly && (
                      <>
                        <Button
                          size="sm"
                          variant="primary"
                          icon={<CheckCircle2 size={14} />}
                          disabled={Boolean(busyUid)}
                          loading={busyUid === item.uid}
                          onClick={() => setConfirmDlg({ item, decision: 'approve' })}
                        >
                          {t('批准', 'Approve')}
                        </Button>
                        <Button
                          size="sm"
                          variant="danger"
                          icon={<XCircle size={14} />}
                          disabled={Boolean(busyUid)}
                          onClick={() => setConfirmDlg({ item, decision: 'reject' })}
                        >
                          {t('拒绝', 'Reject')}
                        </Button>
                      </>
                    )}
                    {isQueuedOnly && (
                      <Button
                        size="sm"
                        variant="danger"
                        icon={<XCircle size={14} />}
                        disabled={Boolean(busyUid)}
                        onClick={() => setConfirmDlg({ item, decision: 'cancel' })}
                      >
                        {t('取消排队', 'Cancel queued')}
                      </Button>
                    )}
                    {onNavigate && (
                      <Button size="sm" variant="ghost" onClick={() => onNavigate(meta.nav)}>
                        {t('前往原模块', 'Open source module')}
                      </Button>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>

      <ConfirmModal
        open={Boolean(confirmDlg)}
        title={
          confirmDlg
            ? `${
                confirmDlg.decision === 'approve'
                  ? t('确认批准操作', 'Confirm approval')
                  : confirmDlg.decision === 'cancel'
                    ? t('确认取消排队任务', 'Confirm cancellation')
                    : t('确认拒绝审批', 'Confirm rejection')
              } · ${confirmDlg.item.title}`
            : ''
        }
        impacts={confirmDlg?.item.impacts || []}
        danger={confirmDlg?.decision !== 'approve'}
        confirmLabel={
          confirmDlg?.decision === 'approve'
            ? t('确认批准', 'Approve')
            : confirmDlg?.decision === 'cancel'
              ? t('确认取消', 'Cancel task')
              : t('确认拒绝', 'Reject')
        }
        busy={Boolean(busyUid)}
        onCancel={() => {
          if (!busyUid) setConfirmDlg(null);
        }}
        onConfirm={() => {
          if (confirmDlg) void executeDecision(confirmDlg.item, confirmDlg.decision);
        }}
      />
    </div>
  );
}
