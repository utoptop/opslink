import { useEffect, useState, type FormEvent } from 'react';
import { Activity, Copy, RefreshCw, Settings2 } from 'lucide-react';
import { request } from '../lib/api';
import { useText } from '../components/projectModel';
import { Button, ErrorBanner, Input, Modal, Select, Skeleton, StatusBadge, useToast } from '../ui';
import type { AuditLogRecord } from '../types';
import { accountPath, errorText, object, str, time, useRead, type Account, type Plan } from './model';
import { NoRows, SearchField } from './Shared';

type Hook = {
  enabled: boolean;
  configured: boolean;
  version: number;
  events: string[];
  supported_events: string[];
  url: string;
  last_received_at?: number;
  pending: number;
  failed: number;
  unattended: boolean;
  unattended_ready: boolean;
};
type Delivery = {
  id: number;
  delivery_id: string;
  event: string;
  repository?: string;
  action?: string;
  actor?: string;
  ref?: string;
  revision?: string;
  received_at: number;
  processed_at?: number;
  status: 'pending' | 'processed' | 'failed' | 'ignored';
  attempts: number;
  error?: string;
  matched_services: number;
  services?: string[];
};
type History = { events: Delivery[]; next_cursor: number | null };
type Plans = { plans?: Plan[]; items?: AuditLogRecord[]; next_before?: number };

// Refresh active feeds only. Re-arm after a response to avoid overlapping requests.
function useFeed<T>(path: string, revision: number, live: boolean) {
  const [state, set] = useState<{ path: string; value?: T; error?: string }>();
  useEffect(() => {
    const controller = new AbortController();
    let busy = false;
    let timer: number;
    let wait = 12000;
    const run = async () => {
      if (busy || controller.signal.aborted || document.hidden) return;
      clearTimeout(timer);
      busy = true;
      try {
        const value = await request<T>(path, {
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(18000)]),
        });
        if (!controller.signal.aborted) set({ path, value });
        wait = 12000;
      } catch (err) {
        if (!controller.signal.aborted) set({ path, error: errorText(err) });
        wait = Math.min(wait * 2, 90000);
      } finally {
        busy = false;
        if (live && !controller.signal.aborted) timer = window.setTimeout(run, wait);
      }
    };
    void run();
    document.addEventListener('visibilitychange', run);
    return () => {
      controller.abort();
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', run);
    };
  }, [path, revision, live]);
  return state?.path === path ? state : null;
}

function Webhook({
  account,
  data,
  close,
  saved,
}: {
  account: Account;
  data: Hook;
  close: () => void;
  saved: () => void;
}) {
  const t = useText();
  const toast = useToast();
  const [enabled, enable] = useState(data.enabled || !data.configured);
  const [background, setBackground] = useState(data.unattended);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const url = location.origin + data.url;
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    const fields = new FormData(e.currentTarget);
    const secret = String(fields.get('secret') || '');
    (e.currentTarget.elements.namedItem('secret') as HTMLInputElement).value = '';
    try {
      await request(accountPath(account.id) + '/webhook', {
        method: 'PUT',
        body: JSON.stringify({
          version: data.version,
          enabled,
          events: fields.getAll('event'),
          secret: secret || undefined,
          unattended: enabled && background,
        }),
      });
      toast.push(t('Webhook 设置已保存', 'Webhook settings saved'), 'success');
      saved();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal open title={'Webhook · ' + account.label} busy={busy} onClose={close}>
      <form onSubmit={submit}>
        <fieldset className="gh-form" disabled={busy}>
          {error && <ErrorBanner message={error} />}
          <p>
            {t(
              '在 GitHub 的 Webhooks 设置中填写此地址，内容类型选择 application/json。外部访问时请使用公开的 HTTPS 域名。',
              'In GitHub Webhooks, enter this endpoint with application/json. Use a public HTTPS address for external deliveries.',
            )}
          </p>
          <div className="gh-endpoint">
            <code>{url}</code>
            <Button
              aria-label={t('复制地址', 'Copy URL')}
              icon={<Copy size={14} />}
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(url);
                  toast.push(t('地址已复制', 'Endpoint copied'), 'success');
                } catch {
                  setError(t('请手动复制地址', 'Copy the endpoint manually'));
                }
              }}
            />
          </div>
          <label className="gh-check">
            <input type="checkbox" checked={enabled} onChange={(e) => enable(e.target.checked)} />
            {t('启用事件接收', 'Enable delivery')}
          </label>
          <label>
            {t('独立签名密钥', 'Dedicated signing secret')}
            <Input
              name="secret"
              required={!data.configured}
              type="password"
              minLength={32}
              maxLength={128}
              pattern="[!-~]{32,128}"
              autoComplete="new-password"
              placeholder={
                data.configured
                  ? t('留空保留现有密钥', 'Leave blank to keep the current secret')
                  : t('32–128 位随机 ASCII 字符', '32–128 random ASCII characters')
              }
            />
          </label>
          <p>
            {t(
              '请在 GitHub 设置相同密钥。不要使用个人访问令牌或应用私钥。',
              'Configure the same secret in GitHub. Keep it separate from your PAT and app keys.',
            )}
          </p>
          <p>
            {t(
              '每个请求上限 1 MiB。安装删除、暂停或授权变化等安全事件可停用 GitHub App 账号，不受下方订阅范围限制。',
              'Requests are limited to 1 MiB. Installation removal, suspension or permission changes may disable an app account regardless of subscriptions.',
            )}
          </p>
          <div className="gh-wrap">
            {data.supported_events.map((name) => (
              <label key={name} className="gh-check">
                <input
                  type="checkbox"
                  name="event"
                  value={name}
                  defaultChecked={data.events.includes(name)}
                />
                {name}
              </label>
            ))}
          </div>
          <label className="gh-check">
            <input
              type="checkbox"
              checked={enabled && background}
              disabled={!enabled || (!data.unattended_ready && !background)}
              onChange={(e) => setBackground(e.target.checked)}
            />
            {t('允许锁库后独立验签', 'Allow verification while the vault is locked')}
          </label>
          {(!background || !data.unattended_ready) && (
            <p>
              {t(
                '锁库期间未接收的事件需在 GitHub 重新投递。',
                'Redeliver missed events from GitHub after unlocking the vault.',
              )}
            </p>
          )}
          <Button variant="primary" type="submit" loading={busy}>
            {t('保存 Webhook', 'Save webhook')}
          </Button>
        </fieldset>
      </form>
    </Modal>
  );
}

export function Events({ account, revision }: { account: Account; revision: number }) {
  const t = useText();
  const [query, search] = useState('');
  const [edit, setEdit] = useState(false);
  const [seq, refresh] = useState(0);
  const [retrying, retry] = useState<number>();
  const [problem, fail] = useState('');
  const [cursors, pages] = useState<number[]>([]);
  const cursor = cursors.at(-1);
  const path = accountPath(account.id);
  const config = useRead<Hook>(path + '/webhook', revision + seq);
  const feed = useFeed<History>(
    path + '/events?limit=20' + (cursor ? '&before=' + cursor : ''),
    revision + seq,
    !cursor && !edit,
  );
  const hook = config.value;
  const next = feed?.value?.next_cursor;
  const entries = feed?.value?.events.filter((item) =>
    [item.event, item.action, item.repository, item.actor, item.status]
      .join(' ')
      .toLowerCase()
      .includes(query.trim().toLowerCase()),
  );
  return (
    <div className="gh-stack">
      {config.error && <ErrorBanner message={config.error} />}
      {hook && (
        <section className="gh-box gh-row">
          <div>
            <h2>
              <Activity size={16} /> Webhook{' '}
              <StatusBadge
                status={hook.enabled ? 'active' : 'disabled'}
                label={hook.enabled ? t('接收中', 'Enabled') : t('未启用', 'Off')}
              />
            </h2>
            <p>
              {t(
                '验签后关联项目，事件不会自动触发部署。',
                'Verified deliveries link to services without deploying automatically.',
              )}
            </p>
          </div>
          <Button icon={<Settings2 size={14} />} onClick={() => setEdit(true)}>
            {t('配置 Webhook', 'Configure webhook')}
          </Button>
        </section>
      )}
      <div className="gh-toolbar">
        <SearchField
          value={query}
          set={search}
          label={t('搜索本页事件或仓库', 'Search events on this page')}
        />
        {!cursor && <span className="gh-live">{t('每 12 秒更新', 'Refreshes every 12s')}</span>}
      </div>
      {(problem || feed?.error) && (
        <ErrorBanner
          message={problem || feed?.error}
          onRetry={() => {
            fail('');
            refresh((n) => n + 1);
          }}
        />
      )}
      {!feed ? (
        <Skeleton rows={3} />
      ) : !entries?.length ? (
        <NoRows />
      ) : (
        <div className="gh-list">
          {entries.map((item) => (
            <article key={item.id} className="gh-event">
              <div className="gh-row">
                <strong>
                  {item.event} {item.action} · {item.repository || item.actor}
                </strong>
                <StatusBadge status={item.status} />
              </div>
              <p>
                {time(item.received_at)} · {item.ref || item.revision?.slice(0, 12)} ·{' '}
                {t('关联服务', 'Matched services')} {item.matched_services}
              </p>
              <details>
                <summary>{t('投递详情', 'Delivery details')}</summary>
                <pre>{JSON.stringify(item, null, 2)}</pre>
              </details>
              {item.error && <p className="gh-error">{item.error}</p>}
              {item.status === 'failed' && (
                <Button
                  size="sm"
                  loading={retrying === item.id}
                  disabled={retrying != null}
                  icon={<RefreshCw size={13} />}
                  onClick={async () => {
                    retry(item.id);
                    fail('');
                    try {
                      await request(path + '/events/' + item.id + '/retry', { method: 'POST' });
                      refresh((n) => n + 1);
                    } catch (e) {
                      fail(errorText(e));
                    } finally {
                      retry(undefined);
                    }
                  }}
                >
                  {t('重试处理', 'Retry processing')}
                </Button>
              )}
            </article>
          ))}
        </div>
      )}
      {(cursor || next) && (
        <div className="gh-pager">
          <Button size="sm" disabled={!cursor} onClick={() => pages(cursors.slice(0, -1))}>
            {t('上一页', 'Previous')}
          </Button>
          <Button size="sm" disabled={!next} onClick={() => next && pages([...cursors, next])}>
            {t('下一页', 'Next')}
          </Button>
        </div>
      )}
      {hook && edit && (
        <Webhook
          account={account}
          data={hook}
          close={() => setEdit(false)}
          saved={() => {
            setEdit(false);
            refresh((n) => n + 1);
          }}
        />
      )}
    </div>
  );
}

export function HistoryPanel({
  account,
  revision,
  view,
}: {
  account: Account;
  revision: number;
  view: (plan: Plan) => void;
}) {
  const t = useText();
  const [audit, showAudit] = useState(false);
  const [filter, setFilter] = useState('');
  const [q, query] = useState('');
  const [pages, move] = useState<number[]>([]);
  const cursor = pages.at(-1);
  const response = useFeed<Plans>(
    '/github/' +
      (audit ? 'audit' : 'plans') +
      '?account_id=' +
      encodeURIComponent(account.id) +
      '&limit=30' +
      (cursor ? '&before=' + cursor : ''),
    revision,
    !cursor,
  );
  const next = response?.value?.next_before;
  const plans = (response?.value?.plans || []).filter((p) => p.account_id === account.id);
  const rows = plans.filter(
    (p) =>
      (!filter || p.status === filter) &&
      [p.actor, p.operation, p.path, p.trace_id].join(' ').toLowerCase().includes(q.trim().toLowerCase()),
  );
  const logs = (response?.value?.items || []).flatMap((record) => {
    let details = {};
    try {
      details = object(JSON.parse(record.details_json));
    } catch {
      /* Never infer account ownership from text. */
    }
    const meta = object(details);
    if (meta.account_id !== account.id) return [];
    return [{ ...record, actor: str(meta.actor), trace: str(meta.trace_id) }];
  });
  const filtered = logs.filter(
    (item) =>
      (!filter || item.status === filter) &&
      [item.action, item.actor, item.trace, item.summary]
        .join(' ')
        .toLowerCase()
        .includes(q.trim().toLowerCase()),
  );
  const hasMore = audit ? !!next : plans.length === 30 && !!next;
  const pick = (value: boolean) => {
    showAudit(value);
    move([]);
    setFilter('');
    query('');
  };
  return (
    <div className="gh-stack">
      <div className="gh-wrap">
        <Button aria-pressed={!audit} onClick={() => pick(false)}>
          {t('审批记录', 'Change plans')}
        </Button>
        <Button aria-pressed={audit} onClick={() => pick(true)}>
          {t('操作审计', 'Audit log')}
        </Button>
      </div>
      <div className="gh-toolbar">
        <SearchField
          label={t('搜索操作、路径或追踪 ID', 'Search operations, paths or traces')}
          value={q}
          set={query}
        />
        <Select
          aria-label={t('审批状态', 'Approval status')}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        >
          <option value="">{t('全部状态', 'All statuses')}</option>
          {Array.from(
            new Set(audit ? logs.map((x) => x.status) : ['pending', ...plans.map((x) => x.status)]),
          ).map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </Select>
        {!cursor && <span className="gh-live">{t('每 12 秒更新', 'Refreshes every 12s')}</span>}
      </div>
      {response?.error ? (
        <ErrorBanner message={response.error} />
      ) : !response ? (
        <Skeleton rows={4} />
      ) : audit ? (
        !filtered.length ? (
          <NoRows />
        ) : (
          <div className="gh-list">
            {filtered.map((item) => (
              <article key={item.id} className="gh-event">
                <div className="gh-row">
                  <strong>{item.action}</strong>
                  <StatusBadge status={item.status} />
                </div>
                <code>{item.summary}</code>
                <small>
                  {item.actor} · {time(item.timestamp)} · Trace {item.trace}
                </small>
              </article>
            ))}
          </div>
        )
      ) : rows.length === 0 ? (
        <NoRows />
      ) : (
        <div className="gh-list">
          {rows.map((plan) => (
            <button type="button" key={plan.id} className="gh-item" onClick={() => view(plan)}>
              <div className="gh-name">
                <strong>{plan.operation}</strong>
                <code>
                  {plan.method} {plan.path}
                </code>
                <small>
                  {plan.actor} · {time(plan.created_at)} · {plan.trace_id}
                </small>
              </div>
              <StatusBadge status={plan.status} />
            </button>
          ))}
        </div>
      )}
      {(cursor || hasMore) && (
        <div className="gh-pager">
          <Button size="sm" disabled={!cursor} onClick={() => move(pages.slice(0, -1))}>
            {t('上一页', 'Previous')}
          </Button>
          <Button size="sm" disabled={!hasMore} onClick={() => next && move([...pages, next])}>
            {t('下一页', 'Next')}
          </Button>
        </div>
      )}
    </div>
  );
}
