import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import { X, Copy, Check, Inbox, LoaderCircle } from 'lucide-react';
import { ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { AuthStatus } from '../types';

export type Space = {
  id: string;
  name: string;
  kind: 'personal' | 'team';
  organization: string;
  role: string;
  permissions: string[];
};
export type Member = { username: string; role: string; disabled: boolean; group_ids: string[] };
export type Group = { id: string; name: string; environment: string; project: string };
export type Role = { name: string; permissions: string[] };
export type Service = Role & { id: string; disabled: boolean; group_ids: string[] };
export type Key = Service & {
  service_id: string;
  version?: number;
  expired?: boolean;
  hint: string;
  expires: number;
  last_used?: number;
  host_ids: string[];
  revoked?: number;
  overlap_until?: number;
};
export type Detail = Space & {
  members: Member[];
  roles: Role[];
  groups: Group[];
  services: Service[];
  keys: Key[];
  policy: {
    approvals: number;
    production_approvals: number;
    max_batch: number;
    window_start: number;
    window_end: number;
  };
};
export type Workspace = {
  space: Detail;
  auth: AuthStatus;
  url: string;
  can: (p: string) => boolean;
  reload: () => void;
  revision: number;
  liveRevision: number;
  accessLost: () => void;
};
export const Context = createContext<Workspace | null>(null);
export const useWorkspace = () => useContext(Context)!;
export const useText = () => {
  const { locale } = useI18n();
  return (cn: string, en: string) => (locale === 'zh' ? cn : en);
};
type Text = ReturnType<typeof useText>;
export const date = (value?: number | string | null) =>
  value
    ? new Date(typeof value === 'number' ? value * 1000 : value).toLocaleString(undefined, {
        month: '2-digit',
        day: '2-digit',
        hour12: false,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      })
    : '—';
export const value = (f: FormData, key: string) => String(f.get(key) ?? '').trim();
export const list = (f: FormData, key: string) => f.getAll(key).map(String);
export const words = (input: string) => Array.from(new Set(input.split(/[\s,，]+/).filter(Boolean)));
type Result = { status?: string; id?: string; token?: string };
export const post = (path: string, body: unknown) =>
  request<Result>(path, { method: 'POST', body: JSON.stringify(body), signal: AbortSignal.timeout(75000) });
export function failure(e: unknown, t: Text) {
  if (!(e instanceof ApiError))
    return t(
      '连接中断或超时，请刷新核对结果后再操作。',
      'Connection interrupted. Refresh and verify the result before continuing.',
    );
  const labels: Record<number, string> = {
    401: t('会话已过期，请重新登录。', 'Your session expired. Sign in again.'),
    403: t('此操作超出当前授权，或需要其他成员审批。', 'Not permitted, or requires another reviewer.'),
    404: t('资源不存在或不可访问。', 'Resource unavailable.'),
    409: t('数据已变更或名称冲突，请刷新后检查。', 'Conflict. Refresh and review before trying again.'),
    423: t('请先解锁凭据库，或检查服务授权。', 'Unlock the vault or check the service grant.'),
    429: t('请求过于频繁，请稍后再试。', 'Too many requests. Please wait.'),
  };
  const message =
    labels[e.status] ??
    (e.status >= 500
      ? t('服务暂不可用，请稍后再试。', 'Service unavailable.')
      : t('请检查输入格式和授权范围。', 'Check the input and granted scope.'));
  // Never echo a server response, provider errors, or submitted data in the form.
  return message + ' ' + (e.code?.match(/^[A-Z0-9_]{1,48}$/)?.[0] ?? e.status);
}
// URL and scope are part of the display key, even before the old effect is cleaned up.
export function useGet<T>(path: string | null, revision: number) {
  const identity = useMemo(() => ({ path }), [path]);
  const accessLost = useContext(Context)?.accessLost;
  const [snapshot, set] = useState<{ identity: typeof identity; data?: T; error?: unknown }>();
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort('timeout'), 15000);
    let current = true;
    request<T>(path, { signal: controller.signal })
      .then(
        (data) => {
          if (current) set({ identity, data });
        },
        (error) => {
          if (current) {
            if (error instanceof ApiError && [401, 403].includes(error.status)) accessLost?.();
            set({ identity, error });
          }
        },
      )
      .finally(() => clearTimeout(timeout));
    return () => {
      current = false;
      controller.abort();
      clearTimeout(timeout);
    };
  }, [identity, path, revision, accessLost]);
  return snapshot?.identity === identity ? snapshot : undefined;
}
export function useRead<T>(suffix: string | null) {
  const { url, revision } = useWorkspace();
  return useGet<T>(suffix === null ? null : url + suffix, revision);
}
export function Notice({ snapshot }: { snapshot?: { error?: unknown; data?: unknown } }) {
  const t = useText();
  if (snapshot?.error) return <p role="alert">{failure(snapshot.error, t)}</p>;
  return snapshot?.data ? null : (
    <p role="status" className="ws-row">
      <LoaderCircle size={15} className="ws-spin" />
      {t('正在同步…', 'Syncing…')}
    </p>
  );
}
export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="ws-empty">
      <Inbox size={25} />
      {children}
    </div>
  );
}
export function Status({ value }: { value?: string | null }) {
  const t = useText();
  const k = value?.toLowerCase() || 'unknown';
  const names: Record<string, string> = {
    verified: '验证通过',
    unverified: '未验证',
    open: '未恢复',
    resolved: '已恢复',
    missing: '暂无数据',
    active: '启用',
    disabled: '停用',
    success: '成功',
    failed: '失败',
    running: '运行中',
    pending: '待处理',
    pending_approval: '待审批',
    expired: '已过期',
    cancelled: '已取消',
    online: '在线',
    offline: '离线',
    fresh: '实时',
    stale: '数据过期',
    unknown: '未知',
    ok: '正常',
    queued: '排队中',
    confirmed: '已确认',
    suggested: '待核实',
    revoked: '已撤销',
    approved: '已批准',
    rejected: '已拒绝',
    error: '异常',
    ssh_unreachable: 'SSH 不可达',
    collection_failed: '采集异常',
    timeout: '超时',
  };
  return (
    <span className="ws-status" data-value={k}>
      {t(names[k] || k, k.replaceAll('_', ' '))}
    </span>
  );
}
export function Sheet({
  title,
  children,
  close,
  busy = false,
}: {
  title: string;
  children: ReactNode;
  close: () => void;
  busy?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const t = useText();
  useEffect(() => {
    const el = ref.current!;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      className="ws-sheet"
      onCancel={(e) => {
        e.preventDefault();
        if (!busy) close();
      }}
    >
      <div className="ws-head">
        <h2>{title}</h2>
        <button type="button" disabled={busy} onClick={close} aria-label={t('关闭', 'Close')}>
          <X size={17} />
        </button>
      </div>
      {children}
    </dialog>
  );
}
function Reveal({ token, close }: { token: string; close: () => void }) {
  const t = useText();
  const [copied, set] = useState(false);
  useEffect(() => {
    const timer = setTimeout(close, 120000);
    const hide = () => {
      if (document.hidden) close();
    };
    document.addEventListener('visibilitychange', hide);
    return () => {
      document.removeEventListener('visibilitychange', hide);
      clearTimeout(timer);
    };
  }, [close]);
  return (
    <div className="ws-stack">
      <p>
        {t(
          '仅显示一次。请立即存入安全的密码管理器，2 分钟后自动关闭。',
          'Shown once. Store it securely. Closes automatically after 2 minutes.',
        )}
      </p>
      <input
        aria-label={t('一次性显示', 'Shown once')}
        value={token}
        readOnly
        onFocus={(e) => e.currentTarget.select()}
      />
      <div className="ws-actions">
        <button
          type="button"
          onClick={() =>
            void navigator.clipboard
              ?.writeText(token)
              .then(() => set(true))
              .catch(() => set(false))
          }
        >
          {copied ? <Check size={15} /> : <Copy size={15} />}{' '}
          {copied ? t('已复制', 'Copied') : t('复制', 'Copy')}
        </button>
        <button type="button" className="ws-primary" onClick={close}>
          {t('已保存并关闭', 'Saved, close')}
        </button>
      </div>
    </div>
  );
}
export function Form({
  title,
  children,
  close,
  submit,
  done,
  button,
  danger = false,
}: {
  title: string;
  children: ReactNode;
  close: () => void;
  submit: (f: FormData) => Promise<Result | void>;
  done?: (result?: Result) => void;
  button?: string;
  danger?: boolean;
}) {
  const t = useText();
  const ctx = useContext(Context);
  const [busy, set] = useState(false),
    [error, fail] = useState(''),
    [token, reveal] = useState('');
  const alive = useRef(false);
  const latestClose = useRef(close);
  latestClose.current = close;
  const [stableClose] = useState(() => () => latestClose.current());
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  async function handle(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy) return;
    const field = e.currentTarget,
      body = new FormData(field);
    for (const group of field.querySelectorAll<HTMLFieldSetElement>('fieldset[data-select]')) {
      if (!group.querySelector('input:checked')) {
        fail(
          t('请至少选择一项', 'Select at least one option in') +
            ' · ' +
            group.querySelector('legend')?.textContent,
        );
        return;
      }
    }
    field.querySelectorAll<HTMLInputElement>('input[type=password]').forEach((el) => (el.value = ''));
    set(true);
    fail('');
    try {
      const result = await submit(body);
      if (!alive.current) return;
      if (result?.token) reveal(result.token);
      else close();
      if (done) done(result || undefined);
      else ctx?.reload();
    } catch (e) {
      if (alive.current && e instanceof ApiError && e.status === 401) ctx?.accessLost();
      if (alive.current) fail(failure(e, t));
    } finally {
      if (alive.current) set(false);
    }
  }
  return (
    <Sheet title={title} close={close} busy={busy}>
      {token ? (
        <Reveal token={token} close={stableClose} />
      ) : (
        <form onSubmit={(e) => void handle(e)} autoComplete="off" className="ws-stack">
          <fieldset className="ws-stack" disabled={busy}>
            {children}
          </fieldset>
          {error && <p role="alert">{error}</p>}
          <div className="ws-actions">
            <button type="button" onClick={close} disabled={busy}>
              {t('取消', 'Cancel')}
            </button>
            <button type="submit" disabled={busy} className={danger ? 'ws-danger' : 'ws-primary'}>
              {busy && <LoaderCircle size={15} className="ws-spin" />}
              {button || t('确认', 'Confirm')}
            </button>
          </div>
        </form>
      )}
    </Sheet>
  );
}
export function Groups({
  selected = [],
  options,
  required = false,
}: {
  selected?: string[];
  options?: Group[];
  required?: boolean;
}) {
  const { space } = useWorkspace();
  const t = useText();
  return (
    <fieldset data-select={required ? 'yes' : undefined}>
      <legend>{t('资源组', 'Resource groups')}</legend>
      <div className="ws-checks">
        {(options ?? space.groups).map((g) => (
          <label key={g.id}>
            <input type="checkbox" name="group_ids" value={g.id} defaultChecked={selected.includes(g.id)} />
            {g.name} · {g.environment}
          </label>
        ))}
      </div>
      {required ? (
        <p>{t('至少选择一个资源组。', 'Select at least one group.')}</p>
      ) : (
        <p>
          {t(
            '留空代表全部可用组，含新建资源组。',
            'Empty includes all available groups, including future ones.',
          )}
        </p>
      )}
    </fieldset>
  );
}
export function GroupSelect() {
  const { space } = useWorkspace();
  const t = useText();
  return (
    <label>
      {t('资源组', 'Group')}
      <select name="group_id" required defaultValue="">
        <option value="" disabled>
          {t('选择资源组', 'Select group')}
        </option>
        {space.groups.map((g) => (
          <option key={g.id} value={g.id}>
            {g.name} · {g.environment}
          </option>
        ))}
      </select>
    </label>
  );
}
