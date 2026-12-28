import { useEffect, useRef, type ReactNode } from 'react';
import { ArrowUpRight, ChevronLeft, ChevronRight, RefreshCw, Search, type LucideIcon } from 'lucide-react';
import { Button, EmptyState, ErrorBanner, Input, Skeleton, StatusBadge } from '../ui';
import { useText } from '../components/projectModel';
import { githubLink, type Account, type Result } from './model';

export function Tabs<T extends string>({
  items,
  active,
  select,
  label,
}: {
  items: readonly (readonly [T, string, LucideIcon])[];
  active: T;
  select: (tab: T) => void;
  label: string;
}) {
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    const nav = ref.current;
    const button = nav?.querySelector<HTMLElement>('[aria-current="page"]');
    if (!nav || !button) return;
    const x = button.offsetLeft;
    if (x < nav.scrollLeft || x + button.offsetWidth > nav.scrollLeft + nav.clientWidth) {
      nav.scrollLeft = x - 8;
    }
  }, [active]);
  return (
    <nav ref={ref} className="gh-tabs" aria-label={label}>
      {items.map(([id, title, Icon]) => (
        <button
          key={id}
          type="button"
          aria-current={id === active ? 'page' : undefined}
          onClick={() => select(id)}
        >
          <Icon size={15} aria-hidden />
          {title}
        </button>
      ))}
    </nav>
  );
}
export function SearchField({
  value,
  set,
  label,
}: {
  value: string;
  set: (value: string) => void;
  label: string;
}) {
  return (
    <label className="gh-search">
      <Search size={15} aria-hidden />
      <Input
        type="search"
        placeholder={label}
        aria-label={label}
        value={value}
        onChange={(e) => set(e.currentTarget.value)}
      />
    </label>
  );
}
export function Refresh({ run, busy }: { run: () => void; busy?: boolean }) {
  const t = useText();
  const name = t('刷新 GitHub 数据', 'Refresh GitHub data');
  return (
    <Button aria-label={name} title={name} loading={busy} icon={<RefreshCw size={15} />} onClick={run} />
  );
}
export function Pages({ page, more, set }: { page: number; more?: boolean; set: (p: number) => void }) {
  const t = useText();
  if (page === 1 && !more) return null;
  return (
    <div className="gh-pager">
      <Button size="sm" disabled={page === 1} onClick={() => set(page - 1)} icon={<ChevronLeft size={14} />}>
        {t('上一页', 'Previous')}
      </Button>
      <span>{t('第 ' + page + ' 页', 'Page ' + page)}</span>
      <Button size="sm" disabled={!more} onClick={() => set(page + 1)}>
        {t('下一页', 'Next')} <ChevronRight size={14} />
      </Button>
    </div>
  );
}
export function AccountState({ account }: { account: Account }) {
  const t = useText();
  const labels = {
    verified: t('已验证', 'Verified'),
    disabled: t('已停用', 'Disabled'),
    expired: t('已过期', 'Expired'),
    error: t('连接异常', 'Error'),
    unverified: t('未验证', 'Unverified'),
  };
  return (
    <StatusBadge
      label={labels[account.status] || labels.unverified}
      tone={
        account.status === 'verified'
          ? 'success'
          : account.status === 'error'
            ? 'danger'
            : account.status === 'expired'
              ? 'warning'
              : 'neutral'
      }
    />
  );
}
export function External({ url, name = 'GitHub' }: { url: unknown; name?: string }) {
  const href = githubLink(url);
  return href ? (
    <a className="gh-link" href={href} rel="noreferrer noopener" target="_blank">
      {name}
      <ArrowUpRight size={14} />
    </a>
  ) : null;
}
export function NoRows() {
  const t = useText();
  return <EmptyState title={t('没有匹配的记录', 'No matching records')} />;
}
export function ReadPanel({
  read,
  children,
  retry,
}: {
  read: { error?: string; loading: boolean; unsupported?: boolean; value?: Result };
  children: ReactNode;
  retry: () => void;
}) {
  const t = useText();
  if (read.loading) return <Skeleton rows={3} />;
  if (read.error) return <ErrorBanner message={read.error} onRetry={retry} />;
  if (read.unsupported)
    return <EmptyState title={t('当前服务未提供此操作', 'This operation is unavailable on this server')} />;
  const meta = read.value?.meta;
  return (
    <>
      {children}
      {meta && (
        <div className="gh-meta">
          <span>HTTP {meta.status}</span>
          {meta.rate_limit_remaining != null && (
            <span>
              {t('剩余请求', 'Rate limit remaining')} {meta.rate_limit_remaining}
            </span>
          )}
          {meta.trace_id && <code title={meta.trace_id}>Trace {meta.trace_id.slice(0, 12)}</code>}
        </div>
      )}
    </>
  );
}
