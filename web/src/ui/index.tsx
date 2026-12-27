import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
} from 'react';
import {
  AlertCircle,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Inbox,
  Info,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useI18n } from '../lib/i18n';

/* ==========================================================================
   1. Button (loading / disabled / semantic variants)
   ========================================================================== */

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'danger-solid';
export type ButtonSize = 'sm' | 'md' | 'lg';

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  icon?: ReactNode;
}

export function Button({
  variant = 'secondary',
  size = 'md',
  loading = false,
  disabled,
  icon,
  children,
  className = '',
  type = 'button',
  ...rest
}: ButtonProps) {
  const cls = [
    'ui-btn',
    variant !== 'secondary' ? `ui-btn--${variant}` : '',
    size !== 'md' ? `ui-btn--${size}` : '',
    className,
  ]
    .filter(Boolean)
    .join(' ');
  return (
    <button
      type={type}
      className={cls}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <Loader2 size={size === 'sm' ? 13 : 15} className="ui-spin" aria-hidden="true" /> : icon}
      {children}
    </button>
  );
}

/* ==========================================================================
   2. Input / Select / FormField
   ========================================================================== */

export interface FormFieldProps {
  label: ReactNode;
  htmlFor?: string;
  required?: boolean;
  hint?: ReactNode;
  error?: ReactNode;
  children: ReactNode;
  className?: string;
}

export function FormField({
  label,
  htmlFor,
  required,
  hint,
  error,
  children,
  className = '',
}: FormFieldProps) {
  return (
    <div className={`ui-field ${className}`.trim()}>
      <label className="ui-field-label" htmlFor={htmlFor}>
        <span>{label}</span>
        {required && (
          <span className="ui-field-req" aria-hidden="true">
            *
          </span>
        )}
      </label>
      {children}
      {error ? (
        <span className="ui-field-error" role="alert">
          {error}
        </span>
      ) : hint ? (
        <span className="ui-field-hint">{hint}</span>
      ) : null}
    </div>
  );
}

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  inputSize?: 'sm' | 'md';
  invalid?: boolean;
  ref?: React.Ref<HTMLInputElement>;
}

export function Input({ inputSize = 'md', invalid, className = '', ref, ...rest }: InputProps) {
  const cls = ['ui-input', inputSize === 'sm' ? 'ui-input--sm' : '', className].filter(Boolean).join(' ');
  return <input ref={ref} className={cls} aria-invalid={invalid || undefined} {...rest} />;
}

export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  selectSize?: 'sm' | 'md';
  invalid?: boolean;
}

export function Select({ selectSize = 'md', invalid, className = '', children, ...rest }: SelectProps) {
  const cls = ['ui-select', selectSize === 'sm' ? 'ui-select--sm' : '', className].filter(Boolean).join(' ');
  return (
    <select className={cls} aria-invalid={invalid || undefined} {...rest}>
      {children}
    </select>
  );
}

/* ==========================================================================
   3. StatusBadge
   ========================================================================== */

export type BadgeTone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

export function statusTone(raw?: string | null): BadgeTone {
  const k = (raw || '').toLowerCase();
  if (['active', 'online', 'ok', 'success', 'synced', 'verified', 'connected', 'fresh', 'resolved', 'approved', 'confirmed', 'running'].includes(k)) {
    return 'success';
  }
  if (['pending', 'pending_approval', 'queued', 'stale', 'unverified', 'mixed', 'paused', 'restarting', 'suggested', 'warning', 'degraded'].includes(k)) {
    return 'warning';
  }
  if (['failed', 'error', 'revoked', 'rejected', 'expired', 'offline', 'permission_denied', 'socket_missing', 'daemon_unreachable', 'not_installed', 'ssh_unreachable', 'collection_failed', 'timeout', 'open', 'danger', 'high'].includes(k)) {
    return 'danger';
  }
  if (['info', 'direct', 'turbo', 'shared'].includes(k)) {
    return 'info';
  }
  return 'neutral';
}

export function StatusBadge({
  tone,
  status,
  label,
  dot = true,
  className = '',
}: {
  tone?: BadgeTone;
  status?: string | null;
  label?: ReactNode;
  dot?: boolean;
  className?: string;
}) {
  const resolved = tone ?? statusTone(status);
  return (
    <span className={`ui-badge ui-badge--${resolved} ${className}`.trim()} data-status={status || resolved}>
      {dot && <span className="ui-badge-dot" aria-hidden="true" />}
      {label ?? status ?? resolved}
    </span>
  );
}

/* ==========================================================================
   4. EmptyState
   ========================================================================== */

export function EmptyState({
  icon,
  title,
  description,
  actions,
  className = '',
}: {
  icon?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div className={`ui-empty ${className}`.trim()} role="status">
      <div className="ui-empty-icon" aria-hidden="true">
        {icon ?? <Inbox size={22} />}
      </div>
      <h3 className="ui-empty-title">{title}</h3>
      {description && <p className="ui-empty-desc">{description}</p>}
      {actions && <div className="ui-empty-actions">{actions}</div>}
    </div>
  );
}

/* ==========================================================================
   5. ErrorBanner & PermissionBanner
   ========================================================================== */

export function ErrorBanner({
  title,
  message,
  tone = 'danger',
  onRetry,
  retryLabel,
  onDismiss,
  className = '',
}: {
  title?: ReactNode;
  message: ReactNode;
  tone?: 'danger' | 'warning' | 'info' | 'success';
  onRetry?: () => void;
  retryLabel?: string;
  onDismiss?: () => void;
  className?: string;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const Icon =
    tone === 'warning'
      ? AlertTriangle
      : tone === 'info'
        ? Info
        : tone === 'success'
          ? CheckCircle2
          : AlertCircle;
  return (
    <div
      className={`ui-banner ${tone !== 'danger' ? `ui-banner--${tone}` : ''} ${className}`.trim()}
      role={tone === 'danger' || tone === 'warning' ? 'alert' : 'status'}
    >
      <span className="ui-banner-icon" aria-hidden="true">
        <Icon size={17} />
      </span>
      <div className="ui-banner-body">
        {title && <span className="ui-banner-title">{title}</span>}
        <div className="ui-banner-text">{message}</div>
      </div>
      {(onRetry || onDismiss) && (
        <div className="ui-banner-actions">
          {onRetry && (
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} onClick={onRetry}>
              {retryLabel ?? (zh ? '重试' : 'Retry')}
            </Button>
          )}
          {onDismiss && (
            <Button
              size="sm"
              variant="ghost"
              onClick={onDismiss}
              aria-label={zh ? '关闭提示' : 'Dismiss'}
              icon={<X size={14} />}
            />
          )}
        </div>
      )}
    </div>
  );
}

export function PermissionBanner({
  missingScope,
  message,
  onRetry,
}: {
  missingScope?: string;
  message?: ReactNode;
  onRetry?: () => void;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  return (
    <div className="ui-banner ui-banner--warning" role="alert">
      <span className="ui-banner-icon" aria-hidden="true">
        <ShieldAlert size={17} />
      </span>
      <div className="ui-banner-body">
        <span className="ui-banner-title">{zh ? '权限不足' : 'Permission denied'}</span>
        <div className="ui-banner-text">
          {message ??
            (missingScope
              ? zh
                ? `当前账号或密钥缺少所需权限：${missingScope}`
                : `Missing required permission: ${missingScope}`
              : zh
                ? '当前身份无权执行此操作或访问该资源，请联系管理员授予相应权限。'
                : 'Your current account or key is not authorized for this resource.')}
        </div>
      </div>
      {onRetry && (
        <div className="ui-banner-actions">
          <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} onClick={onRetry}>
            {zh ? '刷新状态' : 'Refresh'}
          </Button>
        </div>
      )}
    </div>
  );
}

/* ==========================================================================
   6. Skeleton & TaskProgress
   ========================================================================== */

export function Skeleton({ rows = 3, label }: { rows?: number; label?: string }) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  return (
    <div
      className="ui-skeleton-stack"
      role="status"
      aria-busy="true"
      aria-label={label ?? (zh ? '正在加载…' : 'Loading…')}
    >
      {Array.from({ length: rows }).map((_, i) => (
        <div className="ui-skeleton-card" key={i}>
          <div className="ui-skeleton-bar ui-skeleton-bar--lg" style={{ width: `${38 + ((i * 17) % 30)}%` }} />
          <div className="ui-skeleton-bar" style={{ width: `${70 + ((i * 11) % 24)}%` }} />
          <div className="ui-skeleton-bar" style={{ width: `${45 + ((i * 13) % 35)}%` }} />
        </div>
      ))}
    </div>
  );
}

export function TaskProgress({
  label,
  status = 'running',
  percent,
  detail,
}: {
  label: ReactNode;
  status?: 'queued' | 'running' | 'success' | 'failed';
  percent?: number;
  detail?: ReactNode;
}) {
  const indeterminate = status === 'running' && percent == null;
  const fillClass = [
    'ui-progress-fill',
    indeterminate ? 'ui-progress-fill--indeterminate' : '',
    status === 'failed' ? 'ui-progress-fill--danger' : '',
    status === 'success' ? 'ui-progress-fill--success' : '',
  ]
    .filter(Boolean)
    .join(' ');
  const width =
    percent != null
      ? `${Math.max(0, Math.min(100, percent))}%`
      : status === 'success' || status === 'failed'
        ? '100%'
        : status === 'queued'
          ? '12%'
          : undefined;
  return (
    <div className="ui-progress" role="status" aria-live="polite">
      <div className="ui-progress-head">
        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
          {status === 'running' && <Loader2 size={13} className="ui-spin" aria-hidden="true" />}
          <strong>{label}</strong>
        </span>
        <StatusBadge status={status} />
      </div>
      <div
        className="ui-progress-track"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent}
      >
        <div className={fillClass} style={width ? { width } : undefined} />
      </div>
      {detail && <small className="ui-field-hint">{detail}</small>}
    </div>
  );
}

/* ==========================================================================
   7. Modal, ConfirmModal (with explicit impact scope) & Drawer
   ========================================================================== */

const DIALOG_FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not(:disabled)',
  'input:not(:disabled):not([type="hidden"])',
  'select:not(:disabled)',
  'textarea:not(:disabled)',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

const DIALOG_FORM_CONTROL_SELECTOR =
  'input:not(:disabled):not([type="hidden"]), textarea:not(:disabled), select:not(:disabled)';

function isUsableFocusable(el: HTMLElement): boolean {
  if (el.hasAttribute('disabled') || el.matches(':disabled')) return false;
  if (el.getAttribute('aria-hidden') === 'true' || el.closest('[hidden], [inert]')) return false;
  if (el.tabIndex < 0) return false;
  const style = window.getComputedStyle(el);
  if (style.display === 'none' || style.visibility === 'hidden') return false;
  return el.getClientRects().length > 0;
}

function getDialogFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(DIALOG_FOCUSABLE_SELECTOR)).filter(
    isUsableFocusable,
  );
}

function pickDialogInitialFocusTarget(container: HTMLElement): HTMLElement | null {
  const autoTarget = Array.from(container.querySelectorAll<HTMLElement>('[data-autofocus]')).find(
    isUsableFocusable,
  );
  if (autoTarget) return autoTarget;

  const body = container.querySelector<HTMLElement>('.ui-modal-body');
  if (body) {
    const bodyInput = Array.from(
      body.querySelectorAll<HTMLElement>(DIALOG_FORM_CONTROL_SELECTOR),
    ).find(isUsableFocusable);
    if (bodyInput) return bodyInput;
  }

  const contentSections = [
    body,
    container.querySelector<HTMLElement>('.ui-modal-foot'),
  ].filter((section): section is HTMLElement => Boolean(section));
  for (const section of contentSections) {
    const target = getDialogFocusableElements(section)[0];
    if (target) return target;
  }

  return getDialogFocusableElements(container)[0] ?? container;
}

function isTopMostDialog(container: HTMLElement | null): boolean {
  if (!container) return false;
  const dialogs = document.querySelectorAll('[role="dialog"][aria-modal="true"]');
  return dialogs.length === 0 || dialogs[dialogs.length - 1] === container;
}

function useDialogFocus<T extends HTMLElement>({
  open,
  busy,
  onClose,
}: {
  open: boolean;
  busy: boolean;
  onClose: () => void;
}) {
  const containerRef = useRef<T>(null);
  const onCloseRef = useRef(onClose);
  const busyRef = useRef(busy);
  onCloseRef.current = onClose;
  busyRef.current = busy;

  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    const focusTimer = window.setTimeout(() => {
      const container = containerRef.current;
      if (!container || !isTopMostDialog(container)) return;
      const autoTarget = Array.from(
        container.querySelectorAll<HTMLElement>('[data-autofocus]'),
      ).find(isUsableFocusable);
      if (autoTarget) {
        if (document.activeElement !== autoTarget) autoTarget.focus();
        return;
      }
      const active = document.activeElement as HTMLElement | null;
      const body = container.querySelector<HTMLElement>('.ui-modal-body');
      const foot = container.querySelector<HTMLElement>('.ui-modal-foot');
      if (
        active &&
        active !== container &&
        ((body && body.contains(active)) || (foot && foot.contains(active)))
      ) {
        return;
      }
      pickDialogInitialFocusTarget(container)?.focus();
    }, 10);

    const onKey = (e: KeyboardEvent) => {
      const container = containerRef.current;
      if (!container || !isTopMostDialog(container)) return;
      if (e.key === 'Escape' && !busyRef.current) {
        e.stopPropagation();
        onCloseRef.current();
        return;
      }
      if (e.key === 'Tab') {
        const focusables = getDialogFocusableElements(container);
        if (focusables.length === 0) {
          e.preventDefault();
          container.focus();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement as HTMLElement | null;
        if (e.shiftKey) {
          if (!active || active === first || !container.contains(active)) {
            e.preventDefault();
            last.focus();
          }
        } else if (!active || active === last || !container.contains(active)) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener('keydown', onKey);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener('keydown', onKey);
      if (prev && prev.isConnected) prev.focus();
    };
  }, [open]);

  return containerRef;
}

export function Modal({
  open,
  title,
  onClose,
  busy = false,
  size = 'md',
  footer,
  children,
}: {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  busy?: boolean;
  size?: 'md' | 'lg';
  footer?: ReactNode;
  children: ReactNode;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const titleId = useId();
  const boxRef = useDialogFocus<HTMLDivElement>({ open, busy, onClose });

  if (!open) return null;
  return (
    <div
      className="ui-overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div
        ref={boxRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className={`ui-modal ${size === 'lg' ? 'ui-modal--lg' : ''}`.trim()}
      >
        <div className="ui-modal-head">
          <h2 id={titleId} className="ui-modal-title">
            {title}
          </h2>
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            onClick={onClose}
            aria-label={zh ? '关闭弹窗' : 'Close dialog'}
            icon={<X size={16} />}
          />
        </div>
        <div className="ui-modal-body">{children}</div>
        {footer && <div className="ui-modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

export function ConfirmModal({
  open,
  title,
  description,
  impacts,
  confirmLabel,
  cancelLabel,
  danger = true,
  busy = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: ReactNode;
  description?: ReactNode;
  impacts: string[];
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  return (
    <Modal
      open={open}
      title={
        <>
          {danger && <AlertTriangle size={18} style={{ color: 'var(--color-danger)' }} aria-hidden="true" />}
          {title}
        </>
      }
      onClose={onCancel}
      busy={busy}
      footer={
        <>
          <Button variant="secondary" disabled={busy} onClick={onCancel}>
            {cancelLabel ?? (zh ? '取消' : 'Cancel')}
          </Button>
          <Button
            variant={danger ? 'danger-solid' : 'primary'}
            loading={busy}
            onClick={() => void onConfirm()}
          >
            {confirmLabel ?? (danger ? (zh ? '确认执行' : 'Confirm action') : zh ? '确定' : 'Confirm')}
          </Button>
        </>
      }
    >
      {description && <p style={{ margin: 0 }}>{description}</p>}
      {impacts.length > 0 && (
        <div className="ui-impact-box">
          <strong>{zh ? '影响范围' : 'Impact scope'}</strong>
          <ul>
            {impacts.map((line, idx) => (
              <li key={idx}>{line}</li>
            ))}
          </ul>
        </div>
      )}
    </Modal>
  );
}

export function Drawer({
  open,
  title,
  onClose,
  busy = false,
  footer,
  children,
}: {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  busy?: boolean;
  footer?: ReactNode;
  children: ReactNode;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const titleId = useId();
  const drawerRef = useDialogFocus<HTMLElement>({ open, busy, onClose });

  if (!open) return null;
  return (
    <div
      className="ui-drawer-overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <aside
        ref={drawerRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="ui-drawer"
      >
        <div className="ui-modal-head">
          <h2 id={titleId} className="ui-modal-title">
            {title}
          </h2>
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            onClick={onClose}
            aria-label={zh ? '关闭抽屉' : 'Close drawer'}
            icon={<X size={16} />}
          />
        </div>
        <div className="ui-modal-body" style={{ flex: 1 }}>
          {children}
        </div>
        {footer && <div className="ui-modal-foot">{footer}</div>}
      </aside>
    </div>
  );
}

/* ==========================================================================
   8. Table (sortable + selectable + paginated + loading/empty/error)
   ========================================================================== */

export interface TableColumn<T> {
  key: string;
  header: ReactNode;
  sortable?: boolean;
  render: (row: T) => ReactNode;
  align?: 'left' | 'right';
}

export function Table<T>({
  rows,
  rowKey,
  columns,
  loading,
  error,
  onRetry,
  empty,
  sortKey,
  sortDir,
  onSort,
  selectedIds,
  onToggleRow,
  onToggleAll,
}: {
  rows: T[];
  rowKey: (row: T) => string;
  columns: TableColumn<T>[];
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  empty?: ReactNode;
  sortKey?: string;
  sortDir?: 'asc' | 'desc';
  onSort?: (key: string) => void;
  selectedIds?: Set<string>;
  onToggleRow?: (id: string) => void;
  onToggleAll?: (checked: boolean) => void;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  if (error) return <ErrorBanner message={error} onRetry={onRetry} />;
  if (loading && !rows.length) return <Skeleton rows={3} />;
  if (!rows.length) {
    return (
      <>
        {empty ?? (
          <EmptyState
            title={zh ? '暂无数据' : 'No records found'}
            description={zh ? '调整筛选条件或新建条目后查看。' : 'Adjust filters or create a new item.'}
          />
        )}
      </>
    );
  }
  const selectable = Boolean(selectedIds && onToggleRow);
  const allChecked = selectable && rows.length > 0 && rows.every((r) => selectedIds!.has(rowKey(r)));
  return (
    <div className="ui-table-wrap">
      <table className="ui-table">
        <thead>
          <tr>
            {selectable && (
              <th style={{ width: 36 }}>
                <input
                  type="checkbox"
                  aria-label={zh ? '全选当前页' : 'Select all rows on this page'}
                  checked={allChecked}
                  onChange={(e) => onToggleAll?.(e.target.checked)}
                />
              </th>
            )}
            {columns.map((col) => {
              const active = sortKey === col.key;
              return (
                <th
                  key={col.key}
                  style={{ textAlign: col.align ?? 'left' }}
                  aria-sort={active ? (sortDir === 'asc' ? 'ascending' : 'descending') : undefined}
                >
                  {col.sortable && onSort ? (
                    <button type="button" className="ui-table-sort" onClick={() => onSort(col.key)}>
                      <span>{col.header}</span>
                      {active ? (
                        sortDir === 'asc' ? (
                          <ArrowUp size={13} aria-hidden="true" />
                        ) : (
                          <ArrowDown size={13} aria-hidden="true" />
                        )
                      ) : (
                        <ArrowUpDown size={13} aria-hidden="true" />
                      )}
                    </button>
                  ) : (
                    col.header
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const id = rowKey(row);
            return (
              <tr key={id}>
                {selectable && (
                  <td>
                    <input
                      type="checkbox"
                      aria-label={zh ? `选择 ${id}` : `Select ${id}`}
                      checked={selectedIds!.has(id)}
                      onChange={() => onToggleRow!(id)}
                    />
                  </td>
                )}
                {columns.map((col) => (
                  <td key={col.key} style={{ textAlign: col.align ?? 'left' }}>
                    {col.render(row)}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/* ==========================================================================
   9. ListToolbar, Pagination, SearchBox & PageHeader
   ========================================================================== */

export function SearchInput({
  value,
  onChange,
  placeholder,
  ariaLabel,
  inputRef,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  ariaLabel?: string;
  inputRef?: React.RefObject<HTMLInputElement | null>;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  return (
    <div className="ui-search-wrap">
      <Search size={15} className="ui-search-icon" aria-hidden="true" />
      <Input
        ref={inputRef}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel ?? placeholder}
      />
      {value && (
        <button
          type="button"
          className="ui-search-clear"
          aria-label={zh ? '清除搜索' : 'Clear search'}
          onClick={() => onChange('')}
        >
          <X size={14} />
        </button>
      )}
    </div>
  );
}

export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (next: number) => void;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  if (total <= pageSize) return null;
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * pageSize + 1;
  const end = Math.min(total, safePage * pageSize);
  return (
    <nav className="ui-pagination" aria-label={zh ? '分页导航' : 'Pagination'}>
      <span>
        {zh ? `第 ${start}–${end} 项，共 ${total} 项` : `Showing ${start}–${end} of ${total}`}
      </span>
      <div className="ui-pagination-controls">
        <Button
          size="sm"
          disabled={safePage <= 1}
          onClick={() => onPageChange(safePage - 1)}
          icon={<ChevronLeft size={14} />}
          aria-label={zh ? '上一页' : 'Previous page'}
        >
          {zh ? '上一页' : 'Prev'}
        </Button>
        <span>
          {safePage} / {totalPages}
        </span>
        <Button
          size="sm"
          disabled={safePage >= totalPages}
          onClick={() => onPageChange(safePage + 1)}
          aria-label={zh ? '下一页' : 'Next page'}
        >
          {zh ? '下一页' : 'Next'}
          <ChevronRight size={14} />
        </Button>
      </div>
    </nav>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="ui-page-head">
      <div>
        <h2>{title}</h2>
        {subtitle && <p>{subtitle}</p>}
      </div>
      {actions && <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>{actions}</div>}
    </div>
  );
}

/* ==========================================================================
   10. Toast System (Provider + Hook + Host)
   ========================================================================== */

export type ToastTone = 'info' | 'success' | 'warning' | 'danger';
interface ToastItem {
  id: number;
  message: string;
  tone: ToastTone;
}

interface ToastContextValue {
  push: (message: string, tone?: ToastTone) => void;
  dismiss: (id: number) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const [items, setItems] = useState<ToastItem[]>([]);
  const seq = useRef(0);

  const dismiss = useCallback((id: number) => {
    setItems((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const push = useCallback(
    (message: string, tone: ToastTone = 'info') => {
      const id = ++seq.current;
      // Refresh the timeout on a repeated message without covering more of the page.
      // Each timer dismisses only its own id, even when the same message is pushed again.
      setItems((prev) => [
        ...prev.filter((item) => item.message !== message || item.tone !== tone).slice(-3),
        { id, message, tone },
      ]);
      window.setTimeout(() => dismiss(id), 4000);
    },
    [dismiss],
  );

  const value = useMemo(() => ({ push, dismiss }), [push, dismiss]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      {items.length > 0 && (
        <div className="ui-toast-host" role="region" aria-label={zh ? '通知消息' : 'Notifications'}>
          {items.map((item) => {
            const Icon =
              item.tone === 'success'
                ? CheckCircle2
                : item.tone === 'warning'
                  ? AlertTriangle
                  : item.tone === 'danger'
                    ? AlertCircle
                    : Info;
            const iconColor =
              item.tone === 'success'
                ? 'var(--color-success)'
                : item.tone === 'warning'
                  ? 'var(--color-warning)'
                  : item.tone === 'danger'
                    ? 'var(--color-danger)'
                    : 'var(--color-info)';
            return (
              <div
                key={item.id}
                role={item.tone === 'danger' ? 'alert' : 'status'}
                aria-live="polite"
                className={`ui-toast ui-toast--${item.tone}`}
              >
                <Icon size={16} style={{ color: iconColor, flexShrink: 0, marginTop: 1 }} aria-hidden="true" />
                <span style={{ flex: 1, overflowWrap: 'anywhere' }}>{item.message}</span>
                <button
                  type="button"
                  onClick={() => dismiss(item.id)}
                  aria-label={zh ? '关闭通知' : 'Dismiss notification'}
                  style={{
                    background: 'none',
                    border: 'none',
                    color: 'var(--text-muted)',
                    cursor: 'pointer',
                    padding: 2,
                  }}
                >
                  <X size={14} />
                </button>
              </div>
            );
          })}
        </div>
      )}
    </ToastContext.Provider>
  );
}

export function useToast() {
  const ctx = useContext(ToastContext);
  return useMemo(
    () =>
      ctx ?? {
        push: () => {},
        dismiss: () => {},
      },
    [ctx],
  );
}

/* ==========================================================================
   11. Dirty State Guard Hook (beforeunload + in-app leave check)
   ========================================================================== */

export function useDirtyGuard(dirty: boolean) {
  useEffect(() => {
    if (!dirty) return;
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [dirty]);
}

export function DirtyBadge({ dirty }: { dirty: boolean }) {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  if (!dirty) return null;
  return <span className="ui-dirty-pill">{zh ? '有未保存更改' : 'Unsaved changes'}</span>;
}
