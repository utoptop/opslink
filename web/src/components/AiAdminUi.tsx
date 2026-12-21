import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { ChevronLeft, Loader2, RotateCw, X } from 'lucide-react';
import { ApiError } from '../lib/api';
import { useI18n } from '../lib/i18n';

export type Toast = (message: string) => void;
export const useZh = () => useI18n().locale === 'zh';
export const value = (fields: FormData, key: string) => String(fields.get(key) ?? '').trim();
export const count = (n?: number | null) => (n == null ? '—' : n.toLocaleString());
export const money = (n?: number | null, currency = 'USD') =>
  n == null ? '—' : (currency === 'CNY' ? '¥' : '$') + Number(n.toFixed(6));
function message(error: unknown, zh: boolean) {
  return error instanceof ApiError
    ? error.message
    : zh
      ? '请求未完成，请检查连接后重试。'
      : 'Request failed. Check your connection and retry.';
}

// Panels fetch only when opened. A failed subsidiary request should not block the providers list.
export function Data<T>({
  load,
  children,
}: {
  load: () => Promise<T>;
  children: (data: T, reload: () => void) => ReactNode;
}) {
  const [data, setData] = useState<T>();
  const [revision, refresh] = useState(0);
  const [error, setError] = useState('');
  const zh = useZh();
  const reload = () => refresh((n) => n + 1);
  useEffect(() => {
    let current = true;
    setError('');
    load()
      .then((v) => {
        if (current) setData(v);
      })
      .catch((e) => {
        if (current) setError(message(e, zh));
      });
    return () => {
      current = false;
    };
  }, [load, revision, zh]);
  if (error)
    return (
      <div className="ac-notice" role="alert">
        {error}
        <button onClick={reload}>
          <RotateCw />
          {zh ? '重试' : 'Retry'}
        </button>
      </div>
    );
  if (data === undefined)
    return (
      <div className="ac-blank" role="status">
        <Loader2 className="animate-spin" />
        {zh ? '加载中' : 'Loading'}
      </div>
    );
  return children(data, reload);
}

export function Modal({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
}) {
  const zh = useZh();
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const node = ref.current!;
    node.showModal();
    return () => node.close();
  }, []);
  return (
    <dialog
      className="ac-dialog"
      ref={ref}
      aria-label={title}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <header className="ac-heading">
        <h2>{title}</h2>
        <button type="button" onClick={close} aria-label={zh ? '关闭' : 'Close'}>
          <X />
        </button>
      </header>
      <div className="ac-body">{children}</div>
    </dialog>
  );
}

export function Back({ title, onBack }: { title: string; onBack: () => void }) {
  const zh = useZh();
  return (
    <div className="ac-heading">
      <button type="button" onClick={onBack}>
        <ChevronLeft />
        {zh ? '返回' : 'Back'}
      </button>
      <h2>{title}</h2>
    </div>
  );
}

export function Editor({
  save,
  children,
  submit,
  disabled,
  footer,
}: {
  save: (data: FormData) => Promise<unknown>;
  children: ReactNode;
  submit?: string;
  disabled?: boolean;
  footer?: ReactNode;
}) {
  const zh = useZh();
  const [busy, pending] = useState(false);
  const [error, report] = useState('');
  async function run(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (disabled || busy) return;
    const data = new FormData(e.currentTarget);
    pending(true);
    report('');
    try {
      await save(data);
    } catch (err) {
      report(err instanceof Error && err.name === 'Error' ? err.message : message(err, zh));
    } finally {
      pending(false);
    }
  }
  return (
    <form onSubmit={run} autoComplete="off">
      <fieldset disabled={busy}>{children}</fieldset>
      {error && <p role="alert">{error}</p>}
      <footer>
        {footer}
        <button type="submit" className="ac-primary" disabled={busy || disabled}>
          {busy && <Loader2 className="animate-spin" />}
          {submit || (zh ? '保存' : 'Save')}
        </button>
      </footer>
    </form>
  );
}

export function Action({
  run,
  children,
  label,
  danger,
  disabled,
}: {
  run: () => Promise<unknown>;
  children: ReactNode;
  label?: string;
  danger?: boolean;
  disabled?: boolean;
}) {
  const zh = useZh();
  const [busy, pending] = useState(false);
  const [error, report] = useState('');
  return (
    <>
      <button
        type="button"
        title={label}
        aria-label={label}
        className={danger ? 'ac-danger' : ''}
        disabled={busy || disabled}
        onClick={async () => {
          report('');
          pending(true);
          try {
            await run();
          } catch (err) {
            report(message(err, zh));
          } finally {
            pending(false);
          }
        }}
      >
        {busy ? <Loader2 className="animate-spin" /> : children}
      </button>
      {error && <span role="alert">{error}</span>}
    </>
  );
}
