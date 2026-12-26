import { useEffect, useRef, useState } from 'react';
import { Button, Input } from '../ui';
import { probe, type Mode, type Probe, type Translate } from './clientTemplates';

// Remount on key/format changes. Pasted credentials are never sent to a configured
// remote origin or saved in the draft. The underlying probe omits session cookies.
export function ClientConnectionTest({ mode, origin, clientId, issued, t }: {
  mode: Mode;
  origin: string;
  clientId: string;
  issued?: string;
  t: Translate;
}) {
  const [secret, setSecret] = useState('');
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<Probe>();
  const current = useRef<AbortController | null>(null);
  function clear() {
    current.current?.abort();
    current.current = null;
    setBusy(false);
    setReport(undefined);
    setSecret('');
  }
  useEffect(() => {
    const hide = () => { if (document.hidden) clear(); };
    document.addEventListener('visibilitychange', hide);
    return () => {
      document.removeEventListener('visibilitychange', hide);
      current.current?.abort();
      current.current = null;
    };
  }, []);
  useEffect(() => {
    if (!secret) return;
    const timeout = window.setTimeout(clear, 120000);
    return () => window.clearTimeout(timeout);
  }, [secret]);

  async function run() {
    if (current.current) return;
    const controller = new AbortController();
    current.current = controller;
    const timeout = window.setTimeout(() => controller.abort(), 12000);
    setReport(undefined);
    setBusy(true);
    try {
      const result = await probe(mode, origin, issued || secret.trim(), clientId, controller.signal, t);
      if (current.current === controller) setReport(result);
    } catch {
      if (current.current === controller)
        setReport({ ok: false, message: t('请检查 server.public_url 配置', 'Check server.public_url'), elapsed: 0 });
    } finally {
      window.clearTimeout(timeout);
      if (current.current === controller) {
        current.current = null;
        setBusy(false);
      }
    }
  }

  return (
    <>
      {!issued && (
        <Input
          type="password"
          autoComplete="off"
          aria-label={t('测试密钥', 'Test key')}
          placeholder={t('粘贴密钥或留空测试匿名访问', 'Key or blank for anonymous test')}
          disabled={busy}
          value={secret}
          onChange={(e) => { setSecret(e.target.value); setReport(undefined); }}
        />
      )}
      <div className="ui-inline">
        <Button size="sm" variant="secondary" loading={busy} onClick={() => void run()}>
          {t('测试连接', 'Test connection')}
        </Button>
        {secret && <Button size="sm" variant="ghost" onClick={clear}>{t('清除密钥', 'Clear key')}</Button>}
      </div>
      {report && <small role="status" data-ok={report.ok}>{report.message} · {report.elapsed} ms</small>}
    </>
  );
}
