import { useEffect, useRef, useState } from 'react';
import { Settings2, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { ApiError, request } from '../lib/api';
import type { HostDto } from '../types';

type Settings = {
  interval_secs: number;
  cpu: number;
  ram: number;
  disk: number;
  duration: number;
  mute_until: number;
};
type Policy = {
  overrides: Partial<Settings>;
  effective: Settings;
  agent: boolean;
  agent_version: string | null;
};

export function MonitorPolicy({ host, saved }: { host: HostDto; saved: () => void }) {
  const dlg = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [busy, wait] = useState(false);
  const [error, fail] = useState('');
  const [policy, setPolicy] = useState<Policy>();
  const zh = useI18n().locale === 'zh';
  const t = (a: string, b: string) => (zh ? a : b);
  const title = t('采集与告警', 'Collection & alerts');
  const path = '/hosts/' + encodeURIComponent(host.id) + '/metrics/policy';
  useEffect(() => {
    if (!open) return;
    const c = new AbortController();
    setPolicy(undefined);
    fail('');
    const d = dlg.current!;
    d.showModal();
    request<Policy>(path, { signal: AbortSignal.any([c.signal, AbortSignal.timeout(8000)]) })
      .then((p) => {
        if (!c.signal.aborted) setPolicy(p);
      })
      .catch(() => {
        if (!c.signal.aborted)
          fail(t('无法读取采集设置，请重新打开。', 'Could not read settings. Reopen this dialog.'));
      });
    return () => {
      c.abort();
      d.close();
    };
  }, [path, open]);
  const fields = [
    ['interval_secs', t('采集周期（秒）', 'Sample interval (s)'), 10, 300],
    ['duration', t('持续超限（秒）', 'Threshold duration (s)'), 0, 86400],
    ['cpu', 'CPU (%)', 1, 100],
    ['ram', t('内存 (%)', 'RAM (%)'), 1, 100],
    ['disk', t('磁盘 (%)', 'Disk (%)'), 1, 100],
  ] as const;
  async function save(form: FormData) {
    if (!policy || busy) return;
    const settings: Partial<Settings> = {};
    for (const [name] of fields) {
      const val = form.get(name);
      if (val !== '' && val != null) settings[name] = Number(val);
    }
    const mute = form.get('mute');
    if (mute === 'keep') settings.mute_until = policy.overrides.mute_until;
    else if (mute === 'off') settings.mute_until = 0;
    else if (mute) {
      if (!confirm(t('确认暂停此主机的告警？', 'Pause alerts for this host?') + '\n' + host.name)) return;
      settings.mute_until = Math.floor(Date.now() / 1000) + Number(mute);
    }
    wait(true);
    fail('');
    try {
      await request<Policy>(path, {
        method: 'PUT',
        body: JSON.stringify(settings),
        signal: AbortSignal.timeout(12000),
      });
      setOpen(false);
      saved();
    } catch (e) {
      fail(
        e instanceof ApiError
          ? e.message
          : t('保存结果未知，请重新打开核实。', 'Save unconfirmed. Reopen to check.'),
      );
    } finally {
      wait(false);
    }
  }
  const muted = policy && policy.effective.mute_until > Date.now() / 1000;
  return (
    <>
      <button className="mon-btn" onClick={() => setOpen(true)}>
        <Settings2 />
        {title}
      </button>
      {open && (
        <dialog
          ref={dlg}
          className="mon-policy"
          aria-label={title}
          onCancel={(e) => {
            e.preventDefault();
            if (!busy) setOpen(false);
          }}
        >
          <header>
            <div>
              <h3>{title}</h3>
              <p>
                {host.name} · {host.hostname}
              </p>
            </div>
            <button
              type="button"
              className="mon-btn"
              aria-label={t('关闭', 'Close')}
              disabled={busy}
              onClick={() => setOpen(false)}
            >
              <X />
            </button>
          </header>
          {error && (
            <p className="mon-error" role="alert">
              {error}
            </p>
          )}
          {!error && !policy && <p role="status">{t('加载中…', 'Loading…')}</p>}
          {policy && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void save(new FormData(e.currentTarget));
              }}
            >
              <p>
                {t(
                  '留空继承全局设置。每项下方显示当前生效值。全局静默优先。',
                  'Leave fields blank to inherit global settings. Effective values are shown below. Global mute still applies.',
                )}
              </p>
              {policy.agent && (
                <p>
                  Agent {policy.agent_version || '—'} ·{' '}
                  {t(
                    '调整上报周期需 Agent 2.9 或更高版本。',
                    'Adjusting the interval requires Agent 2.9 or later.',
                  )}
                </p>
              )}
              <div className="mon-rules">
                {fields.map(([id, label, min, max]) => (
                  <label key={id}>
                    {label}
                    <input
                      type="number"
                      inputMode="numeric"
                      aria-label={label}
                      name={id}
                      min={min}
                      max={max}
                      step="1"
                      placeholder={min + ' – ' + max}
                      defaultValue={policy.overrides[id] ?? ''}
                    />
                    <small>
                      {t('当前', 'Current')} {policy.effective[id] ?? '—'}
                    </small>
                  </label>
                ))}
                <label>
                  {t('告警静默', 'Mute alerts')}
                  <select name="mute" defaultValue="keep" aria-label={t('告警静默', 'Mute alerts')}>
                    <option value="keep">{t('保持不变', 'Unchanged')}</option>
                    <option value="off">{t('解除主机静默', 'Unmute host')}</option>
                    <option value="900">15 min</option>
                    <option value="3600">1 h</option>
                    <option value="86400">24 h</option>
                    <option value="604800">7 d</option>
                  </select>
                  <small>
                    {muted
                      ? t('静默至 ', 'Until ') + new Date(policy.effective.mute_until * 1000).toLocaleString()
                      : t('未静默', 'Active')}
                  </small>
                </label>
              </div>
              <footer>
                <button type="button" className="mon-btn" disabled={busy} onClick={() => setOpen(false)}>
                  {t('取消', 'Cancel')}
                </button>
                <button className="mon-btn mon-accent" disabled={busy}>
                  {t('保存设置', 'Save settings')}
                </button>
              </footer>
            </form>
          )}
        </dialog>
      )}
    </>
  );
}
