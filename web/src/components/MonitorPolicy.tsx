import { useEffect, useState } from 'react';
import { Settings2 } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { ApiError, request } from '../lib/api';
import type { HostDto } from '../types';
import { Button, ConfirmModal, ErrorBanner, Modal, Skeleton } from '../ui';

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
  const [open, setOpen] = useState(false);
  const [busy, wait] = useState(false);
  const [error, fail] = useState('');
  const [policy, setPolicy] = useState<Policy>();
  const [pendingMuteSave, setPendingMuteSave] = useState<Partial<Settings> | null>(null);
  const zh = useI18n().locale === 'zh';
  const t = (a: string, b: string) => (zh ? a : b);
  const title = t('采集与告警', 'Collection & alerts');
  const path = '/hosts/' + encodeURIComponent(host.id) + '/metrics/policy';
  useEffect(() => {
    if (!open) return;
    const c = new AbortController();
    setPolicy(undefined);
    fail('');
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
    };
  }, [path, open]);
  const fields = [
    ['interval_secs', t('采集周期（秒）', 'Sample interval (s)'), 10, 300],
    ['duration', t('持续超限（秒）', 'Threshold duration (s)'), 0, 86400],
    ['cpu', 'CPU (%)', 1, 100],
    ['ram', t('内存 (%)', 'RAM (%)'), 1, 100],
    ['disk', t('磁盘 (%)', 'Disk (%)'), 1, 100],
  ] as const;
  async function commitSave(settings: Partial<Settings>) {
    wait(true);
    fail('');
    try {
      await request<Policy>(path, {
        method: 'PUT',
        body: JSON.stringify(settings),
        signal: AbortSignal.timeout(12000),
      });
      setPendingMuteSave(null);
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
      settings.mute_until = Math.floor(Date.now() / 1000) + Number(mute);
      setPendingMuteSave(settings);
      return;
    }
    await commitSave(settings);
  }
  const muted = policy && policy.effective.mute_until > Date.now() / 1000;
  return (
    <>
      <Button size="sm" variant="secondary" icon={<Settings2 size={14} />} onClick={() => setOpen(true)}>
        {title}
      </Button>
      <Modal
        open={open}
        busy={busy}
        title={`${title} · ${host.name} (${host.hostname})`}
        onClose={() => setOpen(false)}
      >
        <div className="mon-policy-body">
          {error && <ErrorBanner message={error} onDismiss={() => fail('')} />}
          {!policy && !error && <Skeleton rows={3} label={t('正在读取采集设置…', 'Loading settings…')} />}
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
              <footer className="mon-policy-footer">
                <Button variant="secondary" disabled={busy} onClick={() => setOpen(false)}>
                  {t('取消', 'Cancel')}
                </Button>
                <Button type="submit" variant="primary" loading={busy}>
                  {t('保存设置', 'Save settings')}
                </Button>
              </footer>
            </form>
          )}
        </div>
      </Modal>
      <ConfirmModal
        open={Boolean(pendingMuteSave)}
        busy={busy}
        title={t(`暂停主机「${host.name}」告警`, `Pause alerts for "${host.name}"`)}
        impacts={[
          t(`主机 ${host.name} 在静默窗口内不会触发告警通知与主动维护巡检`, `Host ${host.name} will suppress alert notifications during the mute window`),
          t('静默到期后自动恢复告警，也可随时在采集设置中提前解除', 'Alerts automatically resume after expiry or when unmuted'),
        ]}
        confirmLabel={t('确认静默并保存', 'Mute & save')}
        onCancel={() => {
          if (!busy) setPendingMuteSave(null);
        }}
        onConfirm={() => {
          if (pendingMuteSave) void commitSave(pendingMuteSave);
        }}
      />
    </>
  );
}
