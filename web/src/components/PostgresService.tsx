import { useEffect, useState, type FormEvent } from 'react';
import { Database, HardDrive, Play, Plus, RefreshCw, Square, ShieldCheck } from 'lucide-react';
import { request } from '../lib/api';
import type { HostDto } from '../types';
import { post, useText } from './projectModel';
import './postgresService.css';

type Props = { environmentId: string; hosts: HostDto[]; selected: string | null };
type Service = {
  id: string;
  name: string;
  host_id: string;
  database_name: string;
  username: string;
  status: string;
  fingerprint: string;
  report: string;
  updated: number;
  actor: string;
  job: number | null;
  last_backup: number | null;
};
type Action = 'start' | 'stop' | 'backup' | 'retry';
type Approval = { service: Service; action: Action };
const time = (value: number) => new Date(value * 1000).toLocaleString();

export default function PostgresService({ environmentId, hosts, selected }: Props) {
  const t = useText();
  const path = `/environments/${encodeURIComponent(environmentId)}/postgres`;
  const [services, setServices] = useState<Service[]>();
  const [creating, create] = useState(false);
  const [approval, approve] = useState<Approval>();
  const [hostId, choose] = useState(selected || hosts[0]?.id || '');
  const host = hosts.find((h) => h.id === hostId);
  const [name, rename] = useState('');
  const [confirm, sign] = useState('');
  const [busy, pending] = useState(false);
  const [error, fail] = useState('');
  const [tick, refresh] = useState(0);
  const actions = {
    start: t('启动', 'Start'),
    stop: t('停止', 'Stop'),
    backup: t('备份', 'Back up'),
    retry: t('重新部署', 'Redeploy'),
  };
  const explain = {
    stop: t('现有连接会中断，数据卷保留。', 'Active connections will close. The data volume is retained.'),
    start: t('启动现有容器并检查数据库可用性。', 'Start the existing container and check readiness.'),
    backup: t(
      '在目标主机写入当前数据库的逻辑备份，使用 pg_restore 检查归档目录。',
      'Write a logical backup to the target host and inspect the archive with pg_restore.',
    ),
    retry: t(
      '使用原配置再次创建容器。请先核实远端原有数据卷与密码文件。',
      'Recreate the container. Verify the existing data volume and password file on the target first.',
    ),
  };
  const states: Record<string, string> = {
    pending: t('执行中', 'Working'),
    healthy: t('可连接', 'Ready'),
    starting: t('启动中', 'Starting'),
    stopped: t('已停止', 'Stopped'),
    unknown: t('待检查', 'Unknown'),
    unhealthy: t('异常', 'Unhealthy'),
    missing: t('容器缺失', 'Missing'),
  };
  useEffect(() => {
    const guard = new AbortController();
    let timer: number | undefined;
    async function load() {
      try {
        const rows = await request<Service[]>('/projects' + path, { signal: guard.signal });
        if (guard.signal.aborted) return;
        setServices(rows);
        if (rows.some((s) => s.status === 'pending')) timer = window.setTimeout(load, 2000);
      } catch (e) {
        if (!guard.signal.aborted) fail(String(e));
      }
    }
    void load();
    return () => {
      guard.abort();
      window.clearTimeout(timer);
    };
  }, [path, tick]);
  function reset() {
    approve(undefined);
    create(false);
    sign('');
    rename('');
    fail('');
  }
  async function change(url: string, body: unknown) {
    if (busy) return;
    pending(true);
    fail('');
    try {
      await post(url, body);
      reset();
      refresh((n) => n + 1);
    } catch (e) {
      fail(String(e));
    } finally {
      pending(false);
    }
  }
  function manage(s: Service, op: Action | 'check') {
    void change(`/postgres/${s.id}/${op}`, {
      environment_id: environmentId,
      fingerprint: s.fingerprint,
      job: s.job,
      confirm: op === 'check' ? '' : confirm,
    });
  }
  function deploy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!host?.known_host || name.trim() !== confirm) return;
    void change(path, {
      ...Object.fromEntries(new FormData(event.currentTarget)),
      host_id: host.id,
      fingerprint: host.known_host.fingerprint,
      confirm,
      name: name.trim(),
    });
  }
  function confirmName(target: string) {
    return (
      <label>
        {t('输入服务名确认操作', 'Enter the service name to confirm')} · {target}
        <input autoComplete="off" required value={confirm} onChange={(e) => sign(e.target.value)} />
      </label>
    );
  }
  function controls(target: string, label: string, disabled = false) {
    return (
      <div className="proj-actions">
        <button type="button" disabled={busy} onClick={reset}>
          {t('取消', 'Cancel')}
        </button>
        <button
          type="submit"
          className="proj-primary"
          disabled={disabled || busy || !target || confirm !== target}
        >
          {label}
        </button>
      </div>
    );
  }
  const add = (
    <button
      className="proj-primary"
      disabled={busy || !!approval}
      onClick={() => {
        reset();
        create(true);
      }}
    >
      <Plus />
      {t('创建 PostgreSQL', 'Create PostgreSQL')}
    </button>
  );
  return (
    <>
      {error && (
        <div role="alert" className="proj-note">
          {error}
          <button
            onClick={() => {
              fail('');
              refresh((n) => n + 1);
            }}
          >
            {t('刷新', 'Reload')}
          </button>
        </div>
      )}
      {creating ? (
        <form className="proj-box pg-form" onSubmit={deploy}>
          <header>
            <h3 className="proj-row">
              <Database />
              PostgreSQL 19
            </h3>
            <small>postgres:19-alpine</small>
          </header>
          <fieldset disabled={busy}>
            <div className="pg-fields">
              <label>
                {t('服务名称', 'Service name')}
                <input
                  required
                  autoFocus
                  maxLength={48}
                  value={name}
                  placeholder="orders-pg"
                  onChange={(e) => rename(e.target.value)}
                />
              </label>
              <label>
                {t('目标主机', 'Target host')}
                <select
                  required
                  value={hostId}
                  onChange={(e) => {
                    choose(e.target.value);
                    sign('');
                  }}
                >
                  {!host && <option value="">{t('选择服务器', 'Select a server')}</option>}
                  {hosts.map((h) => (
                    <option key={h.id} value={h.id}>
                      {h.name} · {h.hostname}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                {t('数据库', 'Database')}
                <input
                  name="database_name"
                  required
                  pattern="[a-z][a-z0-9_]{0,47}"
                  defaultValue="app"
                  onChange={() => sign('')}
                />
              </label>
              <label>
                {t('数据库管理员', 'Database owner')}
                <input
                  name="username"
                  required
                  pattern="[a-z][a-z0-9_]{0,47}"
                  defaultValue="app_admin"
                  onChange={() => sign('')}
                />
              </label>
            </div>
            <div className="pg-info">
              <b>{t('部署预览', 'Deployment preview')}</b>
              <span>
                {t(
                  '独立网络和持久卷，不发布主机端口。内存上限 512 MiB，最多 50 个连接。',
                  'Private network and persistent volume. No published port. 512 MiB, 50 connections.',
                )}
              </span>
              <span>
                {t(
                  '密码由目标主机生成并保存在 SSH 用户的私有文件中。',
                  'The SSH host generates the password and stores it in a private file.',
                )}
              </span>
              <code>
                {host?.known_host?.fingerprint ||
                  t(
                    '请先通过终端连接目标主机，验证 SSH 指纹。',
                    'Verify the SSH host key in Terminal first.',
                  )}
              </code>
            </div>
            {confirmName(name.trim())}
            {controls(name.trim(), t('确认部署', 'Deploy'), !host?.known_host)}
          </fieldset>
        </form>
      ) : services?.length ? (
        <div className="proj-title">
          <h3>PostgreSQL 19</h3>
          {add}
        </div>
      ) : services ? (
        <div className="proj-intro">
          <Database />
          <h2>{t('部署 PostgreSQL 19', 'Deploy PostgreSQL 19')}</h2>
          <p>
            {t(
              '独立网络、持久化存储与按需备份，默认仅 Docker 网络可访问。',
              'Private Docker network, persistent storage and on-demand backups.',
            )}
          </p>
          {add}
        </div>
      ) : (
        !error && <p>{t('正在读取数据库…', 'Loading databases…')}</p>
      )}
      {services?.map((s) => {
        const hostname = hosts.find((h) => h.id === s.host_id)?.name || s.host_id;
        const base = `opslink-pg-${s.id}`;
        const dir = `~/.opslink-postgres/${s.id}`;
        const active = approval?.service.id === s.id ? approval : undefined;
        const disabled = busy || !!approval || creating || s.status === 'pending';
        const button = (op: Action, icon: React.ReactNode) => (
          <button
            disabled={disabled}
            onClick={() => {
              sign('');
              approve({ service: s, action: op });
            }}
          >
            {icon}
            {actions[op]}
          </button>
        );
        return (
          <section key={s.id} className="proj-box">
            <header>
              <div className="proj-row">
                <Database />
                <h3>{s.name}</h3>
                <span className="pg-live" data-status={s.status}>
                  {states[s.status] || s.status}
                </span>
              </div>
              <div className="proj-actions">
                <button disabled={disabled} onClick={() => manage(s, 'check')}>
                  <RefreshCw />
                  {t('检查状态', 'Check status')}
                </button>
                {s.status === 'healthy' && button('backup', <HardDrive />)}
                {s.status === 'stopped' && button('start', <Play />)}
                {s.status === 'missing' && button('retry', <RefreshCw />)}
                {['healthy', 'starting', 'unhealthy'].includes(s.status) && button('stop', <Square />)}
              </div>
            </header>
            <dl className="pg-values">
              <div>
                <dt>{t('主机', 'Host')}</dt>
                <dd>{hostname}</dd>
              </div>
              <div>
                <dt>{t('数据库', 'Database')}</dt>
                <dd>{s.database_name}</dd>
              </div>
              <div>
                <dt>{t('最近备份', 'Last backup')}</dt>
                <dd>{s.last_backup ? time(s.last_backup) : '—'}</dd>
              </div>
              <div>
                <dt>{t('状态更新', 'Updated')}</dt>
                <dd>{time(s.updated)}</dd>
              </div>
            </dl>
            <details className="pg-detail">
              <summary>{t('连接信息与存储', 'Connection and storage')}</summary>
              <div className="pg-info">
                <span>
                  {t(
                    '将应用接入同一 Docker 网络后，使用以下内部地址。请为应用单独创建低权限账号。',
                    'Attach the application to this Docker network. Create a dedicated low-privilege user.',
                  )}
                </span>
                <code>{base}:5432</code>
                <span>
                  {t('容器网络', 'Network')} <code>{base}-private</code>
                </span>
                <span>
                  {t('数据卷', 'Volume')} <code>{base}-data</code>
                </span>
                <span>
                  {t('管理员', 'Owner')} <code>{s.username}</code>
                </span>
                <span>
                  {t('远端密码文件', 'Remote password file')} <code>{dir}/password</code>
                </span>
                <span>
                  {t('备份目录', 'Backup directory')} <code>{dir}/backups/</code>
                </span>
              </div>
            </details>
            {s.report && (
              <p>
                {s.actor} · {s.report}
              </p>
            )}
            {active && (
              <form
                className="pg-form"
                onSubmit={(e) => {
                  e.preventDefault();
                  if (confirm === s.name) manage(active.service, active.action);
                }}
              >
                <fieldset disabled={busy}>
                  <div className="pg-info">
                    <b className="proj-row">
                      <ShieldCheck />
                      {actions[active.action]} · {hostname} · {s.name}
                    </b>
                    <span>{explain[active.action]}</span>
                    <code>{s.fingerprint}</code>
                  </div>
                  {confirmName(s.name)}
                  {controls(s.name, actions[active.action], s.job !== active.service.job)}
                </fieldset>
              </form>
            )}
          </section>
        );
      })}
    </>
  );
}
