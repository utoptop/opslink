import { useCallback, useEffect, useRef, useState } from 'react';
import { Antenna, CheckCircle2, CircleAlert, RefreshCw, Server, ShieldCheck } from 'lucide-react';
import { request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useLivePoll } from './useLive';
import { Button, ConfirmModal, EmptyState, ErrorBanner, Modal, Skeleton } from '../ui';
import './agentDeployment.css';

type Machine = {
  id: string;
  name: string;
  hostname: string;
  port: number;
  stamp: string;
  registered: boolean;
  version: string | null;
  last_seen: number;
  live: boolean;
  status: string | null;
  job: number | null;
  message: string | null;
};
type Inventory = { hosts: Machine[]; origin: string | null; version: string };
type Deployment = { run: string; compose: string; expires: number; job: number };
type Plan = Deployment & { id: string; name: string; hostname: string; docker: boolean };
const identity = (h: Machine) => JSON.stringify([h.id, h.stamp, h.registered, h.job]);

function Templates({ plans, clear, zh }: { plans: Plan[]; clear: () => void; zh: boolean }) {
  const [id, select] = useState('');
  const [format, setFormat] = useState<'run' | 'compose'>('run');
  const [notice, notify] = useState('');
  const plan = plans.find((p) => p.id === id) ?? plans[0];
  const label = format === 'run' ? 'Docker run' : 'Docker Compose';
  useEffect(() => notify(''), [format, plan.job]);
  async function copy() {
    if (Date.now() >= plan.expires * 1000) return;
    try {
      await navigator.clipboard.writeText(plan[format]);
      notify(zh ? '已复制，请保护剪贴板内容。' : 'Copied. Keep the clipboard private.');
    } catch {
      notify(zh ? '请在下方手动复制。' : 'Copy the text below manually.');
    }
  }
  return (
    <section className="agent-templates">
      <div className="agent-bar">
        <strong>{zh ? '待接入主机' : 'Pending hosts'} · {plans.length}</strong>
        <button type="button" onClick={clear}>{zh ? '清空全部配置' : 'Clear all templates'}</button>
      </div>
      <select aria-label={zh ? '选择部署配置' : 'Deployment target'} value={plan.id} onChange={(e) => select(e.target.value)}>
        {plans.map((p) => <option key={p.id} value={p.id}>{p.name} · {p.hostname}</option>)}
      </select>
      <p className="agent-warn">
        {zh ? '含一次性注册码，关闭后不再显示。请勿分享或提交到仓库。有效至 ' : 'Contains a one-time code. Closing discards the template. Do not share or commit it. Expires '}
        {new Date(plan.expires * 1000).toLocaleTimeString()}
      </p>
      <div className="agent-formats">
        {(['run', 'compose'] as const).map((key) => (
          <button key={key} type="button" aria-pressed={format === key} onClick={() => setFormat(key)}>
            {key === 'run' ? 'Docker run' : 'Docker Compose'}
          </button>
        ))}
        <button type="button" onClick={() => void copy()}>{zh ? '复制' : 'Copy'}</button>
      </div>
      <p role="status">{notice}</p>
      <textarea aria-label={label} readOnly spellCheck={false} autoComplete="off" value={plan[format]} />
      <small>
        {plan.docker && (zh ? '已启用 Docker 套接字。' : 'Docker socket enabled. ')}
        {format === 'run'
          ? (zh ? '仅在所选主机上执行此命令。' : 'Run this command only on the selected host.')
          : <>
              {zh ? '在目标 Linux 主机保存为 compose.yaml，运行 ' : 'Save as compose.yaml on the target Linux host and run '}
              <code>{plan.docker ? 'OPSLINK_DOCKER_GID=$(stat -c %g /var/run/docker.sock) ' : ''}docker compose up -d</code>
            </>}
      </small>
    </section>
  );
}

export default function AgentDeployment({ initial, onClose }: { initial?: string; onClose: () => void }) {
  const zh = useI18n().locale === 'zh';
  const [chosen, choose] = useState<string[]>([]);
  const [sending, send] = useState(false);
  const [errors, show] = useState<Record<string, string>>({});
  const [submitted, submit] = useState<Record<string, number>>({});
  const [docker, setDocker] = useState(false);
  const [plans, setPlans] = useState<Plan[]>([]);
  const controller = useRef<AbortController | null>(null);
  const poll = useCallback(
    (v?: Inventory) =>
      v?.hosts.some((h) => h.status === 'running' || (submitted[h.id] ?? 0) > (h.job ?? 0)) ? 1500 : 7000,
    [submitted],
  );
  const { data, error } = useLivePoll<Inventory>('/agent/installations', poll);
  const seeded = useRef(false);
  useEffect(() => {
    const clear = () => {
      controller.current?.abort();
      setPlans([]);
    };
    window.addEventListener('pagehide', clear);
    return () => {
      window.removeEventListener('pagehide', clear);
      controller.current?.abort();
    };
  }, []);
  useEffect(() => {
    if (!plans.length) return;
    const clean = () => setPlans((current) => {
      const pending = current.filter((p) => {
        const h = data?.hosts.find((item) => item.id === p.id);
        return p.expires * 1000 > Date.now() && h &&
          ((h.job ?? 0) < p.job || (h.job === p.job && h.status === 'running'));
      });
      return pending.length === current.length ? current : pending;
    });
    clean();
    const next = Math.min(...plans.map((p) => p.expires));
    const timer = window.setTimeout(clean, Math.max(0, next * 1000 - Date.now()));
    return () => window.clearTimeout(timer);
  }, [data, plans]);
  useEffect(() => {
    if (!initial || seeded.current || !data) return;
    seeded.current = true;
    const h = data.hosts.find((h) => h.id === initial);
    if (h && h.status !== 'running') choose([identity(h)]);
  }, [initial, data]);
  const pending = (h: Machine) => h.status === 'running' || (submitted[h.id] ?? 0) > (h.job ?? 0);
  const rows = data?.hosts ?? [];
  const available = rows.filter((h) => !pending(h));
  const missing = available.filter((h) => !h.registered);
  const selected = available.filter((h) => chosen.includes(identity(h)));
  const update = selected.some((h) => h.registered);
  const [confirmReplace, setConfirmReplace] = useState(false);
  async function install(confirmed = false) {
    if (!data?.origin || !selected.length || sending) return;
    if (update && !confirmed) {
      setConfirmReplace(true);
      return;
    }
    setConfirmReplace(false);
    controller.current = new AbortController();
    const { signal } = controller.current;
    send(true);
    show({});
    const queue = [...selected];
    const worker = async () => {
      while (queue.length && !signal.aborted) {
        const h = queue.shift()!;
        try {
          const res = await request<Deployment>('/hosts/' + encodeURIComponent(h.id) + '/agent', {
            signal,
            method: 'POST',
            body: JSON.stringify({
              action: 'deploy',
              confirm: h.name,
              stamp: h.stamp,
              docker,
              replace: h.registered,
            }),
          });
          if (signal.aborted) return;
          if (!res.run || !res.compose || !Number.isFinite(res.expires))
            throw new Error(zh ? '部署配置不可用，请确认控制端版本。' : 'Templates unavailable. Check controller version.');
          setPlans((v) => [...v, { ...res, id: h.id, name: h.name, hostname: h.hostname, docker }]);
          submit((v) => ({ ...v, [h.id]: res.job }));
          choose((v) => v.filter((key) => key !== identity(h)));
        } catch (e) {
          if (!signal.aborted) show((v) => ({ ...v, [h.id]: e instanceof Error ? e.message : String(e) }));
        }
      }
    };
    try {
      await Promise.all(Array.from({ length: Math.min(queue.length, 3) }, worker));
    } finally {
      send(false);
    }
  }
  return (
    <Modal
      open
      size="lg"
      busy={sending}
      onClose={onClose}
      title={
        <span className="agent-modal-title">
          <Antenna size={18} />
          <span>{zh ? '添加监控 Agent' : 'Add monitoring agents'}</span>
          <small style={{ fontWeight: 400, color: 'var(--text-muted)' }}>
            {data?.origin ?? 'OpsLink'} {data && ' · v' + data.version}
          </small>
        </span>
      }
    >
      <div className="agent-deploy-body">
      <p className="agent-about">
        {zh
          ? '面板仅生成 Rust Agent 容器配置。请在对应 Linux 主机上用 Docker 或 Compose 启动，首报通过后接入。'
          : 'Generate Rust agent templates only. Start Docker or Compose on each Linux host to enroll on the first valid report.'}
      </p>
      {error && <ErrorBanner message={error} />}
      {data && !data.origin && (
        <ErrorBanner
          tone="warning"
          message={zh
            ? '请先在 opslink.toml 中配置可访问的 HTTPS server.public_url。'
            : 'Configure an accessible HTTPS server.public_url in opslink.toml.'}
        />
      )}
      <div className="agent-bar">
        <strong>{zh ? '选择主机' : 'Select hosts'}</strong>
        <Button
          size="sm"
          variant="secondary"
          disabled={!missing.length || sending || !data?.origin}
          onClick={() => choose(missing.map(identity))}
        >
          {zh ? '选择未部署主机' : 'Select unregistered'}
        </Button>
      </div>
      <div className="agent-hosts">
        {!data && !error && <Skeleton rows={3} label={zh ? '正在加载主机列表…' : 'Loading hosts…'} />}
        {data && !rows.length && (
          <EmptyState
            title={zh ? '请先添加主机' : 'Add a host first'}
            description={zh ? '在主机页添加 Linux 主机后即可生成轻量化监控 Agent 容器配置。' : 'Add a Linux host first to generate Agent templates.'}
          />
        )}
        {rows.map((h) => {
          const busy = pending(h);
          const problem = errors[h.id] || (!busy && h.status === 'failed' ? h.message : null);
          const waiting = h.registered && !h.last_seen;
          const state = busy ? 'busy' : h.live ? 'ok' : h.registered && !waiting ? 'warn' : 'off';
          const Icon = busy ? RefreshCw : h.live ? CheckCircle2 : state === 'warn' ? CircleAlert : Server;
          const label = busy
            ? zh
              ? '等待首报'
              : 'Awaiting first report'
            : h.live
              ? zh
                ? '上报正常'
                : 'Online'
              : waiting
                ? zh
                  ? '等待首报'
                  : 'Awaiting data'
                : h.registered
                  ? zh
                    ? '心跳超时'
                    : 'Stale'
                  : zh
                    ? '未部署'
                    : 'Unregistered';
          return (
            <label className="agent-machine" key={h.id} data-picked={chosen.includes(identity(h))}>
              <input
                type="checkbox"
                disabled={sending || busy || !data?.origin}
                checked={chosen.includes(identity(h))}
                aria-label={h.name}
                onChange={(e) =>
                  choose(
                    e.target.checked ? [...chosen, identity(h)] : chosen.filter((v) => v !== identity(h)),
                  )
                }
              />
              <span>
                <b>{h.name}</b>
                <small>
                  {h.hostname}
                  {h.port !== 22 && ':' + h.port}
                </small>
              </span>
              <span className="agent-state" data-state={state}>
                <b>
                  <Icon size={14} className={busy ? 'animate-spin' : ''} />
                  {label}
                </b>
                {h.last_seen > 0 && (
                  <small>
                    v{h.version} · {new Date(h.last_seen * 1000).toLocaleTimeString([], { hour12: false })}
                  </small>
                )}
              </span>
              {problem && <small className="agent-warn">{problem}</small>}
            </label>
          );
        })}
      </div>
      <label className="agent-socket">
        <input type="checkbox" disabled={sending} checked={docker} onChange={(e) => setDocker(e.target.checked)} />
        {zh ? '采集容器指标 · 挂载 Docker 套接字' : 'Collect container metrics · mount Docker socket'}
      </label>
      <div className="agent-note">
        <ShieldCheck size={17} />
        <div>
          {zh
            ? '容器使用宿主机网络，只读挂载 /proc、/sys 和 /，可能读取敏感信息。持久凭据保存在独立具名卷中。'
            : 'The container uses host networking. Read-only mounts of /proc, /sys and / may expose sensitive data. A named volume stores the persistent credential.'}
          <p className={docker ? 'agent-warn' : undefined}>
            {zh ? 'Docker 套接字即使只读挂载也可能授予宿主机管理权限。' : 'Even a read-only Docker socket mount can grant host administration privileges.'}
          </p>
          {update && (
            <p>
              {zh
                ? '新容器首报通过后旧令牌失效。请自行停止旧服务并保留所需数据。'
                : 'After the first valid report the old token expires. Stop the previous service yourself and retain any required data.'}
            </p>
          )}
        </div>
      </div>
      {plans.length > 0 && <Templates plans={plans} clear={() => setPlans([])} zh={zh} />}
      <footer>
        <span aria-live="polite">
          {zh ? '已选 ' + selected.length + ' 台' : selected.length + ' selected'}
        </span>
        <Button variant="secondary" onClick={onClose}>
          {zh ? '关闭' : 'Close'}
        </Button>
        <Button
          variant="primary"
          loading={sending}
          disabled={!selected.length || !data?.origin || !!error}
          icon={<Antenna size={15} />}
          onClick={() => void install()}
        >
          {update ? (zh ? '生成替换配置' : 'Prepare replacement') : zh ? '生成部署配置' : 'Generate templates'}
        </Button>
      </footer>
      <ConfirmModal
        open={confirmReplace}
        danger
        busy={sending}
        title={zh ? '确认生成监控 Agent 替换配置' : 'Generate replacement Agent templates'}
        impacts={[
          zh ? `涉及 ${selected.filter((h) => h.registered).length} 台已注册主机：新容器首次成功上报后，旧上报凭据将立即失效` : `${selected.filter((h) => h.registered).length} registered host(s): old credentials expire once the new container reports`,
          zh ? '请自行停止目标主机上的旧 Agent 容器并保留持久化卷数据' : 'Stop previous Agent containers on target hosts manually after cutover',
        ]}
        confirmLabel={zh ? '确认生成替换配置' : 'Generate replacement'}
        onCancel={() => {
          if (!sending) setConfirmReplace(false);
        }}
        onConfirm={() => void install(true)}
      />
      </div>
    </Modal>
  );
}
