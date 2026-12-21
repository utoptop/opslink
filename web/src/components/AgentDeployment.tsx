import { useCallback, useEffect, useRef, useState } from 'react';
import { Antenna, CheckCircle2, CircleAlert, Loader2, RefreshCw, Server, ShieldCheck, X } from 'lucide-react';
import { request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useLivePoll } from './useLive';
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
  const modal = useRef<HTMLDialogElement>(null);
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
    const dialog = modal.current!;
    dialog.showModal();
    const clear = () => {
      controller.current?.abort();
      setPlans([]);
    };
    window.addEventListener('pagehide', clear);
    return () => {
      window.removeEventListener('pagehide', clear);
      controller.current?.abort();
      dialog.close();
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
  async function install() {
    if (!data?.origin || !selected.length || sending) return;
    if (update && !confirm(zh ? '新容器首报成功后旧凭证将失效。确认生成替换配置？' : 'First report will invalidate the old token. Generate replacement templates?')) return;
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
    <dialog className="agent-deploy" ref={modal} aria-labelledby="agent-title" onCancel={onClose}>
      <header>
        <span className="agent-emblem">
          <Antenna size={22} />
        </span>
        <div>
          <h2 id="agent-title">{zh ? '添加监控 Agent' : 'Add monitoring agents'}</h2>
          <p>
            {data?.origin ?? 'OpsLink'} {data && ' · v' + data.version}
          </p>
        </div>
        <button className="agent-dismiss" type="button" onClick={onClose} aria-label={zh ? '关闭' : 'Close'}>
          <X size={18} />
        </button>
      </header>
      <p className="agent-about">
        {zh
          ? '面板仅生成 Rust Agent 容器配置。请在对应 Linux 主机上用 Docker 或 Compose 启动，首报通过后接入。'
          : 'Generate Rust agent templates only. Start Docker or Compose on each Linux host to enroll on the first valid report.'}
      </p>
      {error && (
        <p className="agent-warn" role="alert">
          {error}
        </p>
      )}
      {data && !data.origin && (
        <p className="agent-warn" role="alert">
          {zh
            ? '请先在 opslink.toml 中配置可访问的 HTTPS server.public_url。'
            : 'Configure an accessible HTTPS server.public_url in opslink.toml.'}
        </p>
      )}
      <div className="agent-bar">
        <strong>{zh ? '选择服务器' : 'Select servers'}</strong>
        <button
          disabled={!missing.length || sending || !data?.origin}
          onClick={() => choose(missing.map(identity))}
        >
          {zh ? '选择未部署主机' : 'Select unregistered'}
        </button>
      </div>
      <div className="agent-hosts">
        {!data && !error && <Loader2 className="animate-spin" size={19} />}
        {data && !rows.length && <p>{zh ? '请先添加服务器' : 'Add a server first'}</p>}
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
            ? '容器使用宿主机网络，只读挂载 /proc、/sys 和 /，可能读取敏感信息。持久凭证保存在独立具名卷中。'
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
        <button type="button" onClick={onClose}>
          {zh ? '关闭' : 'Close'}
        </button>
        <button
          type="button"
          className="agent-go"
          disabled={sending || !selected.length || !data?.origin || !!error}
          onClick={() => void install()}
        >
          {sending ? <Loader2 className="animate-spin" size={16} /> : <Antenna size={16} />}
          {update ? (zh ? '生成替换配置' : 'Prepare replacement') : zh ? '生成部署配置' : 'Generate templates'}
        </button>
      </footer>
    </dialog>
  );
}
