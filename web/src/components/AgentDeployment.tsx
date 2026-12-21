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
  fingerprint: string | null;
  registered: boolean;
  version: string | null;
  last_seen: number;
  live: boolean;
  status: string | null;
  job: number | null;
  message: string | null;
};
type Inventory = { hosts: Machine[]; origin: string | null; version: string };
const identity = (h: Machine) => JSON.stringify([h.id, h.stamp, h.fingerprint, h.registered, h.job]);

export default function AgentDeployment({ initial, onClose }: { initial?: string; onClose: () => void }) {
  const zh = useI18n().locale === 'zh';
  const modal = useRef<HTMLDialogElement>(null);
  const [chosen, choose] = useState<string[]>([]);
  const [sending, send] = useState(false);
  const [errors, show] = useState<Record<string, string>>({});
  const [submitted, submit] = useState<Record<string, number>>({});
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
    return () => dialog.close();
  }, []);
  useEffect(() => {
    if (!initial || seeded.current || !data) return;
    seeded.current = true;
    const h = data.hosts.find((h) => h.id === initial);
    if (h?.fingerprint && h.status !== 'running') choose([identity(h)]);
  }, [initial, data]);
  const pending = (h: Machine) => h.status === 'running' || (submitted[h.id] ?? 0) > (h.job ?? 0);
  const rows = data?.hosts ?? [];
  const available = rows.filter((h) => h.fingerprint && !pending(h));
  const missing = available.filter((h) => !h.registered);
  const selected = available.filter((h) => chosen.includes(identity(h)));
  const update = selected.some((h) => h.registered);
  async function install() {
    if (!data?.origin || !selected.length || sending) return;
    send(true);
    show({});
    const queue = [...selected];
    const worker = async () => {
      while (queue.length) {
        const h = queue.shift()!;
        try {
          const res = await request<{ job: number }>('/hosts/' + encodeURIComponent(h.id) + '/agent', {
            method: 'POST',
            body: JSON.stringify({
              action: 'deploy',
              confirm: h.name,
              stamp: h.stamp,
              fingerprint: h.fingerprint,
              replace: h.registered,
            }),
          });
          submit((v) => ({ ...v, [h.id]: res.job }));
          choose((v) => v.filter((key) => key !== identity(h)));
        } catch (e) {
          show((v) => ({ ...v, [h.id]: e instanceof Error ? e.message : String(e) }));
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
          <h2 id="agent-title">{zh ? '部署监控 Agent' : 'Deploy monitoring agents'}</h2>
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
          ? '通过已验证的 SSH 连接安装独立采集端。锁库、退出网页或重启 OpsLink 后仍可上报。'
          : 'Install agents over verified SSH. Reporting continues after web sign-out, vault lock and OpsLink restarts.'}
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
              : 'Deploying'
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
                disabled={sending || !h.fingerprint || busy || !data?.origin}
                checked={chosen.includes(identity(h))}
                aria-label={h.name}
                onChange={(e) =>
                  choose(
                    e.target.checked ? [...chosen, identity(h)] : chosen.filter((v) => v !== identity(h)),
                  )
                }
              />
              <span title={h.fingerprint ?? undefined}>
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
              {(!h.fingerprint || problem) && (
                <small className="agent-warn">
                  {problem ||
                    (zh
                      ? '请先连接终端，确认 SSH 指纹。'
                      : 'Connect in Terminal to confirm the host key first.')}
                </small>
              )}
            </label>
          );
        })}
      </div>
      <div className="agent-note">
        <ShieldCheck size={17} />
        <div>
          {zh
            ? '需要 Python 3.8+。Linux 需要 systemd 247+ 和 root 或免密 sudo，仅采样进程加入具有管理权限的 Docker 组。macOS 使用已登录桌面的普通用户安装 LaunchAgent，退出系统账号后暂停，下次登录恢复。'
            : 'Requires Python 3.8+. Linux requires systemd 247+ and root or passwordless sudo. Only the sampler joins the privileged Docker group. macOS uses a non-root LaunchAgent while the SSH account is signed in to the desktop.'}
          {update && (
            <p>
              {zh
                ? '所选主机包含已有 Agent。新服务首次上报成功后将替换旧令牌。'
                : 'Existing tokens will rotate after the new agent’s first successful report.'}
            </p>
          )}
        </div>
      </div>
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
          {update ? (zh ? '部署并轮换' : 'Deploy & rotate') : zh ? '一键部署' : 'Deploy'}
        </button>
      </footer>
    </dialog>
  );
}
