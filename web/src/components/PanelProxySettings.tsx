import { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Globe,
  Link2,
  Loader2,
  Network,
  Play,
  RefreshCw,
  Save,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react';
import { api, ApiError, request } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { ParsedSubscription } from '../types';
import { Button, ErrorBanner, FormField, Input, Modal, Skeleton, StatusBadge, useToast } from '../ui';
import './access-center.css';

type PanelProxyMode = 'direct' | 'custom' | 'env';

type PanelProxyScopes = {
  github: boolean;
  cloud: boolean;
  sso_auth: boolean;
  notifications: boolean;
  ai_fallback: boolean;
  mcp_external: boolean;
};

type PanelProxyResponse = {
  mode: PanelProxyMode;
  effective_mode: 'direct' | 'custom' | 'env';
  has_proxy: boolean;
  proxy_masked: string | null;
  env_proxy_masked: string | null;
  config_source: string;
  no_proxy: string;
  apply_to: PanelProxyScopes;
  updated_at: string | null;
};

type PanelProxyTestResponse = {
  ok: boolean;
  latency_ms: number;
  status_code: number | null;
  target_url: string;
  masked_proxy: string | null;
  bypassed_by_no_proxy: boolean;
  message: string;
};

const DEFAULT_SCOPES: PanelProxyScopes = {
  github: true,
  cloud: true,
  sso_auth: true,
  notifications: true,
  ai_fallback: true,
  mcp_external: true,
};

const TEST_TARGETS = [
  { label: 'GitHub API', url: 'https://api.github.com/zen' },
  { label: 'Google / OAuth', url: 'https://www.gstatic.com/generate_204' },
  { label: 'Cloudflare API', url: 'https://api.cloudflare.com/client/v4/ips' },
  { label: 'OpenAI API', url: 'https://api.openai.com/v1/models' },
];

export function PanelProxySettings() {
  const { locale } = useI18n();
  const zh = locale === 'zh';
  const t = useCallback((a: string, b: string) => (zh ? a : b), [zh]);
  const toast = useToast();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [data, setData] = useState<PanelProxyResponse | null>(null);

  const [mode, setMode] = useState<PanelProxyMode>('env');
  const [proxyUrl, setProxyUrl] = useState('');
  const [noProxy, setNoProxy] = useState('localhost,127.0.0.1,::1');
  const [scopes, setScopes] = useState<PanelProxyScopes>(DEFAULT_SCOPES);
  const [saving, setSaving] = useState(false);

  // Connectivity test
  const [testTarget, setTestTarget] = useState(TEST_TARGETS[0].url);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<PanelProxyTestResponse | null>(null);

  // Subscription import modal
  const [subOpen, setSubOpen] = useState(false);
  const [subInput, setSubInput] = useState('');
  const [subBusy, setSubBusy] = useState(false);
  const [subError, setSubError] = useState('');
  const [subParsed, setSubParsed] = useState<ParsedSubscription | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await request<PanelProxyResponse>('/settings/proxy', { cache: 'no-store' });
      setData(res);
      setMode(res.mode);
      setProxyUrl('');
      setNoProxy(res.no_proxy || 'localhost,127.0.0.1,::1');
      setScopes({ ...DEFAULT_SCOPES, ...res.apply_to });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function save(clearProxy = false) {
    if (saving) return;
    setSaving(true);
    setError('');
    try {
      const res = await request<PanelProxyResponse>('/settings/proxy', {
        method: 'PUT',
        body: JSON.stringify({
          mode: clearProxy ? 'direct' : mode,
          proxy_url: !clearProxy && proxyUrl.trim() ? proxyUrl.trim() : undefined,
          clear_proxy: clearProxy,
          no_proxy: noProxy,
          apply_to: scopes,
        }),
      });
      setData(res);
      setMode(res.mode);
      setProxyUrl('');
      setNoProxy(res.no_proxy);
      setScopes({ ...DEFAULT_SCOPES, ...res.apply_to });
      toast.push(
        clearProxy
          ? t('已清除面板代理并切换为直连', 'Panel proxy cleared (direct mode)')
          : t('面板代理配置已实时生效（无需重启）', 'Panel proxy saved and active immediately'),
        'success',
      );
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  }

  async function runTest(overrideUrl?: string) {
    const target = (overrideUrl ?? testTarget).trim();
    if (!target) return;
    if (overrideUrl) setTestTarget(overrideUrl);
    setTesting(true);
    setTestResult(null);
    setError('');
    try {
      const res = await request<PanelProxyTestResponse>('/settings/proxy/test', {
        method: 'POST',
        body: JSON.stringify({
          mode,
          proxy_url: proxyUrl.trim() || undefined,
          no_proxy: noProxy,
          target_url: target,
        }),
      });
      setTestResult(res);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setTesting(false);
    }
  }

  async function parseSub() {
    if (!subInput.trim()) return;
    setSubBusy(true);
    setSubError('');
    try {
      const res = await api.parseProxySubscription({ input: subInput.trim() });
      setSubParsed(res);
    } catch (e) {
      setSubError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setSubBusy(false);
    }
  }

  if (loading && !data) {
    return (
      <div className="ops-panel">
        <Skeleton rows={4} />
      </div>
    );
  }

  const scopeItems: Array<{ key: keyof PanelProxyScopes; title: string; desc: string }> = [
    {
      key: 'github',
      title: t('GitHub API 与仓库部署', 'GitHub API & Repo Deploy'),
      desc: t('GitHub App / PAT / 仓库查询、拉取与 MCP 工具调用', 'GitHub App / PAT verification, repo queries & MCP tools'),
    },
    {
      key: 'cloud',
      title: t('云账户 API', 'Cloud Provider APIs'),
      desc: t('Cloudflare / 阿里云 / 腾讯云 / AWS 等云资源同步与调用', 'Cloudflare, Aliyun, AWS & other cloud account sync/actions'),
    },
    {
      key: 'sso_auth',
      title: t('SSO 登录与安全校验', 'SSO Sign-in & Security'),
      desc: t('Google / GitHub SSO 登录、Turnstile 验证码、CF Access JWKS 与 CIMD', 'Google/GitHub SSO, Turnstile, CF Access JWKS & OAuth CIMD'),
    },
    {
      key: 'notifications',
      title: t('运维告警与 Webhook', 'Alerts & Webhooks'),
      desc: t('Telegram / 飞书 / 企业微信 / 自定义告警推送', 'Telegram, Feishu, WeCom & generic alert webhooks'),
    },
    {
      key: 'ai_fallback',
      title: t('AI 全局代理默认回退', 'AI Global Proxy Fallback'),
      desc: t('当 AI 设置未单独指定全局代理时自动复用面板代理', 'Fallback when AI global proxy is not explicitly configured'),
    },
    {
      key: 'mcp_external',
      title: t('外部 MCP 服务调用', 'External MCP Servers'),
      desc: t('AI Copilot 连接远程第三方 MCP 工具服务时走面板代理', 'Outbound calls from AI Copilot to remote MCP servers'),
    },
  ];

  return (
    <div className="proxy-settings-wrap">
      {error && <ErrorBanner message={error} onDismiss={() => setError('')} />}

      <section className="ops-panel proxy-settings-card">
        <div className="ui-flex-between" style={{ flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              <Network size={17} />
              {t('面板出站代理（Panel Outbound Proxy）', 'Panel Outbound Proxy')}
            </h3>
            <p className="ac-subtitle" style={{ marginTop: 4 }}>
              {t(
                '为 OpsLink 服务端自身的所有外网请求配置 HTTP / HTTPS / SOCKS5 / Shadowsocks 代理；加密持久化且在锁库与重启后自动生效。',
                'Configure HTTP / HTTPS / SOCKS5 / Shadowsocks outbound proxy for OpsLink itself. Encrypted at rest and active even while vault is locked.',
              )}
            </p>
          </div>
          <div className="ui-inline-md">
            <StatusBadge
              tone={data?.effective_mode === 'direct' ? 'neutral' : 'success'}
              label={
                data?.effective_mode === 'custom'
                  ? t('面板代理生效中', 'Custom Proxy Active')
                  : data?.effective_mode === 'env'
                    ? t('环境代理生效中', 'Env Proxy Active')
                    : t('当前直连', 'Direct Connection')
              }
            />
            <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} onClick={() => void load()}>
              {t('刷新', 'Refresh')}
            </Button>
          </div>
        </div>

        {/* Active effective status strip */}
        <div className="proxy-status-strip">
          <span>
            <strong>{t('当前生效：', 'Effective: ')}</strong>
            <code>{data?.proxy_masked || t('直连 (无代理)', 'Direct (no proxy)')}</code>
          </span>
          <span className="ac-mono-chip">
            {t('来源：', 'Source: ')}
            {data?.config_source || 'direct'}
          </span>
          {data?.env_proxy_masked && (
            <span className="ac-mono-chip">
              {t('检测到环境代理：', 'Detected env: ')}
              {data.env_proxy_masked}
            </span>
          )}
        </div>

        {/* Mode cards */}
        <div className="proxy-mode-grid" role="radiogroup" aria-label={t('代理模式', 'Proxy mode')}>
          {(
            [
              [
                'direct',
                t('直连 (Direct)', 'Direct'),
                t('强制直连外网，忽略容器环境变量中的代理设置。', 'Always connect directly, ignoring container proxy env vars.'),
              ],
              [
                'custom',
                t('自定义代理 (Custom)', 'Custom Proxy'),
                t('使用下方配置的 HTTP/HTTPS/SOCKS5/SOCKS5h 或 Shadowsocks (ss://) 代理。', 'Route outbound traffic through custom HTTP/HTTPS/SOCKS5/ss:// proxy.'),
              ],
              [
                'env',
                t('继承环境 / opslink.toml', 'System Env / Config'),
                t('自动读取 opslink.toml [proxy] 或 ALL_PROXY / HTTPS_PROXY / HTTP_PROXY。', 'Inherit opslink.toml [proxy] or ALL_PROXY / HTTPS_PROXY / HTTP_PROXY.'),
              ],
            ] as const
          ).map(([id, title, desc]) => (
            <button
              key={id}
              type="button"
              className="proxy-mode-card"
              data-active={mode === id}
              aria-pressed={mode === id}
              onClick={() => setMode(id)}
            >
              <strong>{title}</strong>
              <small>{desc}</small>
            </button>
          ))}
        </div>

        {mode === 'custom' && (
          <div className="proxy-custom-box">
            <FormField
              label={t('代理服务器地址', 'Proxy URL')}
              hint={
                data?.has_proxy
                  ? t(
                      `已加密保存：${data.proxy_masked}（留空则保留当前已存代理，输入新地址将覆盖）`,
                      `Encrypted & saved: ${data.proxy_masked} (leave blank to keep existing, or enter a new URL to replace)`,
                    )
                  : t(
                      '支持 http://、https://、socks5://、socks5h://（推荐，远端解析 DNS）以及 ss://（Shadowsocks）',
                      'Supports http://, https://, socks5://, socks5h:// (remote DNS), and ss:// (Shadowsocks)',
                    )
              }
            >
              <div className="ui-inline-md" style={{ width: '100%' }}>
                <Input
                  value={proxyUrl}
                  onChange={(e) => setProxyUrl(e.target.value)}
                  placeholder={
                    data?.has_proxy
                      ? t('留空保持当前已保存代理，或粘贴新代理 URL…', 'Leave blank to keep saved proxy, or paste new URL…')
                      : 'http://127.0.0.1:7890  |  socks5h://user:pass@host:1080  |  ss://...'
                  }
                />
                <Button
                  size="sm"
                  variant="secondary"
                  icon={<Link2 size={13} />}
                  onClick={() => {
                    setSubOpen(true);
                    setSubError('');
                    setSubParsed(null);
                  }}
                >
                  {t('导入订阅', 'Import Sub')}
                </Button>
              </div>
            </FormField>
          </div>
        )}

        <FormField
          label={t('代理绕过列表 (No Proxy)', 'Bypass list (No Proxy)')}
          hint={t(
            '逗号或换行分隔域名、后缀（如 .internal、.local）或 IP；localhost / 127.0.0.1 / ::1 始终自动绕过。',
            'Comma or newline separated domains, suffixes (e.g. .internal), or IPs. localhost / 127.0.0.1 / ::1 are always bypassed.',
          )}
        >
          <textarea
            className="ui-textarea"
            rows={2}
            value={noProxy}
            onChange={(e) => setNoProxy(e.target.value)}
            placeholder="localhost,127.0.0.1,::1,.internal"
          />
        </FormField>

        {/* Per-subsystem toggles */}
        <div className="proxy-scopes-section">
          <strong style={{ fontSize: 'var(--font-sm)' }}>
            <ShieldCheck size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
            {t('代理生效范围（按模块开关）', 'Apply proxy to subsystems')}
          </strong>
          <div className="proxy-scopes-grid">
            {scopeItems.map((item) => (
              <label key={item.key} className="proxy-scope-item">
                <input
                  type="checkbox"
                  checked={scopes[item.key]}
                  onChange={(e) =>
                    setScopes((prev) => ({
                      ...prev,
                      [item.key]: e.target.checked,
                    }))
                  }
                />
                <span>
                  <strong>{item.title}</strong>
                  <small>{item.desc}</small>
                </span>
              </label>
            ))}
          </div>
        </div>

        <div className="ui-flex-between" style={{ flexWrap: 'wrap', gap: 10, paddingTop: 4 }}>
          <div className="ui-inline-md">
            {data?.has_proxy && (
              <Button
                size="sm"
                variant="danger"
                icon={<Trash2 size={13} />}
                disabled={saving}
                onClick={() => void save(true)}
              >
                {t('清除已存代理', 'Clear saved proxy')}
              </Button>
            )}
          </div>
          <Button
            variant="primary"
            loading={saving}
            icon={<Save size={14} />}
            onClick={() => void save(false)}
          >
            {t('保存并立即生效', 'Save & Apply Now')}
          </Button>
        </div>
      </section>

      {/* Connectivity verification panel */}
      <section className="ops-panel proxy-settings-card">
        <h3 style={{ margin: 0, display: 'inline-flex', alignItems: 'center', gap: 8 }}>
          <Globe size={16} />
          {t('出站连通性实时探测', 'Outbound Connectivity Test')}
        </h3>
        <div className="ui-flex-row" style={{ flexWrap: 'wrap', gap: 6 }}>
          {TEST_TARGETS.map((preset) => (
            <Button
              key={preset.url}
              size="sm"
              variant={testTarget === preset.url ? 'primary' : 'secondary'}
              disabled={testing}
              onClick={() => void runTest(preset.url)}
            >
              {preset.label}
            </Button>
          ))}
        </div>
        <div className="ui-inline-md" style={{ width: '100%' }}>
          <Input
            value={testTarget}
            onChange={(e) => setTestTarget(e.target.value)}
            placeholder="https://api.github.com/zen"
          />
          <Button
            variant="secondary"
            loading={testing}
            icon={testing ? <Loader2 size={14} className="animate-spin" /> : <Play size={14} />}
            onClick={() => void runTest()}
          >
            {t('测试当前配置', 'Test Draft / Active')}
          </Button>
        </div>

        {testResult && (
          <div
            className="ac-dryrun-result"
            data-verdict={testResult.ok ? 'allow' : 'deny'}
            role="status"
          >
            <div className="ui-flex-between">
              <strong className="ui-inline">
                {testResult.ok ? (
                  <CheckCircle2 size={16} className="ui-text-success" />
                ) : (
                  <XCircle size={16} className="ui-text-danger" />
                )}
                {testResult.message}
              </strong>
              <span className="ac-mono-chip">{testResult.latency_ms} ms</span>
            </div>
            <div className="ui-flex-row" style={{ flexWrap: 'wrap', gap: 6, fontSize: 'var(--font-xs)' }}>
              <span className="ac-mono-chip">{testResult.target_url}</span>
              <span className="ac-mono-chip">
                {testResult.bypassed_by_no_proxy
                  ? t('已命中 no_proxy 直连', 'Bypassed by no_proxy')
                  : testResult.masked_proxy || t('直连', 'Direct')}
              </span>
            </div>
          </div>
        )}
      </section>

      {/* Subscription import modal */}
      <Modal
        open={subOpen}
        onClose={() => setSubOpen(false)}
        title={t('导入代理订阅（SS / Base64 / Clash YAML）', 'Import Proxy Subscription')}
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <FormField
            label={t('订阅 URL 或节点内容', 'Subscription URL or node text')}
            hint={t('解析节点后点选任意节点自动填入面板代理地址', 'Parse nodes and click one to fill the proxy URL')}
          >
            <textarea
              className="ui-textarea"
              rows={4}
              value={subInput}
              onChange={(e) => setSubInput(e.target.value)}
              placeholder="https://... 或 ss://..."
            />
          </FormField>
          {subError && <ErrorBanner message={subError} onDismiss={() => setSubError('')} />}
          <div className="ui-inline-md">
            <Button variant="primary" size="sm" loading={subBusy} onClick={() => void parseSub()}>
              {t('解析节点', 'Parse nodes')}
            </Button>
          </div>
          {subParsed && subParsed.nodes.length > 0 && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 260, overflowY: 'auto' }}>
              {subParsed.nodes.map((n, idx) => (
                <button
                  key={idx}
                  type="button"
                  className="ac-key-row"
                  disabled={!n.supported}
                  onClick={() => {
                    setMode('custom');
                    setProxyUrl(n.ss_uri);
                    setSubOpen(false);
                    toast.push(t(`已填入节点：${n.name}`, `Filled node: ${n.name}`), 'info');
                  }}
                >
                  <div className="ac-key-row-top">
                    <span className="ac-key-name">{n.name}</span>
                    <span className="ac-mono-chip">{n.method}</span>
                  </div>
                  <small className="ui-text-muted">{n.unsupported_reason || n.masked_uri}</small>
                </button>
              ))}
            </div>
          )}
        </div>
      </Modal>
    </div>
  );
}
