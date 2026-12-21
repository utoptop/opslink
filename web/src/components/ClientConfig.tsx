import { useEffect, useRef, useState } from 'react';
import {
  Check,
  ClipboardCopy,
  Copy,
  EyeOff,
  KeyRound,
  LoaderCircle,
  PlugZap,
  ShieldCheck,
  X,
} from 'lucide-react';
import { modes, probe, template, type Mode, type Probe, type Translate } from './clientTemplates';

type Props = {
  t: Translate;
  initial: Mode;
  origin: string;
  selected?: { id: string; name: string; hint: string };
  issued: string;
  hide: () => void;
};

export default function ClientConfig({ t, initial, origin, selected, issued, hide }: Props) {
  const [mode, setMode] = useState<Mode>(initial);
  const [token, setToken] = useState('');
  const [include, setInclude] = useState(false);
  const [copied, setCopied] = useState('');
  const [error, setError] = useState('');
  const [testing, run] = useState(false);
  const [report, setReport] = useState<Probe>();
  const controller = useRef<AbortController | null>(null);
  const key = issued || token.trim();
  const valid = /^olk_[\w-]{43}$/.test(key) && (!selected || key.startsWith(selected.hint));
  const config = template(mode, origin || location.origin, t);
  const canEmbed = config.text.includes('Bearer YOUR_OPSLINK_KEY');
  const gpt = mode === 'GPT Actions';
  const blocked = gpt && !origin.startsWith('https://');
  useEffect(() => {
    setReport(undefined);
    setInclude(false);
    setCopied('');
    setError('');
    run(false);
    return () => controller.current?.abort();
  }, [key, mode, origin]);
  useEffect(() => {
    if (!token) return;
    const timer = setTimeout(() => setToken(''), 120000);
    const hide = () => {
      if (document.hidden) setToken('');
    };
    document.addEventListener('visibilitychange', hide);
    return () => {
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', hide);
    };
  }, [token]);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(''), 1800);
    return () => clearTimeout(timer);
  }, [copied]);
  async function test() {
    const c = new AbortController();
    controller.current = c;
    setReport(undefined);
    run(true);
    const result = await probe(
      mode,
      origin,
      key,
      selected?.id || '',
      AbortSignal.any([c.signal, AbortSignal.timeout(12000)]),
      t,
    );
    if (c.signal.aborted) return;
    setReport(result);
    run(false);
  }
  async function copy(id: string, value: string) {
    setError('');
    try {
      await navigator.clipboard.writeText(value);
      setCopied(id);
      if (id === 'config') setInclude(false);
    } catch {
      setError(
        t(
          '浏览器未允许复制。请在 HTTPS 下访问或选中模板手动复制。',
          'Clipboard unavailable. Use HTTPS or select the template and copy manually.',
        ),
      );
    }
  }
  const field = (id: string, text: string) => (
    <div className="ca-copy">
      <code>{text}</code>
      <button type="button" aria-label={t('复制', 'Copy') + ' ' + id} onClick={() => void copy(id, text)}>
        {copied === id ? <Check size={15} /> : <Copy size={15} />}
      </button>
    </div>
  );
  return (
    <>
      {issued && (
        <section className="ca-box ca-issued">
          <header>
            <h3>
              <ShieldCheck size={16} />
              {t(
                '密钥只显示一次，切换标签页或 120 秒后隐藏',
                'Shown once · hidden on tab switch or after 120 seconds',
              )}
            </h3>
            <button onClick={hide}>
              <EyeOff size={14} />
              {t('已保存，隐藏', 'Saved · hide')}
            </button>
          </header>
          {field('key', issued)}
        </section>
      )}
      <div className="ca-setup">
        <section className="ca-box ca-format">
          <header>
            <select
              aria-label={t('接入方式', 'Integration')}
              value={mode}
              onChange={(e) => setMode(e.target.value as Mode)}
            >
              {modes.map((m) => (
                <option key={m}>{m}</option>
              ))}
            </select>
            <code>{config.file}</code>
          </header>
          {blocked ? (
            <p className="ca-warning">
              {t(
                'GPT Actions 需要在 opslink.toml 设置 HTTPS server.public_url。',
                'Set HTTPS server.public_url in opslink.toml for GPT Actions.',
              )}
            </p>
          ) : (
            <>
              {field('URL', config.url)}
              {!gpt && (
                <details className="ca-preview" open={window.matchMedia('(min-width: 720px)').matches}>
                  <summary>{t('配置预览', 'Config preview')}</summary>
                  <pre className="ca-template" dir="ltr">
                    {config.text}
                  </pre>
                </details>
              )}
              <p>{config.tip}</p>
              {canEmbed && !key && (
                <small>
                  {t(
                    '模板中的 YOUR_OPSLINK_KEY 需要替换为实际密钥。',
                    'Replace YOUR_OPSLINK_KEY with your real key.',
                  )}
                </small>
              )}
              <footer>
                {canEmbed && valid && (
                  <label className="ca-include">
                    <input
                      type="checkbox"
                      checked={include}
                      onChange={(e) => {
                        setInclude(e.target.checked);
                        setCopied('');
                      }}
                    />
                    {t('本次复制包含密钥', 'Include key in this copy')}
                  </label>
                )}
                <button
                  disabled={include && !valid}
                  className="ca-primary"
                  onClick={() =>
                    void copy(
                      'config',
                      include && valid && canEmbed
                        ? config.text.replace('Bearer YOUR_OPSLINK_KEY', 'Bearer ' + key)
                        : config.text,
                    )
                  }
                >
                  {copied === 'config' ? <Check size={15} /> : <ClipboardCopy size={15} />}
                  {copied === 'config'
                    ? t('已复制', 'Copied')
                    : gpt
                      ? t('复制导入链接', 'Copy import URL')
                      : include
                        ? t('复制含密钥配置', 'Copy with key')
                        : t('复制配置', 'Copy config')}
                </button>
              </footer>
              {include && (
                <p className="ca-warning">
                  {t(
                    '复制后请妥善保管剪贴板及个人配置中的明文密钥。',
                    'Keep the key in your clipboard and personal config private.',
                  )}
                </p>
              )}
            </>
          )}
        </section>
        <section className="ca-box ca-probe">
          <h3>
            <PlugZap size={17} />
            {t('连接测试', 'Connection test')}
          </h3>
          {selected && <strong>{selected.name}</strong>}
          {issued ? (
            <p>{t('使用刚签发的密钥。', 'Using the key just issued.')}</p>
          ) : (
            <label>
              {t('临时密钥（可选）', 'Temporary key input (optional)')}
              <div className="ca-secret">
                <input
                  type="password"
                  autoComplete="off"
                  spellCheck={false}
                  value={token}
                  aria-label={t('临时密钥', 'Temporary key')}
                  placeholder="olk_…"
                  maxLength={80}
                  onChange={(e) => setToken(e.target.value)}
                />
                {token && (
                  <button aria-label={t('清除密钥', 'Clear key')} onClick={() => setToken('')}>
                    <X size={14} />
                  </button>
                )}
              </div>
            </label>
          )}
          {key && !valid ? (
            <p className="ca-warning">
              {t('密钥格式或所选客户端前缀不符。', 'Invalid key format or client prefix.')}
            </p>
          ) : (
            <p>
              {!key
                ? t(
                    '无密钥时仅检查站点和匿名拦截。输入后在 120 秒内清除。',
                    'Without a key, only site access and anonymous rejection are checked. Input clears in 120 seconds.',
                  )
                : t(
                    '只验证当前站点的鉴权、工具列表和 hosts_list，不执行服务器命令。',
                    'Tests authentication, tools and hosts_list on this site. No server commands.',
                  )}
            </p>
          )}
          {valid && !canEmbed && !issued && (
            <button onClick={() => void copy('key', key)}>
              <KeyRound size={14} />
              {copied === 'key' ? t('已复制', 'Copied') : t('单独复制密钥', 'Copy key separately')}
            </button>
          )}
          <button disabled={blocked || testing || Boolean(key && !valid)} onClick={() => void test()}>
            {testing ? <LoaderCircle className="ca-spin" size={15} /> : <PlugZap size={15} />}
            {testing ? t('测试中…', 'Testing…') : t('测试连接', 'Test connection')}
          </button>
          {report && (
            <div className="ca-report" data-ok={report.ok} role="status">
              {report.message} · {report.elapsed} ms
            </div>
          )}
        </section>
      </div>
      {error && <p role="alert">{error}</p>}
    </>
  );
}
