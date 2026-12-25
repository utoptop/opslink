// Configuration payloads are generated only on demand. Never persist a resolved template.
export const modes = [
  'ChatGPT MCP',
  'Antigravity',
  'Claude',
  'Cursor',
  'Codex',
  'Gemini CLI',
  'MCP',
  'GPT Actions',
  'OpenAI',
  'Gemini',
  'REST',
] as const;
export type Mode = (typeof modes)[number];
export type Translate = (zh: string, en: string) => string;

export function clientMode(name: string): Mode {
  const lower = name.toLowerCase();
  if (lower.includes('chatgpt')) return 'ChatGPT MCP';
  if (lower.includes('antigravity')) return 'Antigravity';
  if (lower.includes('claude')) return 'Claude';
  if (lower.includes('cursor')) return 'Cursor';
  if (lower.includes('codex')) return 'Codex';
  if (lower.includes('gemini cli')) return 'Gemini CLI';
  const match = modes.find((m) => lower.includes(m.toLowerCase()));
  if (match) return match;
  if (/gpt/i.test(name)) return 'ChatGPT MCP';
  return 'MCP';
}

export function template(mode: Mode, origin: string, t: Translate) {
  const mcp = `${origin}/mcp`;
  const legacyMcp = `${origin}/api/v1/client/mcp`;
  const base = `${origin}/api/v1/client`;
  const auth = 'Bearer YOUR_OPSLINK_KEY';
  const json = (obj: object) => JSON.stringify(obj, null, 2);

  if (mode === 'ChatGPT MCP') {
    return {
      url: mcp,
      oauthSupported: true,
      file: 'ChatGPT · Connectors / Apps (MCP)',
      text: mcp,
      tip: t(
        '在 ChatGPT → 设置 → 连接器 / Apps（开发者模式）中新建 MCP 连接器，直接粘贴此 URL 并选择 OAuth 认证。点击连接后将自动跳转至 OpsLink 登录与授权页面，无需手动复制密钥。',
        'In ChatGPT → Settings → Connectors / Apps, create an MCP connector, paste this URL, and select OAuth. ChatGPT discovers OAuth 2.1 automatically and opens OpsLink to sign in and authorize.',
      ),
    };
  }
  if (mode === 'Claude') {
    return {
      url: mcp,
      oauthSupported: true,
      file: 'Claude · Custom Connectors (MCP)',
      text: mcp,
      tip: t(
        '在 Claude → Settings → Connectors → Add custom connector 中粘贴此 MCP URL，无需填写 Client ID/Secret，点击 Connect 即可通过标准 OAuth 2.1 登录授权。',
        'Paste this MCP URL into Claude → Settings → Connectors → Add custom connector. OAuth 2.1 + Dynamic Client Registration works automatically on Connect.',
      ),
    };
  }
  if (mode === 'Cursor') {
    return {
      url: mcp,
      oauthSupported: true,
      file: '~/.cursor/mcp.json',
      text: json({ mcpServers: { opslink: { url: mcp } } }),
      tip: t(
        '加入 mcp.json 后无需硬编码密钥，Cursor 将自动通过 OAuth 2.1 打开浏览器完成登录与范围授权；如需使用固定密钥，可改加 headers.Authorization。',
        'Add to mcp.json without hardcoding a key — Cursor opens your browser for OAuth 2.1 login automatically (or add headers.Authorization for static API key auth).',
      ),
    };
  }
  if (mode === 'GPT Actions') {
    return {
      url: base + '/openapi.json',
      oauthSupported: false,
      file: 'OpenAPI 3.1',
      text: base + '/openapi.json',
      tip: t(
        '在旧版 Custom GPT Actions 中从链接导入；认证可选 API Key → Bearer，或选 OAuth（在「OAuth 应用」标签页手动注册客户端）。新版 ChatGPT 推荐直接使用「ChatGPT MCP」。',
        'Import this URL in legacy Custom GPT Actions (Bearer key or manual OAuth client). For modern ChatGPT Connectors, prefer "ChatGPT MCP".',
      ),
    };
  }
  if (mode === 'Codex') {
    return {
      url: mcp,
      oauthSupported: true,
      file: '~/.codex/config.toml',
      text: `[mcp_servers.opslink]\nurl = "${mcp}"\n# OAuth 2.1 direct login (or uncomment static key):\n# bearer_token_env_var = "OPSLINK_API_KEY"`,
      tip: t(
        '支持标准 MCP OAuth 2.1 直接登录（codex mcp login opslink），也可取消注释使用 OPSLINK_API_KEY 静态密钥。',
        'Supports standard MCP OAuth 2.1 login (codex mcp login opslink), or uncomment bearer_token_env_var to use a static OPSLINK_API_KEY.',
      ),
    };
  }
  if (mode === 'Antigravity') {
    return {
      url: mcp,
      oauthSupported: true,
      file: 'mcp_config.json',
      text: json({
        mcpServers: {
          opslink: {
            serverUrl: mcp,
          },
        },
      }),
      tip: t(
        '标准 MCP 直连模式：填入 serverUrl 后点击认证即可自动跳转至 OpsLink 完成 OAuth 2.1 登录与授权；如需固定密钥可添加 headers: { Authorization: "Bearer YOUR_OPSLINK_KEY" }（同时兼容 /api/v1/client/mcp）。',
        'Standard MCP OAuth mode: add serverUrl and click authenticate to sign in directly via OpsLink OAuth 2.1; or add headers.Authorization for a static key (both /mcp and /api/v1/client/mcp are supported).',
      ),
    };
  }
  if (mode === 'Gemini CLI' || mode === 'MCP') {
    const server =
      mode === 'Gemini CLI'
        ? { httpUrl: mcp, trust: false }
        : { url: mcp, headers: { Authorization: auth } };
    return {
      url: mcp,
      oauthSupported: true,
      file: mode === 'Gemini CLI' ? '~/.gemini/settings.json' : 'Streamable HTTP (MCP)',
      text: json({
        mcpServers: {
          opslink: mode === 'Gemini CLI' ? { ...server, headers: { Authorization: auth } } : server,
        },
      }),
      tip:
        mode === 'Gemini CLI'
          ? t(
              '合并到 mcpServers 后运行 gemini mcp list 检查连接；支持 OAuth 2.1 自动发现或 Bearer 密钥（兼容 ' +
                legacyMcp +
                '）。',
              'Merge into mcpServers and run gemini mcp list. Supports OAuth 2.1 discovery or Bearer key (also compatible with ' +
                legacyMcp +
                ').',
            )
          : t(
              '标准 Streamable HTTP MCP 端点：支持 OAuth 2.1 自动发现（RFC 9728 / 8414 / 7591 + PKCE）或直接附带 Bearer 密钥调用。',
              'Standard Streamable HTTP MCP endpoint supporting OAuth 2.1 auto-discovery (RFC 9728 / 8414 / 7591 + PKCE) or static Bearer key.',
            ),
    };
  }
  const url = base + (mode === 'REST' ? '/tools' : '/' + mode.toLowerCase());
  const call = mode === 'REST' ? url + '/hosts_list' : url + '/call';
  const body =
    mode === 'OpenAI'
      ? { type: 'function_call', call_id: 'probe', name: 'hosts_list', arguments: '{}' }
      : mode === 'Gemini'
        ? { functionCall: { name: 'hosts_list', args: {} } }
        : {};
  return {
    url,
    oauthSupported: false,
    file: 'HTTP · JSON',
    text: json({
      definitions: url,
      call,
      headers: { Authorization: auth, 'Content-Type': 'application/json' },
      body,
    }),
    tip: t(
      '这是自建客户端的请求示例。GET definitions 获取工具，再将 body 以 JSON POST 到 call。',
      'For your own integration, GET definitions, then POST body as JSON to call.',
    ),
  };
}

type HostList = { hosts: { host_id: string }[] };
type Catalog = { tools: { name: string }[] };
type Rpc<T> = { result?: T; error?: unknown };
export type Probe = { ok: boolean; message: string; elapsed: number };

// Limit tests to this origin, without cookies or redirects. Never echo gateway errors
// (an upstream page or debug proxy can include sensitive request headers).
export async function probe(
  mode: Mode,
  origin: string,
  key: string,
  expectedId: string,
  signal: AbortSignal,
  t: Translate,
): Promise<Probe> {
  const start = performance.now();
  const result = (message: string, ok = false) => ({
    ok,
    message,
    elapsed: Math.round(performance.now() - start),
  });
  const fail = () =>
    result(
      t(
        '响应与协议不符，请检查代理和站点配置。',
        'Unexpected response. Check the proxy and site configuration.',
      ),
    );
  async function call<T>(path: string, body?: unknown, secret = key): Promise<T> {
    const res = await fetch('/api/v1/client/' + path, {
      credentials: 'omit',
      redirect: 'error',
      mode: 'same-origin',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      signal,
      headers: {
        ...(secret ? { Authorization: 'Bearer ' + secret } : {}),
        ...(body ? { 'Content-Type': 'application/json' } : {}),
        Accept: 'application/json, text/event-stream',
      },
      method: body ? 'POST' : 'GET',
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) throw res.status;
    return res.status === 202 ? (undefined as T) : res.json();
  }
  const useMcp = ['ChatGPT MCP', 'Antigravity', 'Claude', 'Cursor', 'Codex', 'Gemini CLI', 'MCP'].includes(mode);
  const localOnly = origin ? new URL(origin).origin !== location.origin : useMcp;
  const warning = localOnly
    ? t(
        '仅验证当前站点 REST。请核对 server.public_url 并从该地址再测。',
        'Only local REST tested. Check server.public_url and retest from that URL.',
      )
    : '';
  try {
    if (mode === 'GPT Actions' && !localOnly) {
      const schema = await call<{ servers: { url: string }[]; paths: Record<string, unknown> }>(
        'openapi.json',
        undefined,
        '',
      );
      if (schema.servers?.[0]?.url !== origin || !schema.paths?.['/api/v1/client/tools/hosts_list'])
        return fail();
    }
    if (!key) {
      try {
        await call('whoami');
        return fail();
      } catch (e) {
        if (e !== 401) throw e;
        return result(
          [
            warning,
            t(
              '站点可达，匿名访问已拦截。输入密钥验证授权和调用。',
              'Site reachable. Anonymous access blocked. Enter a key to check access and tools.',
            ),
          ]
            .filter(Boolean)
            .join(' '),
        );
      }
    }
    const me = await call<{ key_id: string; host_ids: string[]; tools?: string[] }>('whoami');
    if (expectedId && me.key_id !== expectedId)
      return result(t('密钥和所选客户端不匹配。', 'This key belongs to a different client.'));
    const noDiscovery = Boolean(me.tools?.length && !me.tools.includes('hosts_list'));
    const limited = (catalog: Catalog['tools']) =>
      !catalog?.length || catalog.some((x) => x.name === 'hosts_list')
        ? fail()
        : result(
            [
              warning,
              t(
                '鉴权和工具发现成功。密钥未授权 hosts_list，已跳过主机查询。',
                'Authentication and tool discovery succeeded. Skipped hosts_list because it is outside this policy.',
              ),
            ]
              .filter(Boolean)
              .join(' '),
            !localOnly,
          );
    let tools: Catalog['tools'];
    let hosts: HostList;
    if (useMcp && !localOnly) {
      const rpc = <T>(id: number, method: string, params: object) =>
        call<Rpc<T>>('mcp', { jsonrpc: '2.0', id, method, params });
      const init = await rpc<{ protocolVersion: string }>(1, 'initialize', {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'opslink-check', version: '1.0' },
      });
      if (!init.result?.protocolVersion) return fail();
      await call('mcp', { jsonrpc: '2.0', method: 'notifications/initialized' });
      const listing = await rpc<Catalog>(2, 'tools/list', {});
      if (!listing.result) return fail();
      if (noDiscovery) return limited(listing.result.tools);
      const read = await rpc<{ isError: boolean; structuredContent: HostList }>(3, 'tools/call', {
        name: 'hosts_list',
        arguments: {},
      });
      if (!listing.result || !read.result || read.result.isError) return fail();
      tools = listing.result.tools;
      hosts = read.result.structuredContent;
    } else if (mode === 'OpenAI' && !localOnly) {
      tools = (await call<Catalog>('openai')).tools;
      if (noDiscovery) return limited(tools);
      const event = await call<{ output: string }>('openai/call', {
        type: 'function_call',
        call_id: 'probe',
        name: 'hosts_list',
        arguments: '{}',
      });
      hosts = JSON.parse(event.output);
    } else if (mode === 'Gemini' && !localOnly) {
      tools = (await call<{ tools: { functionDeclarations: Catalog['tools'] }[] }>('gemini')).tools[0]
        .functionDeclarations;
      if (noDiscovery) return limited(tools);
      const event = await call<{ functionResponse: { response: HostList } }>('gemini/call', {
        functionCall: { name: 'hosts_list', args: {} },
      });
      hosts = event.functionResponse.response;
    } else {
      tools = (await call<Catalog>('tools')).tools;
      if (noDiscovery) return limited(tools);
      hosts = await call<HostList>('tools/hosts_list', {});
    }
    if (
      !tools?.some((x) => x.name === 'hosts_list') ||
      !Array.isArray(hosts?.hosts) ||
      !Array.isArray(me.host_ids) ||
      hosts.hosts.length !== me.host_ids.length ||
      !hosts.hosts.every((x) => me.host_ids.includes(x.host_id))
    )
      return fail();
    return result(
      [
        warning,
        t(
          `鉴权与调用成功 · ${tools.length} 个工具 · ${hosts.hosts.length} 台主机`,
          `Access verified · ${tools.length} tools · ${hosts.hosts.length} hosts`,
        ),
      ]
        .filter(Boolean)
        .join(' '),
      !localOnly,
    );
  } catch (e) {
    const messages: Record<number, string> = {
      401: t('密钥无效、已撤销或过期。', 'Invalid, revoked or expired key.'),
      403: t(
        '访问被拒绝，请检查授权范围和 server.public_url。',
        'Access denied. Check scopes and server.public_url.',
      ),
      423: t('密钥有效，但操作需要解锁凭据库。', 'The key is valid. This action needs vault access.'),
      429: t('请求频率过高，请稍后再试。', 'Too many requests. Retry later.'),
    };
    if (typeof e === 'number')
      return result(`HTTP ${e} · ${messages[e] || t('请检查 API 和代理。', 'Check the API and proxy.')}`);
    if (signal.aborted) return result(t('连接超时，请检查网络。', 'Connection timed out.'));
    return fail();
  }
}
