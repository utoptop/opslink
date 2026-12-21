// Configuration payloads are generated only on demand. Never persist a resolved template.
export const modes = [
  'Gemini CLI',
  'Antigravity',
  'GPT Actions',
  'Codex',
  'MCP',
  'OpenAI',
  'Gemini',
  'REST',
] as const;
export type Mode = (typeof modes)[number];
export type Translate = (zh: string, en: string) => string;

export function clientMode(name: string): Mode {
  const match = modes.find((m) => name.toLowerCase().includes(m.toLowerCase()));
  if (match) return match;
  if (/gpt/i.test(name)) return 'GPT Actions';
  return 'Gemini CLI';
}

export function template(mode: Mode, origin: string, t: Translate) {
  const mcp = `${origin}/api/v1/client/mcp`;
  const base = `${origin}/api/v1/client`;
  const auth = 'Bearer YOUR_OPSLINK_KEY';
  const json = (obj: object) => JSON.stringify(obj, null, 2);
  if (mode === 'GPT Actions')
    return {
      url: base + '/openapi.json',
      file: 'OpenAPI 3.1',
      text: base + '/openapi.json',
      tip: t(
        '在支持 Actions 的自定义 GPT 中从链接导入，认证选 API Key → Bearer。密钥单独粘贴在认证字段。',
        'Import this URL in a custom GPT that supports Actions. Select API Key → Bearer and paste the key separately.',
      ),
    };
  if (mode === 'Codex')
    return {
      url: mcp,
      file: '~/.codex/config.toml',
      text: `[mcp_servers.opslink]\nurl = "${mcp}"\nbearer_token_env_var = "OPSLINK_API_KEY"`,
      tip: t(
        '合并到个人配置，将密钥设为启动 Codex 时的 OPSLINK_API_KEY 环境变量。',
        'Merge into your config and set OPSLINK_API_KEY in the environment used to launch Codex.',
      ),
    };
  if (mode === 'Gemini CLI' || mode === 'Antigravity' || mode === 'MCP') {
    const server =
      mode === 'Antigravity'
        ? { serverUrl: mcp }
        : { httpUrl: mcp, ...(mode === 'Gemini CLI' ? { trust: false } : {}) };
    return {
      url: mcp,
      file:
        mode === 'Gemini CLI'
          ? '~/.gemini/settings.json'
          : mode === 'Antigravity'
            ? 'mcp_config.json'
            : 'Streamable HTTP',
      text: json({ mcpServers: { opslink: { ...server, headers: { Authorization: auth } } } }),
      tip:
        mode === 'Gemini CLI'
          ? t(
              '合并到个人配置的 mcpServers 后，运行 gemini mcp list 检查连接。',
              'Merge into mcpServers in your settings and check with gemini mcp list.',
            )
          : mode === 'MCP'
            ? t(
                '远程 MCP 客户端使用上方地址并设置 Bearer 认证。示例适用于 httpUrl 格式。',
                'Use this URL with Bearer authentication. The sample uses httpUrl.',
              )
            : t(
                '将 opslink 合并到个人配置的 mcpServers 中，保存后重新加载客户端。',
                'Merge opslink into mcpServers in your personal configuration, then reload the client.',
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
  const useMcp = ['Gemini CLI', 'Antigravity', 'Codex', 'MCP'].includes(mode);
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
