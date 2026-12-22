import { useInventory } from './useInventory';
import { useState, useCallback } from 'react';
import {
  ArrowRight,
  Boxes,
  Container,
  Database,
  FolderPlus,
  Globe,
  HardDrive,
  Network,
  Plus,
  Server,
} from 'lucide-react';
import {
  Form,
  Sheet,
  Notice,
  Status,
  Empty,
  GroupSelect,
  date,
  value,
  words,
  post,
  useRead,
  useGet,
  useText,
  useWorkspace,
  type Group,
} from './shared';

type Host = {
  host_id: string;
  name: string;
  group_id: string;
  sampled_at?: number | string;
  age_secs?: number;
  freshness: string;
  collection_status: string;
  cpu_percent?: number;
  mem_used_percent?: number;
  disk_max_percent?: number;
};
export type Asset = {
  id: string;
  group_id: string;
  kind: string;
  name: string;
  external_id: string;
  state: string;
  labels: string[];
  version: number;
  updated: number;
  deleted?: boolean;
};
type Edge = { source: string; target: string; relation: string; confirmed: boolean };
export type Inventory = { items: Asset[]; cursor: number; more: boolean; edges: Edge[]; shared: string[] };
const kinds = [
  'service',
  'application',
  'terminal',
  'dns',
  'database',
  'domain',
  'proxy',
  'compose',
  'container',
  'ip',
  'storage',
  'host',
];
const relations = ['depends_on', 'runs_on', 'routes_to', 'resolves_to', 'uses'];

type Modal =
  | { kind: 'update' | 'delete' | 'versions'; asset: Asset }
  | { kind: 'group' | 'add' | 'link' }
  | { kind: 'binding'; asset: Asset }
  | { kind: 'remove' | 'confirm'; edge: Edge };
function Mark({ kind }: { kind: string }) {
  const Icon =
    kind === 'host'
      ? Server
      : kind === 'container'
        ? Container
        : kind === 'database'
          ? Database
          : kind === 'domain'
            ? Globe
            : kind === 'storage'
              ? HardDrive
              : kind === 'ip'
                ? Network
                : Boxes;
  return (
    <span className="ws-mark">
      <Icon size={18} />
    </span>
  );
}
function Load({ label, n }: { label: string; n?: number }) {
  const pct = typeof n === 'number' && Number.isFinite(n) ? Math.min(100, Math.max(n, 0)) : null;
  return (
    <div className="ws-load">
      <span>
        {label}
        <strong>{pct != null ? pct.toFixed(1) + '%' : '—'}</strong>
      </span>
      <div>
        <i data-high={pct != null && pct >= 85} style={{ width: (pct ?? 0) + '%' }} />
      </div>
    </div>
  );
}
export function Monitor() {
  const { space } = useWorkspace();
  const t = useText();
  const snapshot = useRead<{ hosts: Host[] }>('/monitor');
  const [search, set] = useState('');
  const hosts =
    snapshot?.data?.hosts.filter((h) => h.name.toLowerCase().includes(search.toLowerCase())) || [];
  const [n, limit] = useState(50);
  return (
    <section className="ws-card">
      <div className="ws-head">
        <h2>{t('主机监测', 'Host monitor')}</h2>
        <input
          type="search"
          placeholder={t('筛选主机…', 'Filter hosts…')}
          value={search}
          onChange={(e) => {
            set(e.target.value);
            limit(50);
          }}
        />
      </div>
      <Notice snapshot={snapshot} />
      {snapshot?.data && !hosts.length && (
        <Empty>
          {t(
            '没有匹配的主机。请检查空间内已共享的主机和资源组。',
            'No matching hosts. Check host sharing and group permissions.',
          )}
        </Empty>
      )}
      {hosts.slice(0, n).map((h) => (
        <div className="ws-host" key={h.host_id + h.group_id}>
          <div>
            <h3>{h.name}</h3>
            <small>{space.groups.find((g) => g.id === h.group_id)?.name}</small>
          </div>
          <div className="ws-row">
            <Status value={h.freshness} />
            {h.collection_status && h.collection_status !== 'ok' && h.collection_status !== h.freshness && (
              <Status value={h.collection_status} />
            )}
          </div>
          <Load label="CPU" n={h.cpu_percent} />
          <Load label="RAM" n={h.mem_used_percent} />
          <Load label={t('磁盘', 'Disk')} n={h.disk_max_percent} />
          <div>
            <p>{date(h.sampled_at)}</p>
            <small>{h.age_secs != null ? h.age_secs + ' s ' + t('前', 'ago') : '—'}</small>
          </div>
        </div>
      ))}
      {hosts.length > n && <button onClick={() => limit(n + 50)}>{t('显示更多', 'Show more')}</button>}
    </section>
  );
}
function Versions({ asset, close }: { asset: Asset; close: () => void }) {
  const t = useText();
  const snapshot = useRead<{
    items: { rev: number; config: unknown; created: number; plan_id: string }[];
    last_observation?: { sampled_at: string; checks: unknown };
  }>('/versions/' + encodeURIComponent(asset.id));
  const seen = snapshot?.data?.last_observation;
  return (
    <Sheet title={t('配置版本', 'Versions') + ' · ' + asset.name} close={close}>
      <Notice snapshot={snapshot} />
      {seen && (
        <>
          <h3>
            {t('上次观测', 'Observed')} · {date(seen.sampled_at)}
          </h3>
          <pre>{JSON.stringify(seen.checks, null, 2)}</pre>
        </>
      )}
      {snapshot?.data && !snapshot.data.items.length && (
        <Empty>{t('暂无版本记录', 'No configuration versions')}</Empty>
      )}
      {snapshot?.data?.items.map((x) => (
        <details key={x.rev}>
          <summary>
            v{x.rev} · {date(x.created)}
          </summary>
          <small>{x.plan_id}</small>
          <pre>{JSON.stringify(x.config, null, 2)}</pre>
        </details>
      ))}
    </Sheet>
  );
}
type Client = {
  id: string;
  name: string;
  hint: string;
  revoked?: number;
  disabled?: boolean;
  scopes: string[];
  host_ids: string[];
  expires: number;
};
function Binding({ asset, close }: { asset: Asset; close: () => void }) {
  const { url } = useWorkspace();
  const t = useText();
  const snapshot = useGet<{ keys: Client[] }>('/clients', 0);
  const keys =
    snapshot?.data?.keys.filter(
      (k) =>
        !k.revoked &&
        !k.disabled &&
        k.scopes.every((s) => ['diagnose', 'monitor'].includes(s)) &&
        k.scopes.includes('diagnose') &&
        k.host_ids.includes(asset.external_id) &&
        k.expires * 1000 > Date.now(),
    ) || [];
  return (
    <Form
      title={t('关联诊断授权', 'Diagnostic grant') + ' · ' + asset.name}
      close={close}
      submit={(f) =>
        post(url + '/bindings', {
          resource_id: asset.id,
          key_id: value(f, 'key') === '-' ? '' : value(f, 'key'),
        })
      }
    >
      <p>
        {t(
          '仅支持此主机已获后台独立运行授权的只读密钥。关联后，已批准的诊断可在凭据库锁定时运行。',
          'Use an unattended read-only key for this host. Approved checks can run with the vault locked.',
        )}
      </p>
      <Notice snapshot={snapshot} />
      <label>
        {t('诊断密钥', 'Diagnostic key')}
        <select name="key" required defaultValue="">
          <option value="" disabled>
            {t('选择密钥', 'Select a key')}
          </option>
          {keys.map((k) => (
            <option key={k.id} value={k.id}>
              {k.name} · {k.hint}
            </option>
          ))}
          <option value="-">{t('移除关联', 'Remove binding')}</option>
        </select>
      </label>
    </Form>
  );
}
function Register({ close, admin }: { close: () => void; admin: boolean }) {
  const { url, space } = useWorkspace();
  const t = useText();
  const [kind, select] = useState('service');
  const [id, pick] = useState('');
  const snapshot = useGet<{ id: string; name: string }[]>(kind === 'host' && admin ? '/hosts' : null, 0);
  const host = snapshot?.data?.find((h) => h.id === id);
  return (
    <Form
      title={t('登记资源', 'Register resource')}
      close={close}
      submit={(f) =>
        post(url + '/resources', {
          name: value(f, 'name'),
          kind,
          external_id: value(f, 'external_id'),
          group_id: value(f, 'group_id'),
          labels: words(value(f, 'labels')),
        })
      }
    >
      <GroupSelect />
      <label>
        {t('资源类型', 'Resource type')}
        <select value={kind} onChange={(e) => select(e.target.value)}>
          {kinds
            .filter((k) => k !== 'host' || admin)
            .map((k) => (
              <option key={k}>{k}</option>
            ))}
        </select>
      </label>
      {kind === 'host' ? (
        <>
          <p>
            {t(
              '共享后，具备该组读取权限的成员和服务账户可见此主机及其监控数据。',
              'Shares the host and monitoring data with authorized identities in this group.',
            )}{' '}
            · {space.name}
          </p>
          <Notice snapshot={snapshot} />
          <label>
            {t('共享主机', 'Share host')}
            <select required name="external_id" value={id} onChange={(e) => pick(e.target.value)}>
              <option value="">{t('选择主机', 'Select host')}</option>
              {snapshot?.data?.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.name}
                </option>
              ))}
            </select>
          </label>
        </>
      ) : (
        <label>
          {t('外部 ID', 'External ID')}
          <input required name="external_id" maxLength={128} />
        </label>
      )}
      <label>
        {t('名称', 'Name')}
        <input
          required
          key={host?.id}
          readOnly={kind === 'host'}
          defaultValue={host?.name}
          name="name"
          maxLength={64}
        />
      </label>
      <label>
        {t('标签（逗号分隔）', 'Labels, comma separated')}
        <input name="labels" />
      </label>
    </Form>
  );
}
function GroupCard({ g, count }: { g: Group; count: number }) {
  return (
    <div>
      <h3>
        {g.name}
        <span>{count}</span>
      </h3>
      <small>
        {g.project} · {g.environment}
      </small>
    </div>
  );
}
export function Assets({ graph }: { graph: boolean }) {
  const { space, url, auth, can } = useWorkspace();
  const t = useText();
  const [history, pages] = useState([0]);
  const [limit, expand] = useState(60);
  const [q, search] = useState(''),
    [g, select] = useState('');
  const [dialog, show] = useState<Modal>();
  const close = useCallback(() => show(undefined), []);
  const snapshot = useInventory(history[history.length - 1], close);
  const data = snapshot?.data;
  const items = (data?.items || []).filter((x) => !x.deleted);
  const map = new Map(items.map((x) => [x.id, x]));
  const groups = new Map(space.groups.map((x) => [x.id, x]));
  const visible = items.filter(
    (x) =>
      (!g || g === x.group_id) &&
      [x.name, x.kind, x.external_id, ...x.labels].join(' ').toLowerCase().includes(q.toLowerCase()),
  );
  const ids = new Set(visible.map((x) => x.id));
  const edges = data?.edges.filter((e) => (!g && !q) || ids.has(e.source) || ids.has(e.target)) || [];
  const manage = can('inventory.manage');
  const admin = auth.role === 'admin' && !auth.workspace_only;

  function node(id: string) {
    const asset = map.get(id);
    return (
      <div className="ws-node">
        <Mark kind={asset?.kind || ''} />
        <div>
          <h3>
            {asset?.name || id}
            {data?.shared.includes(id) && <code>{t('共享依赖', 'Shared')}</code>}
          </h3>
          <small>
            {asset?.kind} {asset && groups.get(asset.group_id)?.name}
          </small>
        </div>
      </div>
    );
  }
  return (
    <>
      {!graph && (
        <section className="ws-card">
          <div className="ws-head">
            <h2>{t('资源组', 'Resource groups')}</h2>
            {manage && (
              <button onClick={() => show({ kind: 'group' })}>
                <FolderPlus size={15} />
                {t('新建资源组', 'New group')}
              </button>
            )}
          </div>
          {space.groups.length ? (
            <>
              <p>
                {t(
                  '按项目与环境隔离。数量统计限当前页。',
                  'Grouped by project and environment. Counts refer to this page.',
                )}
              </p>
              <div className="ws-tiles">
                {space.groups.map((group) => (
                  <GroupCard
                    key={group.id}
                    g={group}
                    count={items.filter((x) => x.group_id === group.id).length}
                  />
                ))}
              </div>
            </>
          ) : (
            <Empty>{t('请先为项目创建资源组。', 'Create a group for your project first.')}</Empty>
          )}
        </section>
      )}
      <section className="ws-card">
        <div className="ws-head">
          <div className="ws-row">
            <input
              type="search"
              placeholder={t('筛选本页…', 'Filter page…')}
              value={q}
              onChange={(e) => search(e.target.value)}
            />
            <select
              aria-label={t('按资源组筛选', 'Filter group')}
              value={g}
              onChange={(e) => select(e.target.value)}
            >
              <option value="">{t('全部资源组', 'All groups')}</option>
              {space.groups.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name}
                </option>
              ))}
            </select>
          </div>
          {manage && (
            <button
              className="ws-primary"
              disabled={graph ? items.length < 2 : !space.groups.length}
              onClick={() => show({ kind: graph ? 'link' : 'add' })}
            >
              <Plus size={15} />
              {graph ? t('添加依赖', 'Link resources') : t('登记资源', 'Register resource')}
            </button>
          )}
        </div>
        <Notice snapshot={snapshot} />
        {data && (
          <small>
            {snapshot?.live ? t('实时订阅中', 'Live updates') : t('分页同步', 'Paged updates')} ·{' '}
            {graph ? edges.length : visible.length}
          </small>
        )}
        {data && !(graph ? edges : visible).length && (
          <Empty>
            {graph
              ? t('暂无依赖。先登记两个资源，再关联业务关系。', 'Register two resources before linking them.')
              : t('当前页没有匹配资源。', 'No matching resources on this page.')}
          </Empty>
        )}
        {!graph &&
          visible.slice(0, limit).map((x) => (
            <div className="ws-line" key={x.id}>
              <Mark kind={x.kind} />
              <div className="ws-grow">
                <h3>
                  {x.name}
                  <code>{x.kind}</code>
                  <Status value={x.state} />
                </h3>
                <p>
                  {groups.get(x.group_id)?.name} · {x.external_id}
                </p>
                <div className="ws-row">
                  {x.labels.map((l) => (
                    <code key={l}>{l}</code>
                  ))}
                </div>
              </div>
              <small>
                {date(x.updated)} · v{x.version}
              </small>
              <div className="ws-row">
                {can('plan.read') && (
                  <button onClick={() => show({ kind: 'versions', asset: x })}>
                    {t('版本', 'Versions')}
                  </button>
                )}
                {!x.id.startsWith('legacy:') && !x.kind.startsWith('cloud_') && manage && (
                  <>
                    {x.kind !== 'host' && (
                      <button onClick={() => show({ kind: 'update', asset: x })}>{t('编辑', 'Edit')}</button>
                    )}
                    {(x.kind !== 'host' || (admin && space.kind === 'team')) && (
                      <button onClick={() => show({ kind: 'delete', asset: x })}>
                        {x.kind === 'host' ? t('取消共享', 'Unshare') : t('移除', 'Remove')}
                      </button>
                    )}
                  </>
                )}
                {can('policy.manage') && admin && x.kind === 'host' && (
                  <button onClick={() => show({ kind: 'binding', asset: x })}>
                    {t('诊断授权', 'Grant')}
                  </button>
                )}
              </div>
            </div>
          ))}
        {graph &&
          edges.slice(0, limit).map((e) => (
            <div className="ws-edge" key={[e.source, e.relation, e.target].join(':')}>
              {node(e.source)}
              <div>
                <small>{e.relation}</small>
                <span>
                  <ArrowRight size={16} />
                </span>
              </div>
              {node(e.target)}
              <div className="ws-row">
                <Status value={e.confirmed ? 'confirmed' : 'suggested'} />
                {manage && (
                  <>
                    {!e.confirmed && (
                      <button onClick={() => show({ kind: 'confirm', edge: e })}>
                        {t('核实', 'Verify')}
                      </button>
                    )}
                    <button onClick={() => show({ kind: 'remove', edge: e })}>{t('移除', 'Remove')}</button>
                  </>
                )}
              </div>
            </div>
          ))}
        {!graph && visible.length > limit && (
          <button onClick={() => expand(limit + 60)}>{t('显示更多资源', 'More resources')}</button>
        )}
        {graph && edges.length > limit && (
          <button onClick={() => expand(limit + 60)}>{t('显示更多依赖', 'More dependencies')}</button>
        )}
        {data && (
          <div className="ws-actions">
            <small>
              {t('第', 'Page')} {history.length} · {items.length}
            </small>
            <button disabled={history.length < 2} onClick={() => pages(history.slice(0, -1))}>
              {t('上一页', 'Previous')}
            </button>
            <button disabled={!data.more} onClick={() => pages([...history, data.cursor])}>
              {t('下一页', 'Next')}
            </button>
          </div>
        )}
      </section>
      {dialog?.kind === 'versions' && <Versions asset={dialog.asset} close={close} />}
      {(dialog?.kind === 'update' || dialog?.kind === 'delete') && (
        <Form
          title={
            dialog.asset.name +
            ' · ' +
            (dialog.kind === 'update' ? t('编辑资源', 'Edit resource') : t('移除资源', 'Remove resource'))
          }
          close={close}
          danger={dialog.kind === 'delete'}
          submit={(f) =>
            post(url + '/resources', {
              id: dialog.asset.id,
              kind: dialog.asset.kind,
              version: dialog.asset.version,
              ...(dialog.kind === 'delete'
                ? { remove: true }
                : { name: value(f, 'name'), labels: words(value(f, 'labels')) }),
            })
          }
        >
          {dialog.kind === 'update' ? (
            <>
              <label>
                {t('资源名称', 'Resource name')}
                <input required name="name" defaultValue={dialog.asset.name} />
              </label>
              <label>
                {t('标签', 'Labels')}
                <input name="labels" defaultValue={dialog.asset.labels.join(', ')} />
              </label>
            </>
          ) : (
            <p>
              {t(
                '从本空间移除登记记录及关联关系。相关计划可能失效，不会删除实际主机或远程资源。',
                'Remove this workspace record and its links. Related plans may be invalidated. Remote resources remain unchanged.',
              )}
            </p>
          )}
        </Form>
      )}
      {dialog?.kind === 'binding' && <Binding asset={dialog.asset} close={close} />}
      {dialog?.kind === 'add' && (
        <Register admin={admin && space.kind !== 'personal' && space.role === 'owner'} close={close} />
      )}
      {dialog?.kind === 'group' && (
        <Form
          title={t('新建资源组', 'New group')}
          close={close}
          submit={(f) =>
            post(url + '/groups', {
              name: value(f, 'name'),
              project: value(f, 'project'),
              environment: value(f, 'environment'),
            })
          }
        >
          <label>
            {t('资源组名称', 'Group name')}
            <input name="name" maxLength={48} required />
          </label>
          <label>
            {t('项目', 'Project')}
            <input name="project" maxLength={48} required />
          </label>
          <label>
            {t('环境', 'Environment')}
            <select name="environment">
              {['development', 'test', 'production'].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </label>
        </Form>
      )}
      {dialog?.kind === 'link' && (
        <Form
          title={t('添加依赖', 'Link resources')}
          close={close}
          submit={(f) =>
            post(url + '/links', {
              source: value(f, 'source'),
              target: value(f, 'target'),
              relation: value(f, 'relation'),
              confirmed: f.has('confirmed'),
            })
          }
        >
          {['source', 'target'].map((name, i) => (
            <label key={name}>
              {i ? t('目标资源', 'Target') : t('来源资源', 'Source')}
              <select required name={name} defaultValue={items[i]?.id}>
                {items.map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.name} · {x.kind}
                  </option>
                ))}
              </select>
            </label>
          ))}
          <label>
            {t('关系', 'Relation')}
            <select name="relation">
              {relations.map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
          </label>
          <label className="ws-check">
            <input type="checkbox" name="confirmed" />
            {t('已人工核实', 'Manually verified')}
          </label>
        </Form>
      )}
      {dialog && 'edge' in dialog && (
        <Form
          title={dialog.kind === 'remove' ? t('移除关联', 'Unlink') : t('核实依赖', 'Verify link')}
          close={close}
          danger={dialog.kind === 'remove'}
          submit={() =>
            post(url + '/links', {
              source: dialog.edge.source,
              target: dialog.edge.target,
              relation: dialog.edge.relation,
              confirmed: true,
              remove: dialog.kind === 'remove',
            })
          }
        >
          <p>
            {map.get(dialog.edge.source)?.name || dialog.edge.source} → {dialog.edge.relation} →{' '}
            {map.get(dialog.edge.target)?.name || dialog.edge.target}
          </p>
        </Form>
      )}
    </>
  );
}
