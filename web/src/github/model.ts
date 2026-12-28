import { useEffect, useState } from 'react';
import { ApiError, request } from '../lib/api';
import type { AppConfig, GithubSsoSummary, KeyInfo } from '../components/projectModel';

export type Account = KeyInfo & {
  account_id: string;
  auth_kind: 'pat' | 'github_app' | 'oauth';
  status: 'verified' | 'unverified' | 'disabled' | 'expired' | 'error';
  github_id?: number;
  avatar_url?: string;
  app_id?: string | null;
  installation_id?: number | null;
  repository_selection?: string;
  permissions?: Record<string, string>;
  rate_limit_remaining?: number;
  rate_limit_limit?: number;
  rate_limit_reset?: number;
  expires_at?: number;
};
export type GitHubApp = {
  app_id: string;
  slug: string;
  client_id: string;
  visibility: 'private' | 'public' | 'unknown';
  source: 'file' | 'legacy' | 'vault';
  install_url: string | null;
  permissions: Record<string, string>;
  webhook_configured: boolean;
  version: number;
};
export type AppCheck = Pick<GitHubApp, 'slug' | 'permissions'> & { changed: boolean };
export type Accounts = {
  accounts: Account[];
  github_app?: AppConfig;
  github_apps?: GitHubApp[];
  sso?: GithubSsoSummary;
};
export type Capability = {
  name: string;
  description: string;
  method: string;
  path: string;
  risk: 'read' | 'write' | 'admin' | 'danger';
};
// Route app writes by the installation identity and its actual token permissions,
// never by the repository list filter or the registering app's manifest.
export function accountCatalog(account: Account, operations: Capability[]) {
  if (account.auth_kind !== 'github_app') return operations;
  const granted = ['administration', 'repository_creation'].some((key) =>
    ['admin', 'write'].includes(account.permissions?.[key] || ''),
  );
  return operations.filter(({ name }) => {
    if (name !== 'repos.create' && name !== 'orgs.create_repo') return true;
    if (!granted || !account.github_id || !account.github_login) return false;
    return account.account_type === (name === 'repos.create' ? 'User' : 'Organization');
  });
}
export type Obj = Record<string, unknown>;
export type Query = {
  operation: string;
  owner?: string;
  repo?: string;
  page?: number;
  per_page?: number;
  params?: Obj;
  body?: Obj;
};
export type Repo = {
  owner: string;
  repo: string;
  branch: string;
  private: boolean;
  disabled: boolean;
};
export type Result = {
  data: unknown;
  meta: { status: number; trace_id?: string; has_more?: boolean; rate_limit_remaining?: number };
};
export type Plan = Query & {
  account_id: string;
  id: string;
  digest: string;
  method: string;
  path: string;
  risk: string;
  actor?: string;
  created_at?: number;
  expires_at: number;
  status: string;
  trace_id?: string;
  reviewer?: string;
  job_id?: number;
  result_status?: number;
};
export type Scope = {
  account: Account;
  revision: number;
  catalog: Capability[];
  repository?: Repo;
  open: (query: Query) => void;
  refresh: () => void;
};
export type Text = (zh: string, en: string) => string;
export const accountPath = (id: string) => '/github/accounts/' + encodeURIComponent(id);
export const time = (value?: number | string | null) => {
  if (!value) return '—';
  const date = new Date(typeof value === 'number' ? value * 1000 : value);
  return isNaN(date.valueOf()) ? '—' : date.toLocaleString();
};
export const errorText = (e: unknown) =>
  e instanceof ApiError ? e.code + ' · ' + e.message : e instanceof Error ? e.message : String(e);
export function object(value: unknown): Obj {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Obj) : {};
}
export function str(value: unknown): string {
  return typeof value === 'string' || typeof value === 'number' ? String(value) : '';
}
export function list(value: unknown): Obj[] {
  if (Array.isArray(value)) return value.map(object);
  const row = object(value);
  for (const key of ['repositories', 'items', 'workflow_runs', 'workflows', 'jobs', 'files', 'packages']) {
    const items = row[key];
    if (Array.isArray(items)) return items.map(object);
  }
  return [];
}
export function githubLink(value: unknown) {
  try {
    const url = new URL(str(value));
    if (url.origin === 'https://github.com' && !url.username && !url.password) return url.href;
  } catch {
    /* Malformed upstream URLs stay inert. */
  }
}
export function decodeFile(content: unknown) {
  try {
    if (typeof content !== 'string' || content.length > 1_500_000) return;
    const bytes = Uint8Array.from(atob(content), (c) => c.charCodeAt(0));
    if (bytes.includes(0)) return;
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    /* Binary or incomplete data must never be submitted back as text. */
  }
}
export function encodeFile(content: string) {
  let raw = '';
  for (const b of new TextEncoder().encode(content)) raw += String.fromCharCode(b);
  return btoa(raw);
}

// Drop stale responses, including the render before a new account's effect runs.
// Only read operations go through this hook; mutations must be explicit.
export function useRead<T>(path: string | null, revision = 0, query?: Query & { account_id: string }) {
  const body = query && JSON.stringify(query);
  const key = JSON.stringify([path, revision, body]);
  const [state, setState] = useState<{ key: string; value?: T; error?: string }>();
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    const signal = controller.signal;
    const timer = setTimeout(() => {
      controller.abort();
      setState({ key, error: 'HTTP 408 · Request timeout' });
    }, 35000);
    request<T>(path, { signal, method: body ? 'POST' : 'GET', body })
      .then((value) => {
        if (!signal.aborted) setState({ key, value });
      })
      .catch((err) => {
        if (!signal.aborted) setState({ key, error: errorText(err) });
      })
      .finally(() => clearTimeout(timer));
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [path, body, key]);
  return {
    value: state?.key === key ? state.value : undefined,
    error: state?.key === key ? state.error : undefined,
    loading: Boolean(path && state?.key !== key),
  };
}
export function useOp(scope: Scope, query: Query | null) {
  const allowed =
    query && scope.catalog.some((item) => item.name === query.operation && item.risk === 'read');
  const read = useRead<Result>(
    allowed ? '/github/operations' : null,
    scope.revision,
    allowed ? { account_id: scope.account.id, ...query } : undefined,
  );
  return { ...read, unsupported: Boolean(query && !allowed) };
}
export function target(repository?: Repo) {
  return repository ? { owner: repository.owner, repo: repository.repo } : {};
}
