import { useEffect, useRef, useState } from 'react';
import { request } from '../lib/api';
import { useI18n } from '../lib/i18n';

export type Kind = 'github';
export type KeyInfo = {
  id: string;
  kind: Kind;
  label: string;
  version: number;
  updated: number;
  verified: number | null;
  status?: 'verified' | 'unverified' | 'disabled' | 'expired' | 'error';
  oauth?: boolean;
  app?: boolean;
  auth_kind?: 'pat' | 'oauth' | 'github_app';
  purpose?: string;
  github_login?: string;
  account_type?: string;
  scopes?: string[];
  private_repos_access?: boolean;
  orgs?: string[];
  last_error?: string | null;
  verified_at?: number | null;
  unattended_keys_count?: number;
};
export type Source = {
  repo: string;
  git_ref: string;
  manifest: string;
  action: 'pull' | 'compose';
  host_id: string;
  key_id: string | null;
};
export type Plan = {
  id: string;
  project: string;
  revision: string;
  fingerprint: string;
  checks?: { total: number; security: number; sha: string };
};
export type Release = Source &
  Omit<Plan, 'fingerprint'> & {
    actor: string;
    created: number;
    job: number | null;
    status: string;
    report: string;
    service_id?: string | null;
  };
export type Installation = { id: number; login: string; selection: 'all' | 'selected' };
export type AppConfig = {
  app_id?: string | null;
  enabled: boolean;
  slug?: string | null;
  install_url: string | null;
  installations: Installation[];
};
export type GithubSsoSummary = {
  configured: boolean;
  linked_users: { username: string; linked_at: number }[];
  purpose: string;
  grants_repo_access: boolean;
  note: string;
};
export type Overview = {
  github_app?: AppConfig;
  github_sso?: GithubSsoSummary;
  keys: KeyInfo[];
  releases: Release[];
};
type Entry = { id: string; name: string; version: number };
export type Project = Entry & { description: string };
export type Environment = Entry & { project_id: string };
export type Service = Entry & Source & { environment_id: string };
export type Catalog = {
  github?: { can_create: boolean; source: 'none' | 'file' | 'vault'; origin: string };
  projects: Project[];
  environments: Environment[];
  services: Service[];
};
export type Act = (work: () => Promise<void>) => Promise<void>;
export type Mutation = { busy: boolean; act: Act; tell: (s: string) => void };
export const post = <T>(path: string, data: unknown = {}, method = 'POST') =>
  request<T>('/projects' + path, { method, body: JSON.stringify(data) });
export const message = (err: unknown) => (err instanceof Error ? err.message : String(err));
export const date = (v: number) =>
  new Date(v * 1000).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
export const pathOf = (r: Pick<Plan, 'project' | 'id'>) => '~/.opslink/projects/' + r.project + '/' + r.id;
export const url = (repo: string, sha: string) => 'https://github.com/' + repo + '/tree/' + sha;
export const useText = () => {
  const zh = useI18n().locale === 'zh';
  return (c: string, e: string) => (zh ? c : e);
};
export function keyType(key: KeyInfo) {
  if (key.app) return 'GitHub App';
  if (key.oauth) return 'OAuth';
  return 'GitHub PAT';
}
export const pickSource = (s: Source): Source => ({
  host_id: s.host_id,
  key_id: s.key_id || null,
  repo: s.repo,
  git_ref: s.git_ref,
  action: s.action,
  manifest: s.manifest,
});
export function useProjects() {
  const [data, setData] = useState<Overview>({ keys: [], releases: [] });
  const [catalog, setCatalog] = useState<Catalog>({ projects: [], environments: [], services: [] });
  const [loadError, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [seq, setSeq] = useState(0);
  const refresh = () => setSeq((s) => s + 1);
  const [problem, fail] = useState('');
  const [notice, tell] = useState('');
  const [busy, setBusy] = useState(false);
  const running = useRef(false);
  const clear = () => {
    tell('');
    fail('');
  };
  const act: Act = async (work) => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    clear();
    try {
      await work();
    } catch (e) {
      fail(message(e));
    } finally {
      setBusy(false);
      running.current = false;
      refresh();
    }
  };
  // Recurring requests never overlap. No release polling while the tab is hidden.
  useEffect(() => {
    const ctrl = new AbortController();
    let timer: number | undefined,
      pending = false,
      first = true,
      active = false;
    const load = async () => {
      if (pending || ctrl.signal.aborted) return;
      if (timer !== undefined) clearTimeout(timer);
      pending = true;
      try {
        const [overview, inventory] = await Promise.all([
          request<Overview>('/projects', { signal: ctrl.signal }),
          first ? request<Catalog>('/projects/catalog', { signal: ctrl.signal }) : undefined,
        ]);
        if (ctrl.signal.aborted) return;
        if (inventory) setCatalog(inventory);
        setData(overview);
        active = overview.releases.some((r) => r.status === 'running');
        first = false;
        setError('');
      } catch (err) {
        if (!ctrl.signal.aborted) setError(message(err));
      } finally {
        pending = false;
        if (!ctrl.signal.aborted) {
          setLoading(false);
          if (active && !document.hidden) timer = window.setTimeout(load, 3500);
        }
      }
    };
    const visibility = () => {
      if (document.hidden) {
        if (timer !== undefined) clearTimeout(timer);
      } else void load();
    };
    document.addEventListener('visibilitychange', visibility);
    void load();
    return () => {
      ctrl.abort();
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, [seq]);
  return { data, catalog, loading, loadError, problem, notice, busy, refresh, clear, act, tell, fail };
}
