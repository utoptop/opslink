import { useEffect, useState } from 'react';
import { request, ApiError } from '../lib/api';

export type Host = {
  agent: number | null;
  agent_version: string | null;
  ssh_grant?: 'enabled' | 'locked' | null;
  agent_metrics?: { rss_bytes: number | null; cpu_percent: number | null; uptime_secs: number | null } | null;
  cpu_baseline: number | null;
  ram_baseline: number | null;
  id: string;
  name: string;
  cpu: number | null;
  ram: number | null;
  disk: number | null;
  live: boolean;
  time: string | null;
  alerts: number;
  running: number;
  total: number;
  persistent: boolean;
  peak24: number | null;
};
type Summary = {
  hosts: Host[];
  interval: number;
  scheduler: { next_inspection: number | null; next_backup: number | null; active: number };
};

/** Use a single in-flight request. Hidden tabs resume with a fresh sample. */
export function useLivePoll<T>(path: string, delay: (value?: T) => number, visible = true) {
  const [data, set] = useState<T>();
  const [error, fail] = useState('');
  useEffect(() => {
    if (!visible) return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number | undefined;
    let loading = false;
    async function sync() {
      window.clearTimeout(timer);
      if (loading || signal.aborted || document.hidden || !navigator.onLine) return;
      loading = true;
      let value: T | undefined;
      try {
        value = await request<T>(path, { signal });
        if (!signal.aborted) {
          set(value);
          fail('');
        }
      } catch (e) {
        if (!signal.aborted) {
          set(undefined);
          fail(e instanceof Error ? e.message : String(e));
          if (e instanceof ApiError && e.status === 401) location.reload();
        }
      } finally {
        loading = false;
        if (!signal.aborted && !document.hidden) timer = window.setTimeout(sync, delay(value));
      }
    }
    void sync();
    window.addEventListener('online', sync);
    document.addEventListener('visibilitychange', sync);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
      window.removeEventListener('online', sync);
      document.removeEventListener('visibilitychange', sync);
    };
  }, [visible, path, delay]);
  return { data, error };
}

const statusDelay = () => 8000;
export function useLive(visible = true) {
  return useLivePoll<Summary>('/ops/status', statusDelay, visible);
}
