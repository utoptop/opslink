import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { api } from '../lib/api';
import type { FleetHistoryResponse, FleetSummaryResponse, TimeRangeKey } from '../types';

// A cache-only read cannot prove that an earlier collection error has cleared.
function keepFailures(previous: FleetSummaryResponse | null, current: FleetSummaryResponse) {
  if (!previous?.hosts.some((h) => h.error)) return current;
  const byId = new Map(previous.hosts.map((h) => [h.host_id, h]));
  return {
    ...current,
    hosts: current.hosts.map((h) => {
      const old = byId.get(h.host_id);
      if (
        old?.error &&
        !h.error &&
        !h.collection_status &&
        old.snapshot?.sampled_at === h.snapshot?.sampled_at
      )
        return { ...h, error: old.error };
      return h;
    }),
  };
}

function mergeHistory(previous: FleetHistoryResponse | null, current: FleetHistoryResponse) {
  if (!previous || previous.range !== current.range) return current;
  const since = Date.parse(current.generated_at) - 900000;
  const byId = new Map(previous.hosts.map((h) => [h.host_id, h.points]));
  return {
    ...current,
    hosts: current.hosts.map((host) => {
      const points = new Map(
        [...(byId.get(host.host_id) ?? []), ...host.points]
          .map((p) => [Date.parse(p.sampled_at), p] as const)
          .filter(([stamp]) => stamp >= since),
      );
      return {
        ...host,
        points: [...points]
          .sort(([a], [b]) => a - b)
          .slice(-180)
          .map(([, p]) => p),
      };
    }),
  };
}

export type FleetSession = {
  last: FleetSummaryResponse | null;
  serverOffset: number;
};

// Bound the number of samples per host. At the longest span this gives
// roughly one point every three hours without fetching raw daily samples.
export function archivePlan(range: TimeRangeKey) {
  if (range === '7d' || range === '14d' || range === '30d') {
    return { limit: range === '30d' ? 240 : 168, refreshMs: 5 * 60_000 };
  }
  return null;
}

// Keep one preview inside the unlocked workspace only. Do not put server data
// in browser storage. All requests are aborted on lock, unmount or scope change.
export function useFleetData(
  enabled: boolean,
  range: TimeRangeKey,
  reconnect: number,
  session: FleetSession,
  chartHost: string | null,
) {
  const [summary, setSummary] = useState(() => session.last);
  const [history, setHistory] = useState<FleetHistoryResponse | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [historyBusy, setHistoryBusy] = useState(false);
  const [historyError, setHistoryError] = useState(false);
  const archiveLoaded = useRef(0);
  const notifySample = useRef<((s: FleetSummaryResponse) => void) | null>(null);
  const [initial, setInitial] = useState(true);
  const [summaryError, setSummaryError] = useState(false);
  const [manual, refresh] = useState(0);
  const handled = useRef(0);
  const [serverNow, setServerNow] = useState(() => Date.now() + session.serverOffset);

  useLayoutEffect(() => {
    setHistory(null);
    setHistoryError(false);
    setHistoryBusy(false);
    archiveLoaded.current = 0;
  }, [range, chartHost]);
  // The fleet list only needs the latest reading. Request history solely
  // for the host shown by the Docker chart, independently of any SSH probe.
  useEffect(() => {
    const plan = archivePlan(range);
    if (!enabled || !chartHost || document.hidden) return;
    const controller = new AbortController();
    let timer: number | undefined;
    let fetching = false;
    let queued = false;
    const refreshHistory = async () => {
      if (controller.signal.aborted || document.hidden) return;
      // Coalesce arrivals while a history response is in flight. Fast
      // samples must not repeatedly abort rendering over a slow link.
      if (fetching) {
        queued = true;
        return;
      }
      fetching = true;
      window.clearTimeout(timer);
      setHistoryBusy(true);
      let delay = plan?.refreshMs ?? 60000;
      try {
        const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(30_000)]);
        const requested = range === 'live' ? '15m' : range;
        const data = await api.fleetHistory(requested, [chartHost], plan?.limit ?? 120, signal);
        if (controller.signal.aborted) return;
        if (data.range !== requested) throw new Error('Unsupported history range');
        setHistory((prev) => (range === 'live' ? mergeHistory(prev, data) : data));
        setHistoryError(false);
        archiveLoaded.current = Date.now();
      } catch {
        if (controller.signal.aborted) return;
        setHistoryError(true);
        delay = 30_000;
      } finally {
        if (!controller.signal.aborted) {
          setHistoryBusy(false);
          fetching = false;
          timer = window.setTimeout(refreshHistory, queued ? 0 : delay);
          queued = false;
        }
      }
    };
    if (!plan) {
      const stamp = (s: FleetSummaryResponse | null) =>
        s?.hosts.find((h) => h.host_id === chartHost)?.snapshot?.sampled_at;
      let last = stamp(session.last);
      notifySample.current = (current) => {
        const at = stamp(current);
        if (at && at !== last) {
          last = at;
          void refreshHistory();
        }
      };
    }
    const delay = plan ? archiveLoaded.current + plan.refreshMs - Date.now() : 0;
    if (delay > 0) {
      setHistoryBusy(false);
      timer = window.setTimeout(refreshHistory, delay);
    } else void refreshHistory();
    return () => {
      controller.abort();
      notifySample.current = null;
      window.clearTimeout(timer);
    };
  }, [enabled, range, reconnect, manual, chartHost, session]);
  useEffect(() => {
    if (!enabled || document.hidden) return;
    const controller = new AbortController();
    let timer: number | undefined;
    let nextProbe = 0;
    const force = manual !== handled.current;
    handled.current = manual;
    const accept = (s: FleetSummaryResponse, cacheOnly: boolean) => {
      session.serverOffset = (Date.parse(s.sampled_at) || Date.now()) - Date.now();
      session.last = cacheOnly ? keepFailures(session.last, s) : s;
      setServerNow(Date.now() + session.serverOffset);
      setSummary(session.last);
      notifySample.current?.(s);
    };
    const poll = async (first: boolean) => {
      if (controller.signal.aborted || document.hidden) return;
      setSyncing(true);
      if (first && !force) {
        try {
          // This endpoint never connects to remote servers, even on a cold restart.
          const seed = await api.fleetSummary(
            undefined,
            'cached',
            AbortSignal.any([controller.signal, AbortSignal.timeout(4000)]),
          );
          if (controller.signal.aborted) return;
          accept(seed, true);
        } catch {
          if (controller.signal.aborted) return;
          // A subsequent regular request may still succeed.
        }
      }
      const probe = Date.now() >= nextProbe;
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(20000)]);
      try {
        const current = await api.fleetSummary(undefined, probe ? first && force : 'cached', signal);
        if (controller.signal.aborted) return;
        if (probe) nextProbe = Date.now() + 20000;
        accept(current, !probe);
        setInitial(false);
        setSummaryError(false);
      } catch {
        if (!controller.signal.aborted) {
          setServerNow(Date.now() + session.serverOffset);
          setSummaryError(true);
        }
      } finally {
        if (!controller.signal.aborted) {
          setSyncing(false);
          setInitial(false);
          timer = window.setTimeout(() => void poll(false), range === 'live' ? 5000 : 12000);
        }
      }
    };
    void poll(true);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [enabled, range, reconnect, manual, session]);
  return {
    summary,
    history,
    syncing: syncing || historyBusy,
    initial,
    error: summaryError ? 'summary' : historyError ? 'history' : null,
    serverNow,
    reload: () => {
      archiveLoaded.current = 0;
      refresh((n) => n + 1);
    },
  };
}
