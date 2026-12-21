import { useEffect, useState } from 'react';
import { request, ApiError } from '../lib/api';
import { useWorkspace } from './shared';
import type { Inventory } from './Assets';

type Page = Inventory & { scope?: string; reset?: boolean };
type Result = { id: string; data?: Page; error?: unknown; live: boolean };
const limit = 250;
// Retain only the visible page. A partial page must not consume a delta cursor
// beyond its last row. Re-read such pages instead of silently skipping records.
export function useInventory(cursor: number, close: () => void) {
  const { url, liveRevision, reload, accessLost } = useWorkspace();
  const id = url + '?cursor=' + cursor;
  const [result, set] = useState<Result>();
  useEffect(() => {
    let active = true,
      stream: EventSource | undefined,
      timer = 0,
      flight: AbortController | undefined;
    const disconnect = () => {
      window.clearTimeout(timer);
      flight?.abort();
      flight = undefined;
      stream?.close();
      stream = undefined;
    };
    const invalidate = () => {
      disconnect();
      set(undefined);
      close();
    };
    const schedule = (retry: boolean, delay = 20000) => {
      clearTimeout(timer);
      timer = window.setTimeout(() => void load(retry), delay);
    };
    function listen(page: Page) {
      if (!page.scope || page.more || cursor !== 0 || typeof EventSource === 'undefined') {
        schedule(true);
        return;
      }
      const source = (stream = new EventSource(
        '/api/v1' +
          url +
          '/stream?' +
          new URLSearchParams({ scope: page.scope, cursor: String(page.cursor), limit: String(limit) }),
      ));
      const rows = new Map(page.items.map((x) => [x.id, x]));
      let last = page.cursor;
      function lost() {
        if (!active || source !== stream) return;
        // EventSource hides 401 and 403. Forget cached data and re-authorize via HTTP.
        invalidate();
        void load(false);
      }
      const watchdog = () => {
        clearTimeout(timer);
        timer = window.setTimeout(lost, 14000);
      };
      watchdog();
      source.onerror = lost;
      source.addEventListener('inventory', (event) => {
        if (!active || source !== stream) return;
        try {
          const delta: Page = JSON.parse(event.data);
          if (delta.reset || delta.scope !== page.scope || delta.cursor < last) {
            invalidate();
            reload();
            return;
          }
          if (delta.more) {
            invalidate();
            void load(false);
            return;
          }
          for (const item of delta.items) {
            if (item.deleted) rows.delete(item.id);
            else rows.set(item.id, item);
          }
          if (rows.size > limit) {
            disconnect();
            void load(false);
            return;
          }
          last = delta.cursor;
          set({ id, live: true, data: { ...delta, items: Array.from(rows.values()) } });
          watchdog();
        } catch {
          lost();
        }
      });
    }
    async function load(subscribe: boolean) {
      if (!active || document.hidden) return;
      disconnect();
      const controller = (flight = new AbortController());
      timer = window.setTimeout(() => controller.abort(), 12000);
      try {
        const data = await request<Page>(url + '/resources?limit=' + limit + '&cursor=' + cursor, {
          signal: controller.signal,
        });
        if (!active || flight !== controller) return;
        clearTimeout(timer);
        set({ id, live: false, data });
        if (subscribe) listen(data);
        else schedule(true);
      } catch (error) {
        if (!active || flight !== controller) return;
        invalidate();
        set({ id, live: false, error });
        if (error instanceof ApiError && [401, 403].includes(error.status)) accessLost();
        else schedule(true);
      }
    }
    function visible() {
      if (document.hidden) invalidate();
      else void load(true);
    }
    document.addEventListener('visibilitychange', visible);
    void load(true);
    return () => {
      active = false;
      disconnect();
      document.removeEventListener('visibilitychange', visible);
    };
  }, [id, url, cursor, liveRevision, close, reload, accessLost]);
  return result?.id === id ? result : undefined;
}
