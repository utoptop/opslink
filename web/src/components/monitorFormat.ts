function formatGiB(kb: number): string {
  return `${(kb / (1024 * 1024)).toFixed(2)} GiB`;
}

function formatMib(mib: number): string {
  if (mib > 0 && mib < 1 / 1024) return (mib * 1048576).toFixed(0) + ' B';
  if (mib > 0 && mib < 1) return (mib * 1024).toFixed(1) + ' KiB';
  if (mib >= 1024) return `${(mib / 1024).toFixed(2)} GiB`;
  if (mib >= 10) return `${mib.toFixed(1)} MiB`;
  return `${mib.toFixed(2)} MiB`;
}

export function formatRate(bps: number | null): string {
  if (bps === null || !Number.isFinite(bps)) return '—';
  if (bps < 1024) return `${bps.toFixed(0)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KiB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MiB/s`;
}

export function formatUptime(secs: number | null): string {
  if (secs == null) return '—';
  const total = Math.floor(secs);
  const d = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m`;
}

export function formatShortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return d.toLocaleTimeString([], {
    hourCycle: 'h23',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function capacity(used: number | null, total: number | null) {
  if (used == null || !total) return '—';
  if (total < 1024 * 1024) return formatMib(used / 1024) + ' / ' + formatMib(total / 1024);
  return (used / (1024 * 1024)).toFixed(2) + ' / ' + formatGiB(total);
}
export function formatSample(iso: string) {
  const at = new Date(iso);
  if (!Number.isFinite(at.getTime())) return '—';
  return at.toDateString() === new Date().toDateString()
    ? formatShortTime(iso)
    : at.toLocaleString([], {
        hourCycle: 'h23',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
      });
}

export function dockerState(status: string | undefined, zh: boolean) {
  switch (status) {
    case 'unknown':
      return zh ? '状态未知' : 'Unknown';
    case 'not_installed':
      return zh ? '未安装' : 'No CLI';
    case 'socket_missing':
      return zh ? '套接字缺失' : 'Socket missing';
    case 'permission_denied':
      return zh ? '无套接字权限' : 'Permission denied';
    case 'daemon_unreachable':
      return zh ? '守护进程不可达' : 'Daemon unreachable';
    case 'unsupported':
      return zh ? '不支持' : 'Unsupported';
    case 'connection_failed':
      return zh ? '连接失败' : 'Failed';
    case 'empty':
      return zh ? '暂无容器' : 'Empty';
    case 'connected':
    case 'available':
      return zh ? '已连接' : 'Connected';
    default:
      return zh ? '不可用' : 'N/A';
  }
}
