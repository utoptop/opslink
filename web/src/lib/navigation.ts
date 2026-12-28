import {
  Activity, Boxes, Building2, ClipboardCheck, FolderOpen, GitFork, KeyRound, LayoutDashboard,
  Server, SlidersHorizontal, Sparkles, Terminal, Users, Workflow, type LucideIcon,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import type { WorkspaceMode } from '../types';

type PageId = Exclude<WorkspaceMode, 'compose'>;
type Page = { icon: LucideIcon; zh: string; en: string; aliases?: string; admin?: boolean };

const pages: Record<PageId, Page> = {
  overview: { icon: LayoutDashboard, zh: '控制台', en: 'Control center', admin: true },
  monitor: { icon: Activity, zh: '监控', en: 'Monitoring', aliases: 'metrics telemetry agent 采集器' },
  hosts: { icon: Server, zh: '主机库', en: 'Hosts', aliases: 'server SSH 服务器' },
  terminal: { icon: Terminal, zh: '终端', en: 'Terminal', aliases: 'SSH shell' },
  sftp: { icon: FolderOpen, zh: '文件（SFTP）', en: 'Files (SFTP)' },
  projects: { icon: Boxes, zh: '项目与部署', en: 'Projects & Deploy', aliases: 'Compose Docker 容器', admin: true },
  github: {
    icon: GitFork, zh: 'GitHub', en: 'GitHub', admin: true,
    aliases: 'Git repositories issues pull requests releases actions packages webhooks 仓库 代码 分支 账号',
  },
  workspaces: { icon: Building2, zh: '工作空间', en: 'Workspaces', aliases: '团队 云账户 cloud team' },
  ai: { icon: Sparkles, zh: 'AI Copilot', en: 'AI Copilot', aliases: '智能体 agent' },
  access: {
    icon: KeyRound, zh: '授权中心', en: 'Access Center',
    aliases: 'MCP OpenAI ChatGPT Claude Gemini Grok Codex Antigravity API Token Key OAuth 密钥 客户端 clients',
  },
  ops: { icon: Workflow, zh: '运维中心', en: 'Operations', aliases: '任务 自动化 jobs automation' },
  approvals: { icon: ClipboardCheck, zh: '审批中心', en: 'Approvals', aliases: '批准 提案 计划 review proposal plan' },
  users: { icon: Users, zh: '账号与安全', en: 'Identity', aliases: '成员 团队 组织 权限矩阵 角色 MFA SSO members organization roles security access control' },
  ai_admin: { icon: SlidersHorizontal, zh: 'AI 管理中心', en: 'AI Admin', aliases: '模型 models' },
};

const sections: { zh: string; en: string; ids: PageId[] }[] = [
  { zh: '概览', en: 'Overview', ids: ['overview', 'monitor'] },
  { zh: '基础设施', en: 'Infrastructure', ids: ['hosts', 'terminal', 'sftp'] },
  { zh: '集成', en: 'Integrations', ids: ['projects', 'github', 'workspaces'] },
  { zh: 'AI 与 MCP', en: 'AI & MCP', ids: ['ai', 'access'] },
  { zh: '运维', en: 'Operations', ids: ['ops', 'approvals'] },
  { zh: '安全', en: 'Security', ids: ['users'] },
  { zh: '设置', en: 'Settings', ids: ['ai_admin'] },
];

// Derive the rail, breadcrumbs and command palette from the same allowed pages.
// This only controls presentation. Each API remains responsible for authorization.
export function navigation(zh: boolean, admin: boolean) {
  return sections.map(({ ids, ...heading }) => {
    const group = zh ? heading.zh : heading.en;
    return {
      group,
      entries: ids.filter((id) => admin || !pages[id].admin).map((id) => {
        const { zh: cn, en, icon, aliases = '' } = pages[id];
        return { id, icon, group, name: zh ? cn : en, aliases: [cn, en, aliases, heading.zh, heading.en].join(' ') };
      }),
    };
  });
}

export type Navigation = ReturnType<typeof navigation>;

function readFavorites(key: string): PageId[] {
  try {
    const raw = JSON.parse(localStorage.getItem(key) || '[]');
    return Array.isArray(raw)
      ? Object.keys(pages).filter((id): id is PageId => raw.includes(id))
      : [];
  } catch {
    return [];
  }
}

// Retain only static page IDs. Never store queries, host details, tokens or workspace data.
export function usePageHistory(username: string | undefined, mode: WorkspaceMode) {
  const key = username ? 'opslink.favorite-pages.' + username : '';
  const [state, update] = useState<{ key: string; recent: PageId[]; favorites: PageId[] }>({
    key: '', recent: [], favorites: [],
  });
  useEffect(() => {
    update((previous) => {
      if (!key) return { key, recent: [], favorites: [] };
      const same = previous.key === key;
      const favorites = same ? previous.favorites : readFavorites(key);
      const recent = same ? previous.recent.filter((id) => id !== mode) : [];
      if (mode !== 'compose') recent.unshift(mode);
      return { key, favorites, recent: recent.slice(0, 5) };
    });
  }, [key, mode]);
  const current = state.key === key && !!key;
  const favorites = current ? state.favorites : [];
  const toggleFavorite = () => {
    if (mode === 'compose' || !current) return;
    const next = favorites.includes(mode) ? favorites.filter((id) => id !== mode) : [...favorites, mode];
    update({ ...state, favorites: next });
    try {
      localStorage.setItem(key, JSON.stringify(next));
    } catch {
      // Keep preferences available in memory when storage is disabled.
    }
  };
  return {
    favorites,
    recent: current ? state.recent.filter((id) => id !== mode) : [],
    favorite: mode !== 'compose' && favorites.includes(mode),
    toggleFavorite,
  };
}
