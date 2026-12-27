import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import type { ITheme } from '@xterm/xterm';

export type ThemeId = 'obsidian' | 'nord' | 'emerald' | 'sunset' | 'daylight';

export interface ThemeSpec {
  id: ThemeId;
  nameZh: string;
  nameEn: string;
  descZh: string;
  descEn: string;
  isDark: boolean;
  swatches: [string, string, string];
  chartPrimary: string;
  chartSecondary: string;
  chartTertiary: string;
  xterm: ITheme;
}

export const THEMES: ThemeSpec[] = [
  {
    id: 'obsidian',
    nameZh: '石墨薄荷',
    nameEn: 'Graphite',
    descZh: '深石墨灰与薄荷青',
    descEn: 'Graphite with seafoam accents',
    isDark: true,
    swatches: ['#09090b', '#27272a', '#6ee7c4'],
    chartPrimary: '#6ee7c4',
    chartSecondary: '#90a3ff',
    chartTertiary: '#fbbf24',
    xterm: {
      background: '#0b0b0d',
      foreground: '#e2e8f0',
      cursor: '#52debb',
      selectionBackground: 'rgba(56, 189, 248, 0.28)',
      black: '#0f172a',
      red: '#f87171',
      green: '#34d399',
      yellow: '#fbbf24',
      blue: '#60a5fa',
      magenta: '#c084fc',
      cyan: '#22d3ee',
      white: '#f1f5f9',
      brightBlack: '#475569',
      brightRed: '#fca5a5',
      brightGreen: '#6ee7b7',
      brightYellow: '#fde68a',
      brightBlue: '#93c5fd',
      brightMagenta: '#d8b4fe',
      brightCyan: '#67e8f9',
      brightWhite: '#ffffff',
    },
  },
  {
    id: 'nord',
    nameZh: '北欧极光',
    nameEn: 'Nord Frost',
    descZh: '柔和极地灰蓝 · 长时间终端护眼',
    descEn: 'Calm arctic slate palette for long sessions',
    isDark: true,
    swatches: ['#1f242e', '#2e3440', '#88c0d0'],
    chartPrimary: '#88c0d0',
    chartSecondary: '#a3be8c',
    chartTertiary: '#ebcb8b',
    xterm: {
      background: '#242933',
      foreground: '#eceff4',
      cursor: '#88c0d0',
      selectionBackground: 'rgba(136, 192, 208, 0.28)',
      black: '#3b4252',
      red: '#bf616a',
      green: '#a3be8c',
      yellow: '#ebcb8b',
      blue: '#81a1c1',
      magenta: '#b48ead',
      cyan: '#88c0d0',
      white: '#e5e9f0',
      brightBlack: '#4c566a',
      brightRed: '#d08770',
      brightGreen: '#a3be8c',
      brightYellow: '#ebcb8b',
      brightBlue: '#81a1c1',
      brightMagenta: '#b48ead',
      brightCyan: '#8fbcbb',
      brightWhite: '#eceff4',
    },
  },
  {
    id: 'emerald',
    nameZh: '赛博矩阵',
    nameEn: 'Cyber Matrix',
    descZh: '墨绿荧光 · 极客命令行美学',
    descEn: 'Phosphor emerald terminal console aesthetic',
    isDark: true,
    swatches: ['#060e0b', '#0f1f18', '#10b981'],
    chartPrimary: '#10b981',
    chartSecondary: '#22d3ee',
    chartTertiary: '#facc15',
    xterm: {
      background: '#050c09',
      foreground: '#d1fae5',
      cursor: '#10b981',
      selectionBackground: 'rgba(16, 185, 129, 0.28)',
      black: '#064e3b',
      red: '#fb7185',
      green: '#34d399',
      yellow: '#facc15',
      blue: '#38bdf8',
      magenta: '#c084fc',
      cyan: '#2dd4bf',
      white: '#ecfdf5',
      brightBlack: '#3f6257',
      brightRed: '#fda4af',
      brightGreen: '#6ee7b7',
      brightYellow: '#fde047',
      brightBlue: '#7dd3fc',
      brightMagenta: '#e9d5ff',
      brightCyan: '#5eead4',
      brightWhite: '#ffffff',
    },
  },
  {
    id: 'sunset',
    nameZh: '琥珀暮光',
    nameEn: 'Amber Dusk',
    descZh: '暖调紫褐配琥珀金 · 柔和高级质感',
    descEn: 'Warm plum dusk with amber gold highlights',
    isDark: true,
    swatches: ['#120e15', '#211a28', '#f59e0b'],
    chartPrimary: '#f59e0b',
    chartSecondary: '#fb7185',
    chartTertiary: '#a78bfa',
    xterm: {
      background: '#110c14',
      foreground: '#f5efe6',
      cursor: '#f59e0b',
      selectionBackground: 'rgba(245, 158, 11, 0.28)',
      black: '#271e2f',
      red: '#fb7185',
      green: '#4ade80',
      yellow: '#fbbf24',
      blue: '#60a5fa',
      magenta: '#c084fc',
      cyan: '#22d3ee',
      white: '#f5efe6',
      brightBlack: '#665672',
      brightRed: '#fda4af',
      brightGreen: '#86efac',
      brightYellow: '#fde68a',
      brightBlue: '#93c5fd',
      brightMagenta: '#d8b4fe',
      brightCyan: '#67e8f9',
      brightWhite: '#ffffff',
    },
  },
  {
    id: 'daylight',
    nameZh: '晴空浅白',
    nameEn: 'Daylight Crisp',
    descZh: '明净浅色外观 · 白天清晰办公体验',
    descEn: 'Bright clean light interface for daytime clarity',
    isDark: false,
    swatches: ['#ffffff', '#e4e4e7', '#04765f'],
    chartPrimary: '#04765f',
    chartSecondary: '#2563a8',
    chartTertiary: '#d97706',
    xterm: {
      background: '#111113',
      foreground: '#f1f5f9',
      cursor: '#38bdf8',
      selectionBackground: 'rgba(56, 189, 248, 0.30)',
      black: '#1e293b',
      red: '#f87171',
      green: '#34d399',
      yellow: '#fbbf24',
      blue: '#60a5fa',
      magenta: '#c084fc',
      cyan: '#22d3ee',
      white: '#f8fafc',
      brightBlack: '#64748b',
      brightRed: '#fca5a5',
      brightGreen: '#6ee7b7',
      brightYellow: '#fde68a',
      brightBlue: '#93c5fd',
      brightMagenta: '#d8b4fe',
      brightCyan: '#67e8f9',
      brightWhite: '#ffffff',
    },
  },
];

const STORAGE_KEY = 'aegis_theme';

interface ThemeContextValue {
  themeId: ThemeId;
  theme: ThemeSpec;
  setThemeId: (id: ThemeId) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function loadInitialTheme(): ThemeId {
  try {
    const saved = localStorage.getItem(STORAGE_KEY) as ThemeId | null;
    if (saved && THEMES.some((t) => t.id === saved)) {
      return saved;
    }
  } catch {
    // ignore storage access errors
  }
  return 'obsidian';
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [themeId, setThemeIdState] = useState<ThemeId>(loadInitialTheme);

  const theme = THEMES.find((t) => t.id === themeId) ?? THEMES[0];

  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = theme.id;
    root.classList.toggle('dark', theme.isDark);
    try {
      localStorage.setItem(STORAGE_KEY, theme.id);
    } catch {
      // ignore
    }
  }, [theme]);

  const setThemeId = (id: ThemeId) => {
    setThemeIdState(id);
  };

  return (
    <ThemeContext.Provider value={{ themeId, theme, setThemeId }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used within ThemeProvider');
  return ctx;
}
