import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
} from 'react';
import CodeMirror from '@uiw/react-codemirror';
import { oneDark } from '@codemirror/theme-one-dark';
import { StreamLanguage } from '@codemirror/language';
import { json as jsonLang } from '@codemirror/lang-json';
import { yaml as yamlLang } from '@codemirror/lang-yaml';
import { javascript as jsLang } from '@codemirror/lang-javascript';
import { python as pyLang } from '@codemirror/lang-python';
import { markdown as mdLang } from '@codemirror/lang-markdown';
import { shell as shellMode } from '@codemirror/legacy-modes/mode/shell';
import { nginx as nginxMode } from '@codemirror/legacy-modes/mode/nginx';
import { toml as tomlMode } from '@codemirror/legacy-modes/mode/toml';
import { dockerFile as dockerMode } from '@codemirror/legacy-modes/mode/dockerfile';
import { properties as iniMode } from '@codemirror/legacy-modes/mode/properties';
import {
  ArrowLeft,
  ArrowLeftRight,
  ArrowRight,
  ArrowUp,
  ChevronRight,
  Columns2,
  Download,
  FileCode2,
  FilePlus2,
  Folder,
  FolderPlus,
  Link2,
  Loader2,
  PanelLeft,
  Pencil,
  Plus,
  RefreshCw,
  Save,
  Shield,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api, ApiError, streamSsePost } from '../lib/api';
import { useTheme } from '../lib/themes';
import { useI18n } from '../lib/i18n';
import type { HostDto, HostKeyMismatchDetails, SftpEntry } from '../types';
import {
  Button,
  ConfirmModal,
  DirtyBadge,
  EmptyState,
  ErrorBanner,
  Input,
  Modal,
  SearchInput,
  Select,
  Skeleton,
  TaskProgress,
  useDirtyGuard,
} from '../ui';

interface SftpWorkspaceProps {
  hosts: HostDto[];
  selectedHostId: string | null;
  openHostRequest?: { hostId: string; seq: number } | null;
  onHostKeyMismatch: (details: HostKeyMismatchDetails) => void;
  onToast: (msg: string) => void;
}

interface SftpSessionMeta {
  id: string;
  initialLeftHostId: string | null;
  initialRightHostId: string | null;
  index: number;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

function parentPath(cwd: string): string {
  if (!cwd || cwd === '/') return '/';
  const cleaned = cwd.replace(/\/+$/, '');
  const idx = cleaned.lastIndexOf('/');
  if (idx <= 0) return '/';
  return cleaned.slice(0, idx);
}

function joinPath(dir: string, name: string): string {
  if (dir === '/') return `/${name}`;
  return `${dir.replace(/\/+$/, '')}/${name}`;
}

function detectLanguageExtension(path: string) {
  const lower = path.toLowerCase();
  const base = lower.split('/').pop() ?? '';
  if (base === 'dockerfile' || base.startsWith('dockerfile.')) {
    return [StreamLanguage.define(dockerMode)];
  }
  if (lower.endsWith('.json')) return [jsonLang()];
  if (lower.endsWith('.yml') || lower.endsWith('.yaml')) return [yamlLang()];
  if (lower.endsWith('.ts') || lower.endsWith('.tsx'))
    return [jsLang({ typescript: true, jsx: true })];
  if (lower.endsWith('.js') || lower.endsWith('.jsx') || lower.endsWith('.mjs')) {
    return [jsLang({ jsx: true })];
  }
  if (lower.endsWith('.py')) return [pyLang()];
  if (lower.endsWith('.md')) return [mdLang()];
  if (lower.endsWith('.toml')) return [StreamLanguage.define(tomlMode)];
  if (lower.endsWith('.sh') || lower.endsWith('.bash') || lower.endsWith('.zsh')) {
    return [StreamLanguage.define(shellMode)];
  }
  if (base.includes('nginx') || lower.endsWith('.conf')) {
    return [StreamLanguage.define(nginxMode)];
  }
  if (
    lower.endsWith('.ini') ||
    lower.endsWith('.env') ||
    lower.endsWith('.service') ||
    lower.endsWith('.cfg') ||
    lower.endsWith('.properties')
  ) {
    return [StreamLanguage.define(iniMode)];
  }
  return [];
}

interface InlineEditorProps {
  hostName?: string;
  filePath: string;
  perms: string;
  content: string;
  originalContent: string;
  loading: boolean;
  saving: boolean;
  error: string | null;
  onChange: (next: string) => void;
  onSave: () => void;
  onClose: () => void;
}

function InlineEditor({
  hostName,
  filePath,
  perms,
  content,
  originalContent,
  loading,
  saving,
  error,
  onChange,
  onSave,
  onClose,
}: InlineEditorProps) {
  const { theme } = useTheme();
  const { t } = useI18n();
  const isDirty = content !== originalContent;
  const extensions = useMemo(() => detectLanguageExtension(filePath), [filePath]);

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas">
      <div className="flex items-center justify-between gap-2 border-b border-subtle bg-panel px-2.5 py-1.5 text-xs">
        <div className="flex min-w-0 items-center gap-1.5">
          <FileCode2 className="h-3.5 w-3.5 shrink-0 text-accent" />
          {hostName && (
            <span className="badge-accent shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold">
              {hostName}
            </span>
          )}
          <span className="font-mono-code truncate text-[11px] text-primary" title={filePath}>
            {filePath}
          </span>
          {perms && (
            <span className="font-mono-code shrink-0 rounded bg-elevated px-1 py-0.5 text-[10px] text-muted">
              {perms}
            </span>
          )}
          {isDirty && (
            <span className="shrink-0 rounded bg-warning-soft px-1.5 py-0.5 text-[10px] font-medium text-warning">
              {t('sftp.modified')}
            </span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            onClick={onSave}
            disabled={saving || !isDirty}
            className="flex items-center gap-1 rounded-lg bg-success px-2.5 py-1 text-[11px] font-semibold text-on-solid hover-bg-success disabled:opacity-45"
          >
            <Save className="h-3 w-3" />
            {saving ? t('common.saving') : t('sftp.saveShortcut')}
          </button>
          <button
            type="button"
            onClick={onClose}
            className="hover-elevated rounded-lg p-1 text-muted hover:text-primary"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {error && (
        <div className="m-2 rounded-lg border border-danger bg-danger-soft px-2.5 py-1.5 text-[11px] text-danger">
          {error}
        </div>
      )}

      <div className="min-h-0 flex-1 overflow-auto">
        {loading ? (
          <div className="p-4 text-xs text-muted">{t('sftp.loadingFile')}</div>
        ) : (
          <CodeMirror
            value={content}
            height="100%"
            theme={theme.isDark ? oneDark : 'light'}
            extensions={extensions}
            onChange={onChange}
            basicSetup={{
              lineNumbers: true,
              highlightActiveLine: true,
              foldGutter: true,
            }}
            className="h-full text-[12.5px]"
          />
        )}
      </div>
    </div>
  );
}

interface PaneEditorState {
  path: string;
  perms: string;
  original: string;
  content: string;
  loading: boolean;
  saving: boolean;
  error: string | null;
}

interface SftpPaneProps {
  label?: string;
  hosts: HostDto[];
  hostId: string | null;
  onSelectHost: (hostId: string) => void;
  onCwdChange: (cwd: string) => void;
  onHostKeyMismatch: (details: HostKeyMismatchDetails) => void;
  onToast: (msg: string) => void;
  refreshSeq: number;
  /** When true, open files dock inline inside this pane so Left & Right panes can edit 2 files side-by-side! */
  dockEditorInline: boolean;
  /** In Single mode, notify parent so the right-hand full-height editor panel renders this pane's file. */
  onExternalEditorState?: (state: {
    editor: PaneEditorState | null;
    onChange: (v: string) => void;
    onSave: () => void;
    onClose: () => void;
  }) => void;
  transferDirection?: 'right' | 'left';
  transferBusy?: boolean;
  onTransferPaths?: (paths: string[]) => void;
}

function SftpPane({
  label,
  hosts,
  hostId,
  onSelectHost,
  onCwdChange,
  onHostKeyMismatch,
  onToast,
  refreshSeq,
  dockEditorInline,
  onExternalEditorState,
  transferDirection,
  transferBusy,
  onTransferPaths,
}: SftpPaneProps) {
  const { t, locale } = useI18n();
  const [cwd, setCwd] = useState<string>('.');
  const [pathInput, setPathInput] = useState<string>('.');
  const [entries, setEntries] = useState<SftpEntry[]>([]);
  const [loadingDir, setLoadingDir] = useState(false);
  const [dirError, setDirError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [selectedPaths, setSelectedPaths] = useState<string[]>([]);
  const [editor, setEditor] = useState<PaneEditorState | null>(null);
  const [fileQuery, setFileQuery] = useState('');
  const [fileSort, setFileSort] = useState<'name' | 'size' | 'kind'>('name');
  const [confirmState, setConfirmState] = useState<{
    title: string;
    description?: string;
    impacts: string[];
    confirmLabel?: string;
    onConfirm: () => Promise<void> | void;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [promptModal, setPromptModal] = useState<{
    title: string;
    label: string;
    placeholder?: string;
    value: string;
    confirmLabel: string;
    onSubmit: (val: string) => Promise<void>;
  } | null>(null);
  const [promptBusy, setPromptBusy] = useState(false);
  const editorDirty = Boolean(editor && editor.content !== editor.original);
  useDirtyGuard(editorDirty);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const mismatchRef = useRef(onHostKeyMismatch);
  mismatchRef.current = onHostKeyMismatch;
  const cwdChangeRef = useRef(onCwdChange);
  cwdChangeRef.current = onCwdChange;
  const cwdRef = useRef(cwd);
  cwdRef.current = cwd;
  const reqSeqRef = useRef(0);
  const hostName = hosts.find((h) => h.id === hostId)?.name;

  const handleApiError = useCallback((err: unknown, setter: (msg: string) => void) => {
    if (err instanceof ApiError) {
      if (err.code === 'HOST_KEY_MISMATCH' && err.details) {
        mismatchRef.current(err.details as HostKeyMismatchDetails);
      }
      setter(err.message);
    } else {
      setter('Unexpected SFTP error.');
    }
  }, []);

  const loadDirectory = useCallback(
    async (targetHostId: string, targetPath?: string) => {
      const seq = ++reqSeqRef.current;
      setLoadingDir(true);
      setDirError(null);
      try {
        const res = await api.sftpList(targetHostId, targetPath);
        if (seq !== reqSeqRef.current) return;
        setCwd(res.cwd);
        setPathInput(res.cwd);
        setEntries(res.entries);
        setSelectedPaths([]);
        cwdChangeRef.current(res.cwd);
      } catch (err) {
        if (seq !== reqSeqRef.current) return;
        handleApiError(err, setDirError);
      } finally {
        if (seq === reqSeqRef.current) {
          setLoadingDir(false);
        }
      }
    },
    [handleApiError],
  );

  // Only reset to home directory when switching to a different host in this pane.
  useEffect(() => {
    setEntries([]);
    setSelectedPaths([]);
    setDirError(null);
    setEditor(null);
    if (hostId) {
      void loadDirectory(hostId, '.');
    }
  }, [hostId, loadDirectory]);

  // Reload current directory in-place when refreshSeq increments (after cross-pane transfer).
  useEffect(() => {
    if (refreshSeq > 0 && hostId) {
      void loadDirectory(hostId, cwdRef.current || '.');
    }
  }, [refreshSeq, hostId, loadDirectory]);

  const loadEditorFile = useCallback(
    async (entryPath: string) => {
      if (!hostId) return;
      setEditor({
        path: entryPath,
        perms: '',
        original: '',
        content: '',
        loading: true,
        saving: false,
        error: null,
      });
      try {
        const res = await api.sftpRead(hostId, entryPath);
        setEditor({
          path: res.path,
          perms: res.permissions_octal,
          original: res.content,
          content: res.content,
          loading: false,
          saving: false,
          error: null,
        });
      } catch (err) {
        const msg = err instanceof ApiError ? err.message : 'Failed reading remote file.';
        if (err instanceof ApiError && err.code === 'HOST_KEY_MISMATCH' && err.details) {
          mismatchRef.current(err.details as HostKeyMismatchDetails);
        }
        setEditor(null);
        onToast(msg);
      }
    },
    [hostId, onToast],
  );

  const openFile = useCallback(
    async (entryPath: string) => {
      if (!hostId) return;
      if (editor && editor.content !== editor.original) {
        setConfirmState({
          title: t('sftp.confirmDiscard'),
          impacts: [editor.path, entryPath],
          confirmLabel: locale === 'zh' ? '放弃更改' : 'Discard changes',
          onConfirm: async () => {
            await loadEditorFile(entryPath);
          },
        });
        return;
      }
      await loadEditorFile(entryPath);
    },
    [hostId, editor, loadEditorFile, t],
  );

  const saveEditor = useCallback(async () => {
    if (!hostId || !editor) return;
    setEditor((prev) => (prev ? { ...prev, saving: true, error: null } : null));
    try {
      const res = await api.sftpWrite(hostId, editor.path, editor.content);
      setEditor((prev) =>
        prev ? { ...prev, saving: false, original: prev.content, error: null } : null,
      );
      onToast(t('sftp.savedToast', { path: editor.path, size: formatBytes(res.bytes_written) }));
      void loadDirectory(hostId, cwdRef.current);
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : 'Failed saving file.';
      setEditor((prev) => (prev ? { ...prev, saving: false, error: msg } : null));
    }
  }, [hostId, editor, loadDirectory, onToast, t]);

  const closeEditor = useCallback(() => {
    if (editor && editor.content !== editor.original) {
      setConfirmState({
        title: t('sftp.confirmDiscard'),
        impacts: [editor.path],
        confirmLabel: locale === 'zh' ? '放弃更改' : 'Discard changes',
        onConfirm: () => {
          setEditor(null);
        },
      });
      return;
    }
    setEditor(null);
  }, [editor, t]);

  const handleEditorChange = useCallback((val: string) => {
    setEditor((prev) => (prev ? { ...prev, content: val } : null));
  }, []);

  // Bridge editor state to parent when Single Mode renders editor on the right half.
  useEffect(() => {
    if (!onExternalEditorState) return;
    onExternalEditorState({
      editor,
      onChange: handleEditorChange,
      onSave: () => void saveEditor(),
      onClose: closeEditor,
    });
  }, [editor, onExternalEditorState, handleEditorChange, saveEditor, closeEditor]);

  // Directory & selection statistics!
  const stats = useMemo(() => {
    let dirs = 0;
    let files = 0;
    let totalSize = 0;
    let selectedSize = 0;
    const selSet = new Set(selectedPaths);
    for (const e of entries) {
      if (e.kind === 'dir') {
        dirs += 1;
      } else {
        files += 1;
        totalSize += e.size;
      }
      if (selSet.has(e.path) && e.kind !== 'dir') {
        selectedSize += e.size;
      }
    }
    return { dirs, files, totalSize, selectedCount: selectedPaths.length, selectedSize };
  }, [entries, selectedPaths]);

  const handleNavigateSubmit = (e: FormEvent) => {
    e.preventDefault();
    if (hostId && pathInput.trim()) {
      void loadDirectory(hostId, pathInput.trim());
    }
  };

  const handleMkdir = () => {
    if (!hostId) return;
    setPromptModal({
      title: locale === 'zh' ? '新建文件夹' : 'New folder',
      label: t('sftp.promptNewFolder'),
      placeholder: 'new-folder',
      value: '',
      confirmLabel: locale === 'zh' ? '创建' : 'Create',
      onSubmit: async (raw) => {
        const name = raw.trim();
        if (!name) return;
        try {
          await api.sftpMkdir(hostId, joinPath(cwd, name));
          onToast(t('sftp.createdDirToast', { name }));
          void loadDirectory(hostId, cwd);
        } catch (err) {
          handleApiError(err, setDirError);
        }
      },
    });
  };

  const handleNewFile = () => {
    if (!hostId) return;
    setPromptModal({
      title: locale === 'zh' ? '新建文件' : 'New file',
      label: t('sftp.promptNewFile'),
      placeholder: 'config.yaml',
      value: '',
      confirmLabel: locale === 'zh' ? '创建并打开' : 'Create & open',
      onSubmit: async (raw) => {
        const name = raw.trim();
        if (!name) return;
        const fullPath = joinPath(cwd, name);
        try {
          await api.sftpWrite(hostId, fullPath, '');
          await loadDirectory(hostId, cwd);
          await openFile(fullPath);
        } catch (err) {
          handleApiError(err, setDirError);
        }
      },
    });
  };

  const handleUploadChange = async (e: ChangeEvent<HTMLInputElement>) => {
    if (!hostId || !e.target.files || e.target.files.length === 0) return;
    const files = Array.from(e.target.files);
    e.target.value = '';
    setUploading(true);
    setDirError(null);
    try {
      for (const file of files) {
        const dest = joinPath(cwd, file.name);
        const res = await api.sftpUpload(hostId, dest, file);
        onToast(
          t('sftp.uploadedToast', { name: file.name, size: formatBytes(res.bytes_written) }),
        );
      }
      await loadDirectory(hostId, cwd);
    } catch (err) {
      handleApiError(err, setDirError);
    } finally {
      setUploading(false);
    }
  };

  const handleRename = (entry: SftpEntry) => {
    if (!hostId) return;
    setPromptModal({
      title: locale === 'zh' ? `重命名「${entry.name}」` : `Rename "${entry.name}"`,
      label: t('sftp.promptRename', { name: entry.name }),
      value: entry.name,
      confirmLabel: locale === 'zh' ? '确认重命名' : 'Rename',
      onSubmit: async (raw) => {
        const nextName = raw.trim();
        if (!nextName || nextName === entry.name) return;
        const target = nextName.startsWith('/') ? nextName : joinPath(cwd, nextName);
        try {
          await api.sftpRename(hostId, entry.path, target);
          if (editor?.path === entry.path) {
            setEditor((prev) => (prev ? { ...prev, path: target } : null));
          }
          onToast(t('sftp.renamedToast', { target }));
          void loadDirectory(hostId, cwd);
        } catch (err) {
          handleApiError(err, setDirError);
        }
      },
    });
  };

  const handleChmod = (entry: SftpEntry) => {
    if (!hostId) return;
    setPromptModal({
      title: locale === 'zh' ? `修改权限 · ${entry.name}` : `Permissions · ${entry.name}`,
      label: t('sftp.promptChmod', { name: entry.name, mode: entry.permissions_octal }),
      placeholder: '0644',
      value: entry.permissions_octal,
      confirmLabel: locale === 'zh' ? '应用权限' : 'Apply',
      onSubmit: async (raw) => {
        const nextMode = raw.trim();
        if (!nextMode) return;
        try {
          const res = await api.sftpChmod(hostId, entry.path, nextMode);
          if (editor?.path === entry.path) {
            setEditor((prev) => (prev ? { ...prev, perms: res.mode } : null));
          }
          onToast(`chmod ${res.mode} ${entry.name}`);
          void loadDirectory(hostId, cwd);
        } catch (err) {
          handleApiError(err, setDirError);
        }
      },
    });
  };

  const handleDelete = (entry: SftpEntry) => {
    if (!hostId) return;
    const isDir = entry.kind === 'dir';
    setConfirmState({
      title: isDir
        ? locale === 'zh'
          ? `删除远端目录「${entry.name}」`
          : `Delete remote directory "${entry.name}"`
        : locale === 'zh'
          ? `删除远端文件「${entry.name}」`
          : `Delete remote file "${entry.name}"`,
      description: isDir
        ? t('sftp.confirmDeleteDir', { path: entry.path })
        : t('sftp.confirmDeleteFile', { path: entry.path }),
      impacts: [
        `${hostName || hostId}: ${entry.path}`,
        isDir
          ? locale === 'zh'
            ? '将永久删除该目录（此操作无法撤销）'
            : 'Permanently removes this directory (cannot be undone)'
          : locale === 'zh'
            ? '将永久删除该文件（此操作无法撤销）'
            : 'Permanently deletes this file (cannot be undone)',
      ],
      confirmLabel: t('common.delete'),
      onConfirm: async () => {
        try {
          await api.sftpDelete(hostId, entry.path, isDir);
          if (editor?.path === entry.path) {
            setEditor(null);
          }
          onToast(t('sftp.deletedToast', { name: entry.name }));
          void loadDirectory(hostId, cwd);
        } catch (err) {
          handleApiError(err, setDirError);
        }
      },
    });
  };

  const handleBatchDelete = () => {
    if (!hostId || !selectedPaths.length) return;
    const targets = entries.filter((e) => selectedPaths.includes(e.path));
    if (!targets.length) return;
    setConfirmState({
      title:
        locale === 'zh'
          ? `批量删除 ${targets.length} 个远端条目`
          : `Delete ${targets.length} remote item(s)`,
      description:
        locale === 'zh'
          ? '确认永久删除所选文件或目录？此操作无法撤销。'
          : 'Permanently delete the selected files or directories? This cannot be undone.',
      impacts: [
        ...targets.slice(0, 6).map((e) => `${hostName || hostId}: ${e.path}`),
        ...(targets.length > 6
          ? [locale === 'zh' ? `以及其他 ${targets.length - 6} 项` : `and ${targets.length - 6} more item(s)`]
          : []),
      ],
      confirmLabel: `${t('common.delete')} (${targets.length})`,
      onConfirm: async () => {
        try {
          for (const item of targets) {
            await api.sftpDelete(hostId, item.path, item.kind === 'dir');
            if (editor?.path === item.path) setEditor(null);
          }
          setSelectedPaths([]);
          onToast(
            locale === 'zh'
              ? `已批量删除 ${targets.length} 个远端条目`
              : `Deleted ${targets.length} remote item(s)`,
          );
          void loadDirectory(hostId, cwd);
        } catch (err) {
          handleApiError(err, setDirError);
        }
      },
    });
  };

  const visibleEntries = useMemo(() => {
    const q = fileQuery.trim().toLowerCase();
    return entries
      .filter((e) => !q || e.name.toLowerCase().includes(q))
      .sort((a, b) => {
        if (fileSort === 'size') return b.size - a.size || a.name.localeCompare(b.name);
        if (fileSort === 'kind') return a.kind.localeCompare(b.kind) || a.name.localeCompare(b.name);
        return (a.kind === 'dir' ? 0 : 1) - (b.kind === 'dir' ? 0 : 1) || a.name.localeCompare(b.name);
      });
  }, [entries, fileQuery, fileSort]);

  const allSelected = visibleEntries.length > 0 && visibleEntries.every((e) => selectedPaths.includes(e.path));

  function toggleSelect(path: string) {
    setSelectedPaths((prev) =>
      prev.includes(path) ? prev.filter((p) => p !== path) : [...prev, path],
    );
  }

  function toggleSelectAll() {
    if (allSelected) {
      setSelectedPaths([]);
    } else {
      setSelectedPaths(entries.map((e) => e.path));
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-panel">
      {/* Pane Toolbar */}
      <div className="space-y-1.5 border-b border-subtle bg-panel px-2.5 py-2 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-1.5">
          <div className="flex min-w-0 flex-1 items-center gap-1.5">
            {label && (
              <span className="shrink-0 rounded-md bg-elevated px-1.5 py-0.5 text-[10px] font-semibold text-accent">
                {label}
              </span>
            )}
            <select
              value={hostId ?? ''}
              onChange={(e) => onSelectHost(e.target.value)}
              className="input-themed min-w-0 flex-1 rounded-xl px-2.5 py-1 text-xs font-medium"
            >
              {hosts.map((h) => (
                <option key={h.id} value={h.id}>
                  {h.name} ({h.username}@{h.hostname})
                </option>
              ))}
            </select>
          </div>

          <div className="flex shrink-0 items-center gap-1">
            {transferDirection && onTransferPaths && selectedPaths.length > 0 && (
              <button
                type="button"
                disabled={transferBusy}
                onClick={() => onTransferPaths(selectedPaths)}
                className="btn-accent flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold disabled:opacity-50"
              >
                {transferDirection === 'right'
                  ? t('sftp.transferSelectedRight', { n: selectedPaths.length })
                  : t('sftp.transferSelectedLeft', { n: selectedPaths.length })}
              </button>
            )}
            <button
              type="button"
              onClick={handleMkdir}
              title={t('sftp.newFolder')}
              className="hover-elevated rounded-lg border border-subtle bg-card p-1.5 text-secondary"
            >
              <FolderPlus className="h-3.5 w-3.5 text-warning" />
            </button>
            <button
              type="button"
              onClick={handleNewFile}
              title={t('sftp.newFile')}
              className="hover-elevated rounded-lg border border-subtle bg-card p-1.5 text-secondary"
            >
              <FilePlus2 className="h-3.5 w-3.5 text-accent" />
            </button>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={uploading}
              title={t('sftp.upload')}
              className="hover-elevated flex items-center gap-1 rounded-lg border border-subtle bg-card px-2 py-1 text-[11px] font-medium text-secondary disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5 text-success" />
              <span className="hidden sm:inline">
                {uploading ? t('sftp.uploading') : t('sftp.upload')}
              </span>
            </button>
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => void handleUploadChange(e)}
            />
          </div>
        </div>

        {/* Path Navigation */}
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => hostId && void loadDirectory(hostId, parentPath(cwd))}
            title={t('sftp.parentDir')}
            className="hover-elevated rounded-lg border border-subtle bg-card p-1.5 text-secondary"
          >
            <ArrowUp className="h-3.5 w-3.5" />
          </button>
          <form onSubmit={handleNavigateSubmit} className="flex min-w-0 flex-1 items-center gap-1">
            <input
              value={pathInput}
              onChange={(e) => setPathInput(e.target.value)}
              className="input-themed font-mono-code min-w-0 flex-1 rounded-lg px-2.5 py-1 text-xs"
              placeholder="/etc/nginx"
            />
            <button
              type="submit"
              disabled={loadingDir || !pathInput.trim()}
              className="hover-elevated flex shrink-0 items-center gap-1 rounded-lg border border-subtle bg-card px-2 py-1 text-[11px] font-medium text-primary disabled:opacity-50"
            >
              <ArrowRight className="h-3 w-3 text-accent" />
              {t('sftp.go')}
            </button>
            <button
              type="button"
              onClick={() => hostId && void loadDirectory(hostId, cwd)}
              disabled={loadingDir}
              title={t('common.refresh')}
              className="hover-elevated rounded-lg border border-subtle bg-card p-1.5 text-secondary"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingDir ? 'animate-spin' : ''}`} />
            </button>
          </form>
        </div>
      </div>

      {/* Clickable Breadcrumbs */}
      {cwd.startsWith('/') && (
        <div className="flex flex-wrap items-center gap-0.5 border-b border-subtle bg-canvas px-2.5 py-1 text-[11px] text-muted">
          <button
            type="button"
            onClick={() => hostId && void loadDirectory(hostId, '/')}
            className="font-mono-code hover-elevated rounded px-1 py-0.5 text-secondary hover:text-primary"
          >
            /
          </button>
          {cwd
            .split('/')
            .filter(Boolean)
            .map((segment, idx, parts) => {
              const target = '/' + parts.slice(0, idx + 1).join('/');
              const isLast = idx === parts.length - 1;
              return (
                <span key={target} className="inline-flex items-center gap-0.5">
                  <ChevronRight className="h-3 w-3 text-muted" />
                  <button
                    type="button"
                    onClick={() => hostId && void loadDirectory(hostId, target)}
                    className={`font-mono-code hover-elevated rounded px-1 py-0.5 ${
                      isLast ? 'font-semibold text-accent' : 'text-secondary hover:text-primary'
                    }`}
                  >
                    {segment}
                  </button>
                </span>
              );
            })}
        </div>
      )}

      {dirError && (
        <div className="m-2">
          <ErrorBanner
            message={dirError}
            onRetry={hostId ? () => void loadDirectory(hostId, cwd) : undefined}
            onDismiss={() => setDirError(null)}
          />
        </div>
      )}
      {uploading && (
        <div className="mx-2 my-1">
          <TaskProgress label={t('sftp.uploading')} status="running" />
        </div>
      )}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-subtle px-2.5 py-1.5">
        <SearchInput
          value={fileQuery}
          onChange={setFileQuery}
          placeholder={locale === 'zh' ? '筛选当前目录文件…' : 'Filter files in directory…'}
        />
        <Select
          selectSize="sm"
          aria-label={locale === 'zh' ? '文件排序' : 'Sort files'}
          value={fileSort}
          onChange={(e) => setFileSort(e.target.value as 'name' | 'size' | 'kind')}
          style={{ width: 'auto' }}
        >
          <option value="name">{locale === 'zh' ? '按名称' : 'By name'}</option>
          <option value="size">{locale === 'zh' ? '按大小' : 'By size'}</option>
          <option value="kind">{locale === 'zh' ? '按类型' : 'By type'}</option>
        </Select>
        {selectedPaths.length > 0 && (
          <Button size="sm" variant="danger" icon={<Trash2 size={13} />} onClick={handleBatchDelete}>
            {t('common.delete')} ({selectedPaths.length})
          </Button>
        )}
        <DirtyBadge dirty={editorDirty} />
      </div>

      {/* Split inside Pane: File Listing (top) + Independent Inline Editor (bottom in Dual Mode) */}
      <div className="flex min-h-0 flex-1 flex-col divide-y divide-[var(--border-subtle)] overflow-hidden">
        <div className={`${dockEditorInline && editor ? 'h-[48%]' : 'flex-1'} overflow-auto`}>
          {loadingDir && entries.length === 0 ? (
            <div className="p-3">
              <Skeleton rows={4} label={locale === 'zh' ? '正在加载目录…' : 'Loading directory…'} />
            </div>
          ) : (
          <table className="w-full border-collapse text-left text-xs">
            <thead className="sticky top-0 z-10 border-b border-subtle bg-panel text-[11px] text-muted">
              <tr>
                <th className="w-7 py-2 pl-2.5 pr-1">
                  <input
                    type="checkbox"
                    aria-label={t('sftp.selectAll')}
                    checked={allSelected}
                    onChange={toggleSelectAll}
                    title={t('sftp.selectAll')}
                  />
                </th>
                <th className="px-2 py-2 font-medium">{t('sftp.colName')}</th>
                <th className="px-2 py-2 font-medium">{t('sftp.colSize')}</th>
                <th className="px-2 py-2 font-medium">{t('sftp.colMode')}</th>
                <th className="px-2 py-2 text-right font-medium">{t('sftp.colActions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--border-subtle)]">
              {visibleEntries.map((entry) => {
                const isOpened = editor?.path === entry.path;
                const isChecked = selectedPaths.includes(entry.path);
                return (
                  <tr
                    key={entry.path}
                    className={`transition ${
                      isOpened || isChecked ? 'bg-[var(--accent-soft)]' : 'hover-elevated'
                    }`}
                  >
                    <td className="py-1.5 pl-2.5 pr-1">
                      <input
                        type="checkbox"
                        checked={isChecked}
                        onChange={() => toggleSelect(entry.path)}
                      />
                    </td>
                    <td className="max-w-[210px] px-2 py-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          if (entry.kind === 'dir') {
                            if (hostId) void loadDirectory(hostId, entry.path);
                          } else {
                            void openFile(entry.path);
                          }
                        }}
                        className="flex w-full items-center gap-2 text-left"
                      >
                        {entry.kind === 'dir' ? (
                          <Folder className="h-3.5 w-3.5 shrink-0 text-warning" />
                        ) : entry.kind === 'symlink' ? (
                          <Link2 className="h-3.5 w-3.5 shrink-0 text-purple" />
                        ) : (
                          <FileCode2 className="h-3.5 w-3.5 shrink-0 text-accent" />
                        )}
                        <span className="truncate font-medium text-primary">{entry.name}</span>
                      </button>
                    </td>
                    <td className="font-mono-code whitespace-nowrap px-2 py-1.5 text-[11px] text-muted">
                      {entry.kind === 'dir' ? '—' : formatBytes(entry.size)}
                    </td>
                    <td
                      className="font-mono-code whitespace-nowrap px-2 py-1.5 text-[11px] text-muted"
                      title={entry.permissions_rwx}
                    >
                      {entry.permissions_octal}
                    </td>
                    <td className="whitespace-nowrap px-2 py-1.5 text-right">
                      <div className="inline-flex items-center gap-0.5">
                        {transferDirection && onTransferPaths && (
                          <button
                            type="button"
                            disabled={transferBusy}
                            onClick={() => onTransferPaths([entry.path])}
                            title={
                              transferDirection === 'right'
                                ? t('sftp.transferToRight')
                                : t('sftp.transferToLeft')
                            }
                            className="badge-accent rounded p-1 transition hover:opacity-90 disabled:opacity-40"
                          >
                            {transferDirection === 'right' ? (
                              <ArrowRight className="h-3.5 w-3.5" />
                            ) : (
                              <ArrowLeft className="h-3.5 w-3.5" />
                            )}
                          </button>
                        )}
                        {entry.kind !== 'dir' && hostId && (
                          <a
                            href={api.sftpDownloadUrl(hostId, entry.path)}
                            download={entry.name}
                            title={t('sftp.download')}
                            className="hover-elevated rounded p-1 text-muted hover-text-success"
                          >
                            <Download className="h-3.5 w-3.5" />
                          </a>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleRename(entry)}
                          title={t('sftp.rename')}
                          className="hover-elevated rounded p-1 text-muted hover:text-primary"
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleChmod(entry)}
                          title={t('sftp.chmod')}
                          className="hover-elevated rounded p-1 text-muted hover-text-warning"
                        >
                          <Shield className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDelete(entry)}
                          title={t('common.delete')}
                          className="hover-elevated rounded p-1 text-muted hover-text-danger"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
              {!loadingDir && visibleEntries.length === 0 && (
                <tr>
                  <td colSpan={5} className="p-4">
                    <EmptyState
                      icon={<Folder size={20} />}
                      title={fileQuery ? (locale === 'zh' ? '无匹配文件' : 'No matching files') : t('sftp.emptyDir')}
                      actions={
                        fileQuery ? (
                          <Button size="sm" onClick={() => setFileQuery('')}>
                            {locale === 'zh' ? '清除搜索' : 'Clear search'}
                          </Button>
                        ) : undefined
                      }
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          )}
        </div>
        {promptModal && (
          <Modal
            open
            busy={promptBusy}
            title={promptModal.title}
            onClose={() => {
              if (!promptBusy) setPromptModal(null);
            }}
          >
            <form
              onSubmit={async (e) => {
                e.preventDefault();
                if (promptBusy || !promptModal.value.trim()) return;
                setPromptBusy(true);
                try {
                  await promptModal.onSubmit(promptModal.value);
                  setPromptModal(null);
                } finally {
                  setPromptBusy(false);
                }
              }}
              className="flex flex-col gap-3"
            >
              <label className="flex flex-col gap-1.5 text-xs font-medium text-secondary">
                <span>{promptModal.label}</span>
                <Input
                  autoFocus
                  value={promptModal.value}
                  placeholder={promptModal.placeholder}
                  onChange={(e) =>
                    setPromptModal((prev) => (prev ? { ...prev, value: e.target.value } : null))
                  }
                />
              </label>
              <div className="flex justify-end gap-2">
                <Button variant="secondary" disabled={promptBusy} onClick={() => setPromptModal(null)}>
                  {t('common.cancel')}
                </Button>
                <Button type="submit" variant="primary" loading={promptBusy} disabled={!promptModal.value.trim()}>
                  {promptModal.confirmLabel}
                </Button>
              </div>
            </form>
          </Modal>
        )}
        {confirmState && (
          <ConfirmModal
            open
            title={confirmState.title}
            description={confirmState.description}
            impacts={confirmState.impacts}
            confirmLabel={confirmState.confirmLabel}
            busy={confirmBusy}
            onCancel={() => {
              if (!confirmBusy) setConfirmState(null);
            }}
            onConfirm={async () => {
              setConfirmBusy(true);
              try {
                await confirmState.onConfirm();
                setConfirmState(null);
              } finally {
                setConfirmBusy(false);
              }
            }}
          />
        )}

        {/* Docked per-pane CodeMirror editor in Dual-Pane mode: edit TWO files side-by-side! */}
        {dockEditorInline && editor && (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <InlineEditor
              hostName={hostName}
              filePath={editor.path}
              perms={editor.perms}
              content={editor.content}
              originalContent={editor.original}
              loading={editor.loading}
              saving={editor.saving}
              error={editor.error}
              onChange={handleEditorChange}
              onSave={() => void saveEditor()}
              onClose={closeEditor}
            />
          </div>
        )}
      </div>

      {/* Rich Directory & Selection Stats Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-subtle px-3 py-1.5 text-[11px] text-muted">
        <span>
          {t('sftp.paneStats', {
            dirs: stats.dirs,
            files: stats.files,
            size: formatBytes(stats.totalSize),
          })}
        </span>
        {stats.selectedCount > 0 && (
          <span className="font-medium text-accent">
            {t('sftp.selectedStats', {
              n: stats.selectedCount,
              size: formatBytes(stats.selectedSize),
            })}
          </span>
        )}
      </div>
    </div>
  );
}

interface SftpSessionViewProps {
  hosts: HostDto[];
  initialLeftHostId: string | null;
  initialRightHostId: string | null;
  visible: boolean;
  onLabelChange: (label: string) => void;
  onHostKeyMismatch: (details: HostKeyMismatchDetails) => void;
  onToast: (msg: string) => void;
}

function SftpSessionView({
  hosts,
  initialLeftHostId,
  initialRightHostId,
  visible,
  onLabelChange,
  onHostKeyMismatch,
  onToast,
}: SftpSessionViewProps) {
  const { t, locale } = useI18n();
  const [dualMode, setDualMode] = useState(false);
  const [leftHostId, setLeftHostId] = useState<string | null>(initialLeftHostId);
  const [rightHostId, setRightHostId] = useState<string | null>(initialRightHostId);

  const [leftCwd, setLeftCwd] = useState('.');
  const [rightCwd, setRightCwd] = useState('.');
  const [leftRefreshSeq, setLeftRefreshSeq] = useState(0);
  const [rightRefreshSeq, setRightRefreshSeq] = useState(0);

  const [transferring, setTransferring] = useState(false);
  const [transferStatus, setTransferStatus] = useState<{
    currentFile: string;
    filesDone: number;
    bytes: number;
  } | null>(null);
  const [narrow, setNarrow] = useState(() => window.innerWidth < 900);
  const [narrowPane, setNarrowPane] = useState<'left' | 'right'>('left');

  useEffect(() => {
    const mq = window.matchMedia('(max-width: 899px)');
    const update = () => setNarrow(mq.matches);
    update();
    mq.addEventListener('change', update);
    return () => mq.removeEventListener('change', update);
  }, []);

  // Single-mode external editor bridge
  const [singleEditorBridge, setSingleEditorBridge] = useState<{
    editor: PaneEditorState | null;
    onChange: (v: string) => void;
    onSave: () => void;
    onClose: () => void;
  } | null>(null);

  useEffect(() => {
    if (narrow && !dualMode && singleEditorBridge?.editor) {
      setNarrowPane('right');
    }
  }, [narrow, dualMode, singleEditorBridge?.editor?.path]);

  const mismatchRef = useRef(onHostKeyMismatch);
  mismatchRef.current = onHostKeyMismatch;
  const labelCbRef = useRef(onLabelChange);
  labelCbRef.current = onLabelChange;

  useEffect(() => {
    setLeftHostId((curr) =>
      curr && hosts.some((h) => h.id === curr) ? curr : hosts[0]?.id ?? null,
    );
    setRightHostId((curr) => {
      if (curr && hosts.some((h) => h.id === curr)) return curr;
      const other = hosts.find((h) => h.id !== (leftHostId ?? hosts[0]?.id));
      return other?.id ?? hosts[0]?.id ?? null;
    });
  }, [hosts, leftHostId]);

  const leftHostName = hosts.find((h) => h.id === leftHostId)?.name ?? 'SFTP';
  const rightHostName = hosts.find((h) => h.id === rightHostId)?.name ?? 'SFTP';

  useEffect(() => {
    const lbl = dualMode ? `${leftHostName} ⇄ ${rightHostName}` : leftHostName;
    labelCbRef.current(lbl);
  }, [dualMode, leftHostName, rightHostName]);

  // Ctrl+S / Cmd+S shortcut in single mode when this session tab is visible.
  useEffect(() => {
    if (!visible || dualMode || !singleEditorBridge?.editor) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        singleEditorBridge.onSave();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [visible, dualMode, singleEditorBridge]);

  const handleCrossTransfer = useCallback(
    async (direction: 'left-to-right' | 'right-to-left', sourcePaths: string[]) => {
      if (transferring || sourcePaths.length === 0) return;
      const srcHost = direction === 'left-to-right' ? leftHostId : rightHostId;
      const dstHost = direction === 'left-to-right' ? rightHostId : leftHostId;
      const dstDir = direction === 'left-to-right' ? rightCwd : leftCwd;
      if (!srcHost || !dstHost || !dstDir) return;

      setTransferring(true);
      setTransferStatus({ currentFile: sourcePaths[0], filesDone: 0, bytes: 0 });
      try {
        let finalSummary: { files: number; dirs: number; bytes: number } | null = null;
        let errMsg: string | null = null;
        await streamSsePost(
          '/sftp/transfer',
          {
            source_host_id: srcHost,
            source_paths: sourcePaths,
            dest_host_id: dstHost,
            dest_dir: dstDir,
          },
          (evt) => {
            const type = String(evt.type ?? '');
            if (type === 'progress') {
              setTransferStatus({
                currentFile: String(evt.current_file ?? ''),
                filesDone: Number(evt.files_done ?? 0),
                bytes: Number(evt.bytes_transferred ?? 0),
              });
            } else if (type === 'done') {
              finalSummary = {
                files: Number(evt.files_transferred ?? 0),
                dirs: Number(evt.dirs_created ?? 0),
                bytes: Number(evt.bytes_transferred ?? 0),
              };
            } else if (type === 'error') {
              errMsg = String(evt.error ?? 'Transfer failed');
            }
          },
        );

        if (errMsg) {
          onToast(errMsg);
        } else if (finalSummary) {
          const s = finalSummary as { files: number; dirs: number; bytes: number };
          onToast(
            t('sftp.transferDone', {
              files: s.files,
              dirs: s.dirs,
              bytes: formatBytes(s.bytes),
            }),
          );
          if (direction === 'left-to-right') {
            setRightRefreshSeq((n) => n + 1);
          } else {
            setLeftRefreshSeq((n) => n + 1);
          }
        }
      } catch (err) {
        if (err instanceof ApiError) {
          if (err.code === 'HOST_KEY_MISMATCH' && err.details) {
            mismatchRef.current(err.details as HostKeyMismatchDetails);
          }
          onToast(err.message);
        } else {
          onToast('SFTP cross-server transfer failed.');
        }
      } finally {
        setTransferring(false);
        setTransferStatus(null);
      }
    },
    [transferring, leftHostId, rightHostId, leftCwd, rightCwd, onToast, t],
  );

  return (
    <div className={visible ? 'flex min-h-0 flex-1 flex-col overflow-hidden' : 'hidden'}>
      {/* Session Mode & Transfer Status Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-subtle bg-panel px-3 py-1.5 text-xs">
        <div className="flex items-center gap-1 rounded-xl border border-subtle bg-canvas p-0.5">
          <button
            type="button"
            onClick={() => setDualMode(false)}
            className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium transition ${
              !dualMode ? 'badge-accent' : 'text-muted hover:text-primary'
            }`}
          >
            <PanelLeft className="h-3.5 w-3.5" />
            {t('sftp.singleMode')}
          </button>
          <button
            type="button"
            onClick={() => setDualMode(true)}
            className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-[11px] font-medium transition ${
              dualMode
                ? 'bg-warning-soft text-warning ring-1 ring-warning'
                : 'text-muted hover:text-primary'
            }`}
          >
            <Columns2 className="h-3.5 w-3.5" />
            {t('sftp.dualMode')}
          </button>
        </div>

        {transferring && transferStatus ? (
          <div className="flex items-center gap-2 rounded-xl border border-[var(--accent-ring)] bg-[var(--accent-soft)] px-3 py-1 text-[11px] font-medium text-primary">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-accent" />
            <span className="max-w-[460px] truncate">
              {t('sftp.transferring', {
                file: transferStatus.currentFile,
                files: transferStatus.filesDone,
                bytes: formatBytes(transferStatus.bytes),
              })}
            </span>
          </div>
        ) : dualMode ? (
          <div className="flex items-center gap-1.5 text-[11px] text-muted">
            <ArrowLeftRight className="h-3.5 w-3.5 text-warning" />
            <span>
              {leftHostName} ⇄ {rightHostName}
            </span>
          </div>
        ) : null}
      </div>

      {/* Narrow-screen (< 900px) single-pane switcher prevents horizontal clipping */}
      {narrow && (
        <div
          className="flex shrink-0 items-center gap-1.5 border-b border-subtle bg-panel px-3 py-1.5"
          role="tablist"
          aria-label={locale === 'zh' ? 'SFTP 窗格切换' : 'SFTP pane switcher'}
        >
          <button
            type="button"
            role="tab"
            aria-selected={narrowPane === 'left'}
            onClick={() => setNarrowPane('left')}
            className={`flex-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
              narrowPane === 'left'
                ? 'badge-accent'
                : 'border border-subtle bg-card text-secondary'
            }`}
          >
            {dualMode ? t('sftp.leftPane') : locale === 'zh' ? '文件列表' : 'Files'}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={narrowPane === 'right'}
            onClick={() => setNarrowPane('right')}
            className={`flex-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
              narrowPane === 'right'
                ? 'badge-accent'
                : 'border border-subtle bg-card text-secondary'
            }`}
          >
            {dualMode
              ? t('sftp.rightPane')
              : singleEditorBridge?.editor
                ? locale === 'zh'
                  ? '文件编辑器'
                  : 'Editor'
                : locale === 'zh'
                  ? '预览 / 编辑器'
                  : 'Editor'}
          </button>
        </div>
      )}

      {/* Main Content: Keep Left SftpPane always in slot 0 so switching Dual Mode preserves cwd & editor */}
      <div className="flex min-h-0 min-w-0 flex-1 divide-x divide-[var(--border-subtle)] overflow-hidden">
        <div
          className={`flex min-h-0 min-w-0 flex-col overflow-hidden ${
            narrow
              ? narrowPane === 'left'
                ? 'w-full flex-1'
                : 'hidden'
              : dualMode
                ? 'w-1/2'
                : 'w-[46%]'
          }`}
        >
          <SftpPane
            label={dualMode ? t('sftp.leftPane') : undefined}
            hosts={hosts}
            hostId={leftHostId}
            onSelectHost={setLeftHostId}
            onCwdChange={setLeftCwd}
            onHostKeyMismatch={onHostKeyMismatch}
            onToast={onToast}
            refreshSeq={leftRefreshSeq}
            dockEditorInline={dualMode}
            onExternalEditorState={dualMode ? undefined : setSingleEditorBridge}
            transferDirection={dualMode ? 'right' : undefined}
            transferBusy={transferring}
            onTransferPaths={
              dualMode ? (paths) => void handleCrossTransfer('left-to-right', paths) : undefined
            }
          />
        </div>

        {dualMode ? (
          <div
            className={`flex min-h-0 min-w-0 flex-col overflow-hidden ${
              narrow ? (narrowPane === 'right' ? 'w-full flex-1' : 'hidden') : 'w-1/2'
            }`}
          >
            <SftpPane
              label={t('sftp.rightPane')}
              hosts={hosts}
              hostId={rightHostId}
              onSelectHost={setRightHostId}
              onCwdChange={setRightCwd}
              onHostKeyMismatch={onHostKeyMismatch}
              onToast={onToast}
              refreshSeq={rightRefreshSeq}
              dockEditorInline={true}
              transferDirection="left"
              transferBusy={transferring}
              onTransferPaths={(paths) => void handleCrossTransfer('right-to-left', paths)}
            />
          </div>
        ) : (
          <div
            className={`flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden ${
              narrow && narrowPane !== 'right' ? 'hidden' : ''
            }`}
          >
            {singleEditorBridge?.editor ? (
              <InlineEditor
                hostName={leftHostName}
                filePath={singleEditorBridge.editor.path}
                perms={singleEditorBridge.editor.perms}
                content={singleEditorBridge.editor.content}
                originalContent={singleEditorBridge.editor.original}
                loading={singleEditorBridge.editor.loading}
                saving={singleEditorBridge.editor.saving}
                error={singleEditorBridge.editor.error}
                onChange={singleEditorBridge.onChange}
                onSave={singleEditorBridge.onSave}
                onClose={singleEditorBridge.onClose}
              />
            ) : (
              <div className="flex flex-1 flex-col items-center justify-center bg-canvas p-6 text-center">
                <div className="badge-accent mb-3 flex h-12 w-12 items-center justify-center rounded-2xl">
                  <FileCode2 className="h-6 w-6" />
                </div>
                <p className="text-sm font-semibold text-primary">{t('sftp.editorTitle')}</p>
                <p className="mt-1.5 max-w-sm text-xs leading-relaxed text-muted">
                  {t('sftp.editorDesc')}
                </p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

export function SftpWorkspace({
  hosts,
  selectedHostId,
  openHostRequest,
  onHostKeyMismatch,
  onToast,
}: SftpWorkspaceProps) {
  const { t } = useI18n();
  const nextIdxRef = useRef(1);
  const [sessions, setSessions] = useState<SftpSessionMeta[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null);
  const [sessionLabels, setSessionLabels] = useState<Record<string, string>>({});
  const handledReqSeqRef = useRef<number>(0);

  const createSession = useCallback(
    (leftId?: string | null) => {
      const idx = nextIdxRef.current++;
      const lId = leftId ?? selectedHostId ?? hosts[0]?.id ?? null;
      const rId = hosts.find((h) => h.id !== lId)?.id ?? lId;
      const meta: SftpSessionMeta = {
        id: `sftp-sess-${Date.now()}-${idx}`,
        initialLeftHostId: lId,
        initialRightHostId: rId,
        index: idx,
      };
      setSessions((prev) => [...prev, meta]);
      setActiveSessionId(meta.id);
    },
    [hosts, selectedHostId],
  );

  // Create first SFTP session automatically once hosts load.
  useEffect(() => {
    if (hosts.length > 0 && sessions.length === 0) {
      createSession(selectedHostId ?? hosts[0].id);
    }
  }, [hosts, sessions.length, selectedHostId, createSession]);

  // When user explicitly clicks a host's SFTP button in the Sidebar, open or focus a session for that host!
  useEffect(() => {
    if (!openHostRequest || openHostRequest.seq === handledReqSeqRef.current) return;
    handledReqSeqRef.current = openHostRequest.seq;
    const hostName = hosts.find((h) => h.id === openHostRequest.hostId)?.name;
    const existing = sessions.find(
      (s) =>
        s.initialLeftHostId === openHostRequest.hostId ||
        (hostName && sessionLabels[s.id] === hostName),
    );
    if (existing) {
      setActiveSessionId(existing.id);
    } else {
      createSession(openHostRequest.hostId);
    }
  }, [openHostRequest, hosts, sessions, sessionLabels, createSession]);

  function closeSession(id: string) {
    setSessions((prev) => {
      const next = prev.filter((s) => s.id !== id);
      if (activeSessionId === id) {
        setActiveSessionId(next[next.length - 1]?.id ?? null);
      }
      return next;
    });
  }

  if (hosts.length === 0) {
    return (
      <div className="flex flex-1 items-center justify-center bg-canvas text-xs text-muted">
        {t('sftp.needHost')}
      </div>
    );
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden bg-canvas">
      {/* Multi-Session SFTP Tabs Strip */}
      <div className="flex items-center gap-1 overflow-x-auto border-b border-subtle bg-canvas px-2.5 py-1.5 text-xs">
        {sessions.map((s) => {
          const active = s.id === activeSessionId;
          const label = sessionLabels[s.id] ?? t('sftp.sessionTab', { n: s.index });
          return (
            <div
              key={s.id}
              className={`group flex shrink-0 items-center gap-1.5 rounded-xl border px-2.5 py-1 text-[11px] font-medium transition ${
                active
                  ? 'border-warning bg-warning-soft text-primary'
                  : 'hover-elevated border-subtle bg-panel text-muted hover:text-primary'
              }`}
            >
              <button
                type="button"
                onClick={() => setActiveSessionId(s.id)}
                className="flex items-center gap-1.5"
              >
                <Folder className="h-3 w-3 text-warning" />
                <span className="max-w-[180px] truncate">{label}</span>
              </button>
              {sessions.length > 1 && (
                <button
                  type="button"
                  onClick={() => closeSession(s.id)}
                  className="rounded p-0.5 text-muted hover-text-danger"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>
          );
        })}

        <button
          type="button"
          onClick={() => createSession()}
          title={t('sftp.newSession')}
          className="hover-elevated flex shrink-0 items-center gap-1 rounded-xl border border-dashed border-strong bg-panel px-2.5 py-1 text-[11px] font-medium text-secondary hover:text-primary"
        >
          <Plus className="h-3.5 w-3.5 text-accent" />
          {t('sftp.newSession')}
        </button>
      </div>

      {/* Keep ALL SFTP session views mounted via CSS hidden so progress, directories & unsaved edits persist! */}
      {sessions.map((s) => (
        <SftpSessionView
          key={s.id}
          hosts={hosts}
          initialLeftHostId={s.initialLeftHostId}
          initialRightHostId={s.initialRightHostId}
          visible={s.id === activeSessionId}
          onLabelChange={(lbl) =>
            setSessionLabels((prev) => (prev[s.id] === lbl ? prev : { ...prev, [s.id]: lbl }))
          }
          onHostKeyMismatch={onHostKeyMismatch}
          onToast={onToast}
        />
      ))}
    </div>
  );
}
