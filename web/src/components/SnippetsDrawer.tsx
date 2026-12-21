import { useMemo, useState, type FormEvent } from 'react';
import { ClipboardPaste, Pencil, Play, Plus, Search, Trash2, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { SnippetRecord } from '../types';
import { ConfirmModal, DirtyBadge, useDirtyGuard } from '../ui';

interface SnippetsDrawerProps {
  snippets: SnippetRecord[];
  onClose: () => void;
  onRefresh: () => void;
  onSendCommand: (command: string, execute: boolean) => void;
}

export function SnippetsDrawer({
  snippets,
  onClose,
  onRefresh,
  onSendCommand,
}: SnippetsDrawerProps) {
  const { t, locale } = useI18n();
  const zh = locale === 'zh';
  const [search, setSearch] = useState('');
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<SnippetRecord | null>(null);
  const [name, setName] = useState('');
  const [command, setCommand] = useState('');
  const [description, setDescription] = useState('');
  const [tagsText, setTagsText] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<SnippetRecord | null>(null);
  const formDirty =
    showForm &&
    (name !== (editing?.name ?? '') ||
      command !== (editing?.command ?? '') ||
      description !== (editing?.description ?? '') ||
      tagsText !== (editing?.tags.join(', ') ?? ''));
  useDirtyGuard(formDirty);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return snippets;
    return snippets.filter(
      (s) =>
        s.name.toLowerCase().includes(q) ||
        s.command.toLowerCase().includes(q) ||
        s.description.toLowerCase().includes(q) ||
        s.tags.some((tag) => tag.toLowerCase().includes(q)),
    );
  }, [snippets, search]);

  function openNew() {
    setEditing(null);
    setName('');
    setCommand('');
    setDescription('');
    setTagsText('');
    setError(null);
    setShowForm(true);
  }

  function openEdit(s: SnippetRecord) {
    setEditing(s);
    setName(s.name);
    setCommand(s.command);
    setDescription(s.description);
    setTagsText(s.tags.join(', '));
    setError(null);
    setShowForm(true);
  }

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const payload = {
        name: name.trim(),
        command,
        description: description.trim(),
        tags: tagsText
          .split(',')
          .map((tag) => tag.trim())
          .filter(Boolean),
      };
      if (editing) {
        await api.updateSnippet(editing.id, payload);
      } else {
        await api.createSnippet(payload);
      }
      setShowForm(false);
      onRefresh();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to save snippet.');
    } finally {
      setBusy(false);
    }
  }

  function handleDelete(s: SnippetRecord) {
    setPendingDelete(s);
  }

  return (
    <aside
      aria-label={t('snip.title')}
      className="flex h-full w-full max-w-80 shrink-0 flex-col border-l border-subtle bg-panel"
    >
      <div className="flex h-12 items-center justify-between border-b border-subtle px-4">
        <div className="flex items-center gap-2 text-xs font-semibold text-primary">
          <span>{t('snip.title')}</span>
          <DirtyBadge dirty={formDirty} />
        </div>
        <ConfirmModal
          open={Boolean(pendingDelete)}
          title={pendingDelete ? (zh ? `删除命令片段「${pendingDelete.name}」` : `Delete snippet "${pendingDelete.name}"`) : ''}
          description={pendingDelete ? t('snip.confirmDelete', { name: pendingDelete.name }) : undefined}
          impacts={[zh ? '该常用命令片段将被永久移除' : 'This command snippet will be permanently deleted']}
          confirmLabel={t('common.delete')}
          busy={busy}
          onCancel={() => setPendingDelete(null)}
          onConfirm={async () => {
            if (!pendingDelete) return;
            setBusy(true);
            try {
              await api.deleteSnippet(pendingDelete.id);
              setPendingDelete(null);
              onRefresh();
            } finally {
              setBusy(false);
            }
          }}
        />
        <div className="flex items-center gap-1">
          <button
            onClick={openNew}
            title={t('snip.new')}
            className="badge-accent rounded-lg p-1.5"
          >
            <Plus className="h-3.5 w-3.5" />
          </button>
          <button
            onClick={onClose}
            className="hover-elevated rounded-lg p-1.5 text-muted hover:text-primary"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      {showForm ? (
        <form onSubmit={handleSave} className="space-y-3 overflow-y-auto p-3.5 text-xs">
          <div className="font-semibold text-primary">
            {editing ? t('snip.edit') : t('snip.create')}
          </div>
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('snip.namePlaceholder')}
            className="input-themed w-full rounded-xl px-3 py-2"
          />
          <textarea
            required
            rows={4}
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            placeholder={t('snip.cmdPlaceholder')}
            className="input-themed font-mono-code w-full rounded-xl px-3 py-2 text-[11px]"
          />
          <input
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder={t('snip.descPlaceholder')}
            className="input-themed w-full rounded-xl px-3 py-2"
          />
          <input
            value={tagsText}
            onChange={(e) => setTagsText(e.target.value)}
            placeholder={t('snip.tagsPlaceholder')}
            className="input-themed w-full rounded-xl px-3 py-2"
          />
          {error && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-400">
              {error}
            </div>
          )}
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="hover-elevated rounded-lg border border-subtle px-3 py-1.5 text-secondary"
            >
              {t('common.cancel')}
            </button>
            <button
              type="submit"
              disabled={busy}
              className="btn-accent rounded-lg px-3.5 py-1.5 font-semibold"
            >
              {busy ? t('common.saving') : t('common.save')}
            </button>
          </div>
        </form>
      ) : (
        <>
          <div className="border-b border-subtle p-2.5">
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('snip.searchPlaceholder')}
                className="input-themed w-full rounded-xl py-1.5 pr-2.5 pl-8 text-xs"
              />
            </div>
          </div>

          <div className="flex-1 space-y-2 overflow-y-auto p-2.5">
            {filtered.length === 0 ? (
              <div className="mt-8 px-4 text-center text-xs leading-relaxed text-muted">
                {t('snip.empty')}
              </div>
            ) : (
              filtered.map((s) => (
                <div key={s.id} className="rounded-xl border border-subtle bg-card p-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold text-primary">{s.name}</div>
                      {s.description && (
                        <div className="mt-0.5 text-[11px] text-muted">{s.description}</div>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-0.5">
                      <button
                        onClick={() => openEdit(s)}
                        title={t('common.edit')}
                        className="hover-elevated rounded p-1 text-muted hover:text-primary"
                      >
                        <Pencil className="h-3 w-3" />
                      </button>
                      <button
                        onClick={() => handleDelete(s)}
                        title={t('common.delete')}
                        className="hover-elevated rounded p-1 text-muted hover:text-rose-400"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </div>

                  <pre className="font-mono-code mt-2 overflow-x-auto rounded-lg bg-input px-2.5 py-1.5 text-[11px] text-accent">
                    {s.command}
                  </pre>

                  <div className="mt-2 flex items-center justify-end gap-1.5">
                    <button
                      onClick={() => onSendCommand(s.command, false)}
                      className="hover-elevated flex items-center gap-1 rounded-lg border border-subtle bg-panel px-2.5 py-1 text-[11px] text-secondary"
                    >
                      <ClipboardPaste className="h-3 w-3" />
                      {t('snip.paste')}
                    </button>
                    <button
                      onClick={() => onSendCommand(s.command, true)}
                      className="flex items-center gap-1 rounded-lg bg-emerald-500/20 px-2.5 py-1 text-[11px] font-medium text-emerald-400 hover:bg-emerald-500/30"
                    >
                      <Play className="h-3 w-3" />
                      {t('snip.run')}
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </>
      )}
    </aside>
  );
}
