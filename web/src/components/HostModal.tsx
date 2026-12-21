import { useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from 'react';
import { FileKey2, KeyRound, ShieldCheck, Trash2, Upload, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { AuthType, HostDto } from '../types';

interface HostModalProps {
  hosts: HostDto[];
  editing: HostDto | null;
  onClose: () => void;
  onSaved: () => void;
}

export function HostModal({ hosts, editing, onClose, onSaved }: HostModalProps) {
  const { t } = useI18n();
  const [name, setName] = useState(editing?.name ?? '');
  const [hostname, setHostname] = useState(editing?.hostname ?? '');
  const [port, setPort] = useState(String(editing?.port ?? 22));
  const [username, setUsername] = useState(editing?.username ?? 'root');
  const [authType, setAuthType] = useState<AuthType>(editing?.auth_type ?? 'private_key');
  const [password, setPassword] = useState('');
  const [privateKey, setPrivateKey] = useState('');
  const [uploadedKeyInfo, setUploadedKeyInfo] = useState<{ name: string; size: number } | null>(
    null,
  );
  const [draggingKey, setDraggingKey] = useState(false);
  const keyFileInputRef = useRef<HTMLInputElement | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [clearPassphrase, setClearPassphrase] = useState(false);
  const [jumpHostId, setJumpHostId] = useState(editing?.jump_host_id ?? '');
  const [tagsText, setTagsText] = useState(editing?.tags.join(', ') ?? '');
  const [notes, setNotes] = useState(editing?.notes ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [knownHostCleared, setKnownHostCleared] = useState(false);

  const jumpCandidates = hosts.filter((h) => h.id !== editing?.id);

  async function loadKeyFile(file: File) {
    setError(null);
    if (file.size > 256 * 1024) {
      setError(t('hostModal.keyFileTooBig'));
      return;
    }
    try {
      const text = await file.text();
      setPrivateKey(text);
      setUploadedKeyInfo({ name: file.name, size: file.size });
    } catch {
      setError('Failed to read selected key file.');
    }
  }

  async function handleKeyFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (file) {
      await loadKeyFile(file);
    }
  }

  async function handleKeyDrop(e: DragEvent<HTMLTextAreaElement>) {
    e.preventDefault();
    setDraggingKey(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      await loadKeyFile(file);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    const parsedPort = Number.parseInt(port, 10);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setError(t('hostModal.errPort'));
      return;
    }

    const tags = tagsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const payload = {
      name: name.trim(),
      hostname: hostname.trim(),
      port: parsedPort,
      username: username.trim(),
      auth_type: authType,
      password: authType === 'password' && password ? password : undefined,
      private_key: authType === 'private_key' && privateKey.trim() ? privateKey : undefined,
      passphrase:
        authType === 'private_key' && !clearPassphrase && passphrase ? passphrase : undefined,
      clear_passphrase: editing ? clearPassphrase : undefined,
      jump_host_id: jumpHostId || null,
      tags,
      notes,
    };

    setBusy(true);
    try {
      if (editing) {
        await api.updateHost(editing.id, payload);
      } else {
        await api.createHost(payload);
      }
      onSaved();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to save host.');
    } finally {
      setBusy(false);
    }
  }

  async function handleClearKnownHost() {
    if (!editing) return;
    setBusy(true);
    try {
      await api.clearKnownHost(editing.id);
      setKnownHostCleared(true);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to clear known host key.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-xs">
      <div className="surface-modal flex max-h-[90vh] w-full max-w-xl flex-col rounded-2xl">
        <div className="flex items-center justify-between border-b border-subtle px-6 py-4">
          <h2 className="text-base font-semibold text-primary">
            {editing ? t('hostModal.editTitle', { name: editing.name }) : t('hostModal.addTitle')}
          </h2>
          <button
            onClick={onClose}
            className="hover-elevated rounded-lg p-1.5 text-muted hover:text-primary"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4 overflow-y-auto px-6 py-5 text-xs">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.name')} *</label>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="prod-eu-1"
                className="input-themed w-full rounded-xl px-3 py-2"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.username')} *</label>
              <input
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="root"
                className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
              />
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div className="col-span-2">
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.hostname')} *</label>
              <input
                required
                value={hostname}
                onChange={(e) => setHostname(e.target.value)}
                placeholder="10.0.0.12 / server.example.com"
                className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
              />
            </div>
            <div>
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.port')} *</label>
              <input
                required
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
              />
            </div>
          </div>

          <div>
            <label className="mb-1.5 block font-medium text-secondary">{t('hostModal.authMethod')}</label>
            <div className="grid grid-cols-2 gap-2 rounded-xl border border-subtle bg-panel p-1">
              <button
                type="button"
                onClick={() => setAuthType('private_key')}
                className={`flex items-center justify-center gap-1.5 rounded-lg py-1.5 font-medium transition ${
                  authType === 'private_key' ? 'badge-accent' : 'text-muted hover:text-primary'
                }`}
              >
                <KeyRound className="h-3.5 w-3.5" />
                {t('hostModal.privateKey')}
              </button>
              <button
                type="button"
                onClick={() => setAuthType('password')}
                className={`flex items-center justify-center gap-1.5 rounded-lg py-1.5 font-medium transition ${
                  authType === 'password' ? 'badge-accent' : 'text-muted hover:text-primary'
                }`}
              >
                {t('hostModal.password')}
              </button>
            </div>
          </div>

          {authType === 'password' ? (
            <div>
              <label className="mb-1 flex items-center justify-between font-medium text-secondary">
                <span>
                  {t('hostModal.passwordLabel')} {!editing?.has_password && '*'}
                </span>
                {editing?.has_password && (
                  <span className="text-[11px] font-normal text-emerald-400">
                    {t('hostModal.vaultKeepHint')}
                  </span>
                )}
              </label>
              <input
                type="password"
                required={!editing?.has_password}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={
                  editing?.has_password
                    ? t('hostModal.passwordKeepPlaceholder')
                    : t('hostModal.passwordNewPlaceholder')
                }
                className="input-themed w-full rounded-xl px-3 py-2"
              />
            </div>
          ) : (
            <div className="space-y-3">
              <div>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <label className="font-medium text-secondary">
                    {t('hostModal.privateKeyLabel')} {!editing?.has_private_key && '*'}
                  </label>
                  <div className="flex items-center gap-2">
                    {editing?.has_private_key && !uploadedKeyInfo && (
                      <span className="text-[11px] font-normal text-emerald-400">
                        {t('hostModal.vaultKeepHint')}
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => keyFileInputRef.current?.click()}
                      className="badge-accent flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold transition hover:opacity-90"
                    >
                      <Upload className="h-3 w-3" />
                      {t('hostModal.uploadKeyFile')}
                    </button>
                    <input
                      ref={keyFileInputRef}
                      type="file"
                      accept=".pem,.key,.ppk,.pub,.txt,*"
                      className="hidden"
                      onChange={(e) => void handleKeyFileChange(e)}
                    />
                  </div>
                </div>

                {uploadedKeyInfo && (
                  <div className="mb-1.5 flex items-center justify-between rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1 text-[11px] text-emerald-400">
                    <span className="flex items-center gap-1.5 truncate">
                      <FileKey2 className="h-3.5 w-3.5 shrink-0" />
                      {t('hostModal.keyFileLoaded', {
                        name: uploadedKeyInfo.name,
                        size: `${uploadedKeyInfo.size} B`,
                      })}
                    </span>
                    <button
                      type="button"
                      onClick={() => {
                        setPrivateKey('');
                        setUploadedKeyInfo(null);
                      }}
                      className="ml-2 text-muted hover:text-primary"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                )}

                <textarea
                  rows={4}
                  required={!editing?.has_private_key}
                  value={privateKey}
                  onChange={(e) => {
                    setPrivateKey(e.target.value);
                    if (uploadedKeyInfo) setUploadedKeyInfo(null);
                  }}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDraggingKey(true);
                  }}
                  onDragLeave={() => setDraggingKey(false)}
                  onDrop={(e) => void handleKeyDrop(e)}
                  placeholder={
                    editing?.has_private_key
                      ? t('hostModal.privateKeyKeepPlaceholder')
                      : '-----BEGIN OPENSSH PRIVATE KEY-----'
                  }
                  className={`input-themed font-mono-code w-full rounded-xl px-3 py-2 text-[11px] transition ${
                    draggingKey ? 'ring-2 ring-[var(--accent)]' : ''
                  }`}
                />
                <div className="mt-1 text-[10px] text-muted">{t('hostModal.dropKeyHint')}</div>
              </div>

              <div>
                <label className="mb-1 flex items-center justify-between font-medium text-secondary">
                  <span>{t('hostModal.passphraseLabel')}</span>
                  {editing?.has_passphrase && !clearPassphrase && (
                    <span className="text-[11px] font-normal text-emerald-400">
                      {t('hostModal.vaultKeepHint')}
                    </span>
                  )}
                </label>
                <input
                  type="password"
                  disabled={clearPassphrase}
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  placeholder={
                    editing?.has_passphrase
                      ? t('hostModal.passphraseKeepPlaceholder')
                      : t('hostModal.passphraseNewPlaceholder')
                  }
                  className="input-themed w-full rounded-xl px-3 py-2 disabled:opacity-50"
                />
                {editing?.has_passphrase && (
                  <label className="mt-1.5 flex items-center gap-2 text-[11px] text-muted">
                    <input
                      type="checkbox"
                      checked={clearPassphrase}
                      onChange={(e) => setClearPassphrase(e.target.checked)}
                    />
                    {t('hostModal.removePassphrase')}
                  </label>
                )}
              </div>
            </div>
          )}

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.jumpHost')}</label>
              <select
                value={jumpHostId}
                onChange={(e) => setJumpHostId(e.target.value)}
                className="input-themed w-full rounded-xl px-3 py-2"
              >
                <option value="">{t('hostModal.directConn')}</option>
                {jumpCandidates.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name} ({h.username}@{h.hostname}:{h.port})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.tags')}</label>
              <input
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder="prod, docker, eu"
                className="input-themed w-full rounded-xl px-3 py-2"
              />
            </div>
          </div>

          <div>
            <label className="mb-1 block font-medium text-secondary">{t('hostModal.notes')}</label>
            <textarea
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={t('hostModal.notesPlaceholder')}
              className="input-themed w-full rounded-xl px-3 py-2"
            />
          </div>

          {editing?.known_host && !knownHostCleared && (
            <div className="flex items-center justify-between gap-2 rounded-xl border border-subtle bg-panel p-3">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-400">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {t('hostModal.trustedTofu', { algo: editing.known_host.algorithm })}
                </div>
                <div className="font-mono-code mt-0.5 truncate text-[11px] text-muted">
                  {editing.known_host.fingerprint}
                </div>
              </div>
              <button
                type="button"
                onClick={handleClearKnownHost}
                disabled={busy}
                className="flex shrink-0 items-center gap-1 rounded-lg border border-subtle px-2.5 py-1 text-[11px] text-secondary hover:border-rose-500/50 hover:text-rose-400"
              >
                <Trash2 className="h-3 w-3" />
                {t('hostModal.resetKey')}
              </button>
            </div>
          )}

          {error && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-400">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 border-t border-subtle pt-4">
            <button
              type="button"
              onClick={onClose}
              className="hover-elevated rounded-xl border border-subtle bg-panel px-4 py-2 font-medium text-secondary"
            >
              {t('common.cancel')}
            </button>
            <button
              type="submit"
              disabled={busy}
              className="btn-accent rounded-xl px-4 py-2 font-semibold disabled:opacity-60"
            >
              {busy
                ? t('hostModal.saving')
                : editing
                  ? t('hostModal.saveChanges')
                  : t('hostModal.createHost')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
