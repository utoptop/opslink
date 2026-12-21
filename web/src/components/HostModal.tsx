import { useRef, useState, type ChangeEvent, type DragEvent, type FormEvent } from 'react';
import { FileKey2, KeyRound, ShieldCheck, Trash2, Upload, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { AuthType, HostDto } from '../types';
import { Button, ConfirmModal, DirtyBadge, ErrorBanner, Modal, useDirtyGuard, useToast } from '../ui';

interface HostModalProps {
  hosts: HostDto[];
  editing: HostDto | null;
  onClose: () => void;
  onSaved: () => void;
}

export function HostModal({ hosts, editing, onClose, onSaved }: HostModalProps) {
  const { t, locale } = useI18n();
  const zh = locale === 'zh';
  const toast = useToast();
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
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [knownHostCleared, setKnownHostCleared] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [confirmResetKey, setConfirmResetKey] = useState(false);

  const dirty =
    name !== (editing?.name ?? '') ||
    hostname !== (editing?.hostname ?? '') ||
    port !== String(editing?.port ?? 22) ||
    username !== (editing?.username ?? 'root') ||
    authType !== (editing?.auth_type ?? 'private_key') ||
    password !== '' ||
    privateKey !== '' ||
    passphrase !== '' ||
    clearPassphrase ||
    jumpHostId !== (editing?.jump_host_id ?? '') ||
    tagsText !== (editing?.tags.join(', ') ?? '') ||
    notes !== (editing?.notes ?? '');

  useDirtyGuard(dirty);

  const requestClose = () => {
    if (busy) return;
    if (dirty) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  };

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
    if (busy) return;
    setError(null);
    const nextErrs: Record<string, string> = {};
    if (!name.trim()) nextErrs.name = zh ? '请输入主机名称' : 'Host name is required';
    if (!username.trim()) nextErrs.username = zh ? '请输入用户名' : 'Username is required';
    if (!hostname.trim()) nextErrs.hostname = zh ? '请输入主机地址' : 'Hostname is required';
    const parsedPort = Number.parseInt(port, 10);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      nextErrs.port = t('hostModal.errPort');
    }
    if (authType === 'password' && !editing?.has_password && !password) {
      nextErrs.auth = zh ? '请输入 SSH 登录密码' : 'Password is required';
    }
    if (authType === 'private_key' && !editing?.has_private_key && !privateKey.trim()) {
      nextErrs.auth = zh ? '请粘贴或上传 SSH 私钥' : 'SSH private key is required';
    }
    setFieldErrors(nextErrs);
    if (Object.keys(nextErrs).length > 0) {
      setError(Object.values(nextErrs)[0]);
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
        toast.push(zh ? `已保存主机「${payload.name}」` : `Saved host "${payload.name}"`, 'success');
      } else {
        await api.createHost(payload);
        toast.push(zh ? `已创建主机「${payload.name}」` : `Created host "${payload.name}"`, 'success');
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
    <>
      <Modal
        open
        busy={busy}
        onClose={requestClose}
        title={
          <>
            <span>{editing ? t('hostModal.editTitle', { name: editing.name }) : t('hostModal.addTitle')}</span>
            <DirtyBadge dirty={dirty} />
          </>
        }
      >
        <form id="host-modal-form" onSubmit={handleSubmit} noValidate className="space-y-4 text-xs">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.name')} *</label>
              <input
                required
                aria-invalid={Boolean(fieldErrors.name) || undefined}
                value={name}
                onChange={(e) => {
                  setName(e.target.value);
                  setFieldErrors((p) => ({ ...p, name: '' }));
                }}
                placeholder="prod-eu-1"
                className="input-themed w-full rounded-xl px-3 py-2"
              />
              {fieldErrors.name && <span className="ui-field-error">{fieldErrors.name}</span>}
            </div>
            <div>
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.username')} *</label>
              <input
                required
                aria-invalid={Boolean(fieldErrors.username) || undefined}
                value={username}
                onChange={(e) => {
                  setUsername(e.target.value);
                  setFieldErrors((p) => ({ ...p, username: '' }));
                }}
                placeholder="root"
                className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
              />
              {fieldErrors.username && <span className="ui-field-error">{fieldErrors.username}</span>}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.hostname')} *</label>
              <input
                required
                aria-invalid={Boolean(fieldErrors.hostname) || undefined}
                value={hostname}
                onChange={(e) => {
                  setHostname(e.target.value);
                  setFieldErrors((p) => ({ ...p, hostname: '' }));
                }}
                placeholder="10.0.0.12 / server.example.com"
                className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
              />
              {fieldErrors.hostname && <span className="ui-field-error">{fieldErrors.hostname}</span>}
            </div>
            <div>
              <label className="mb-1 block font-medium text-secondary">{t('hostModal.port')} *</label>
              <input
                required
                type="number"
                min={1}
                max={65535}
                aria-invalid={Boolean(fieldErrors.port) || undefined}
                value={port}
                onChange={(e) => {
                  setPort(e.target.value);
                  setFieldErrors((p) => ({ ...p, port: '' }));
                }}
                className="input-themed font-mono-code w-full rounded-xl px-3 py-2"
              />
              {fieldErrors.port && <span className="ui-field-error">{fieldErrors.port}</span>}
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
              <Button
                size="sm"
                variant="danger"
                onClick={() => setConfirmResetKey(true)}
                disabled={busy}
                icon={<Trash2 size={13} />}
              >
                {t('hostModal.resetKey')}
              </Button>
            </div>
          )}

          {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

          <div className="flex items-center justify-end gap-2 border-t border-subtle pt-4">
            <Button variant="secondary" disabled={busy} onClick={requestClose}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" variant="primary" loading={busy}>
              {busy
                ? t('hostModal.saving')
                : editing
                  ? t('hostModal.saveChanges')
                  : t('hostModal.createHost')}
            </Button>
          </div>
        </form>
      </Modal>
      <ConfirmModal
        open={confirmDiscard}
        title={zh ? '放弃未保存的更改？' : 'Discard unsaved changes?'}
        description={zh ? '当前主机表单存在尚未保存的修改。' : 'You have unsaved changes in this host form.'}
        impacts={[zh ? '关闭后未提交的表单字段将丢失' : 'Unsaved form fields will be lost']}
        confirmLabel={zh ? '放弃并关闭' : 'Discard & close'}
        onCancel={() => setConfirmDiscard(false)}
        onConfirm={() => {
          setConfirmDiscard(false);
          onClose();
        }}
      />
      <ConfirmModal
        open={confirmResetKey}
        title={zh ? '重置受信任 SSH 主机指纹？' : 'Reset trusted SSH host fingerprint?'}
        description={editing ? `${editing.name} (${editing.hostname}:${editing.port})` : undefined}
        impacts={[
          zh ? '清除已记录的 TOFU 主机公钥指纹' : 'Clears stored TOFU host key fingerprint',
          zh ? '下次连接将重新校验并锁定新指纹，无人值守 SSH 授权需重新确认' : 'Next connection re-pins the host key; unattended SSH grants must be re-verified',
        ]}
        confirmLabel={zh ? '确认重置' : 'Reset fingerprint'}
        busy={busy}
        onCancel={() => setConfirmResetKey(false)}
        onConfirm={async () => {
          await handleClearKnownHost();
          setConfirmResetKey(false);
        }}
      />
    </>
  );
}
