import { useState } from 'react';
import { ShieldAlert, X } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { HostKeyMismatchDetails } from '../types';

interface HostKeyAlertModalProps {
  mismatch: HostKeyMismatchDetails;
  onClose: () => void;
  onAccepted: () => void;
}

export function HostKeyAlertModal({ mismatch, onClose, onAccepted }: HostKeyAlertModalProps) {
  const { t } = useI18n();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleAccept() {
    setBusy(true);
    setError(null);
    try {
      await api.trustHostKey(
        mismatch.host_id,
        mismatch.presented_algorithm,
        mismatch.presented_fingerprint,
      );
      onAccepted();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update trusted host key.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs">
      <div className="surface-modal w-full max-w-xl rounded-2xl border-danger">
        <div className="flex items-start justify-between rounded-t-2xl border-b border-danger bg-danger-soft px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-danger-soft text-danger">
              <ShieldAlert className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-danger">{t('hostKey.title')}</h2>
              <p className="text-xs text-danger">
                {t('hostKey.blockedDesc', { addr: `${mismatch.hostname}:${mismatch.port}` })}
              </p>
            </div>
          </div>
          <button onClick={onClose} className="hover-elevated rounded-lg p-1 text-muted">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 px-6 py-5 text-xs">
          <p className="leading-relaxed text-secondary">{t('hostKey.warningBody')}</p>

          <div className="space-y-2.5 rounded-xl border border-subtle bg-panel p-4">
            <div>
              <div className="mb-1 text-[11px] font-medium text-muted">
                {t('hostKey.expected', { algo: mismatch.expected_algorithm })}
              </div>
              <div className="font-mono-code break-all rounded-lg bg-input px-2.5 py-1.5 text-success">
                {mismatch.expected_fingerprint}
              </div>
            </div>
            <div>
              <div className="mb-1 text-[11px] font-medium text-danger">
                {t('hostKey.presented', { algo: mismatch.presented_algorithm })}
              </div>
              <div className="font-mono-code break-all rounded-lg bg-danger-soft px-2.5 py-1.5 text-danger ring-1 ring-danger">
                {mismatch.presented_fingerprint}
              </div>
            </div>
          </div>

          {error && (
            <div className="rounded-xl border border-danger bg-danger-soft px-3 py-2 text-danger">
              {error}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2.5 border-t border-subtle px-6 py-4">
          <button
            type="button"
            onClick={onClose}
            className="hover-elevated rounded-xl border border-subtle bg-panel px-4 py-2 text-xs font-medium text-secondary"
          >
            {t('hostKey.cancelKeepBlocked')}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={handleAccept}
            className="rounded-xl bg-danger px-4 py-2 text-xs font-semibold text-white hover-bg-danger disabled:opacity-60"
          >
            {busy ? t('hostKey.updating') : t('hostKey.acceptAndRetry')}
          </button>
        </div>
      </div>
    </div>
  );
}
