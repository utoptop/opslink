import { useEffect, useId, useRef, useState } from 'react';
import { FullscreenButton } from './FullscreenButton';
import { Check, Languages, Palette } from 'lucide-react';
import { THEMES, useTheme } from '../lib/themes';
import { useI18n } from '../lib/i18n';

export function ThemeLangSwitcher({ compact = false }: { compact?: boolean }) {
  const { themeId, setThemeId } = useTheme();
  const { locale, setLocale, t } = useI18n();
  const [open, setOpen] = useState(false);
  const popRef = useRef<HTMLDivElement | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const themeListId = useId();

  useEffect(() => {
    if (!open) return;
    const onEscape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        setOpen(false);
        trigger.current?.focus();
      }
    };
    const onDocClick = (e: Event) => {
      if (popRef.current && !popRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('pointerdown', onDocClick);
    document.addEventListener('focusin', onDocClick);
    document.addEventListener('keydown', onEscape);
    return () => {
      document.removeEventListener('pointerdown', onDocClick);
      document.removeEventListener('focusin', onDocClick);
      document.removeEventListener('keydown', onEscape);
    };
  }, [open]);

  return (
    <div className="relative flex items-center gap-1.5" ref={popRef}>
      <FullscreenButton />
      {/* Language toggle */}
      <button
        type="button"
        onClick={() => setLocale(locale === 'zh' ? 'en' : 'zh')}
        title={t('common.language')}
        className="hover-elevated flex items-center gap-1 rounded-lg border border-subtle bg-panel px-2 py-1 text-[11px] font-medium text-secondary transition"
      >
        <Languages className="h-3.5 w-3.5 text-accent" />
        <span>{locale === 'zh' ? '中文' : 'EN'}</span>
      </button>

      {/* Theme popover trigger */}
      <button
        type="button"
        ref={trigger}
        aria-expanded={open}
        aria-controls={open ? themeListId : undefined}
        onClick={() => setOpen((v) => !v)}
        title={t('common.theme')}
        className={`hover-elevated flex items-center gap-1.5 rounded-lg border px-2 py-1 text-[11px] font-medium transition ${
          open ? 'badge-accent border-transparent' : 'border-subtle bg-panel text-secondary'
        }`}
      >
        <Palette className="h-3.5 w-3.5 text-accent" />
        {!compact && <span>{t('common.theme')}</span>}
      </button>

      {open && (
        <div
          className="surface-modal absolute top-full right-0 z-50 mt-2 w-64 max-w-[90vw] rounded-lg p-2"
          id={themeListId}
          role="group"
          aria-label={t('common.theme')}
        >
          <div className="mb-1.5 px-2 py-1 text-[11px] font-semibold text-muted">{t('common.theme')}</div>
          <div className="space-y-1">
            {THEMES.map((item) => {
              const active = item.id === themeId;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => {
                    setThemeId(item.id);
                    setOpen(false);
                    trigger.current?.focus();
                  }}
                  className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition ${
                    active ? 'badge-accent' : 'hover-elevated text-secondary'
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <div className="flex shrink-0 -space-x-1">
                      {item.swatches.map((hex, idx) => (
                        <span
                          key={idx}
                          className="h-4 w-4 rounded-full border border-white/20 shadow-xs"
                          style={{ backgroundColor: hex }}
                        />
                      ))}
                    </div>
                    <div className="min-w-0">
                      <div className="truncate text-xs font-semibold text-primary">
                        {locale === 'zh' ? item.nameZh : item.nameEn}
                      </div>
                      <div className="truncate text-[10px] text-muted">
                        {locale === 'zh' ? item.descZh : item.descEn}
                      </div>
                    </div>
                  </div>
                  {active && <Check className="h-3.5 w-3.5 shrink-0 text-accent" />}
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
