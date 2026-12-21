import { useEffect, useState } from 'react';
import { Maximize, Minimize } from 'lucide-react';
import { useI18n } from '../lib/i18n';

type FullscreenDocument = Document & {
  webkitFullscreenElement?: Element;
  webkitExitFullscreen?: () => Promise<void> | void;
};
const doc: FullscreenDocument = document;
const root = doc.documentElement as HTMLElement & {
  webkitRequestFullscreen?: () => Promise<void> | void;
};
const active = () => !!(doc.fullscreenElement || doc.webkitFullscreenElement);

export function FullscreenButton() {
  const zh = useI18n().locale === 'zh';
  const [full, setFull] = useState(active);
  const [denied, setDenied] = useState(false);
  const label = full ? (zh ? '退出全屏' : 'Exit fullscreen') : zh ? '浏览器全屏' : 'Enter fullscreen';
  useEffect(() => {
    const sync = () => {
      setFull(active());
      setDenied(false);
    };
    const error = () => setDenied(true);
    doc.addEventListener('fullscreenchange', sync);
    doc.addEventListener('webkitfullscreenchange', sync);
    doc.addEventListener('fullscreenerror', error);
    return () => {
      doc.removeEventListener('fullscreenchange', sync);
      doc.removeEventListener('webkitfullscreenchange', sync);
      doc.removeEventListener('fullscreenerror', error);
    };
  }, []);
  useEffect(() => {
    if (!denied) return;
    const timer = setTimeout(() => setDenied(false), 4000);
    return () => clearTimeout(timer);
  }, [denied]);
  async function toggle() {
    try {
      if (active()) {
        if (doc.exitFullscreen) await doc.exitFullscreen();
        else if (doc.webkitExitFullscreen) await doc.webkitExitFullscreen();
        else setDenied(true);
      } else if (root.requestFullscreen) await root.requestFullscreen();
      else if (root.webkitRequestFullscreen) await root.webkitRequestFullscreen();
      else setDenied(true);
    } catch {
      setDenied(true);
    }
  }
  return (
    <>
      <button
        type="button"
        className="toggle-browser-full hover-elevated rounded-lg border border-subtle bg-panel text-secondary"
        title={label}
        aria-label={label}
        aria-pressed={full}
        onClick={toggle}
      >
        {full ? <Minimize size={15} /> : <Maximize size={15} />}
      </button>
      {denied && (
        <span className="full-hint" role="status">
          {zh
            ? '浏览器未允许全屏，请尝试浏览器菜单中的全屏选项。'
            : 'Fullscreen was blocked. Try your browser’s fullscreen menu.'}
        </span>
      )}
    </>
  );
}
