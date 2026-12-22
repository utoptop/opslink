import { memo, useEffect, useId, useMemo, useState, type ReactElement, type ReactNode } from 'react';
import Markdown, { type Components } from 'react-markdown';
import remarkGfm from 'remark-gfm';
import remarkMath from 'remark-math';
import rehypeKatex from 'rehype-katex';
import hljs from 'highlight.js/lib/common';
import dockerfile from 'highlight.js/lib/languages/dockerfile';
import nginx from 'highlight.js/lib/languages/nginx';
import DOMPurify from 'dompurify';
import { Check, Copy, CornerDownLeft, Download, Image as ImageIcon, Play, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import 'katex/dist/katex.min.css';
import 'highlight.js/styles/github-dark.css';

hljs.registerLanguage('dockerfile', dockerfile);
hljs.registerLanguage('nginx', nginx);

function fallbackCopy(text: string): boolean {
  try {
    const el = document.createElement('textarea');
    el.value = text;
    el.setAttribute('readonly', '');
    el.style.position = 'fixed';
    el.style.opacity = '0';
    document.body.appendChild(el);
    el.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(el);
    return ok;
  } catch {
    return false;
  }
}

function CopyButton({ text }: { text: string }) {
  const { locale } = useI18n();
  const [copied, setCopied] = useState(false);
  const label = locale === 'zh' ? '复制' : 'Copy';
  return (
    <button
      type="button"
      title={label}
      className="flex items-center gap-1 text-xs"
      onClick={async () => {
        let ok = false;
        try {
          await navigator.clipboard.writeText(text);
          ok = true;
        } catch {
          ok = fallbackCopy(text);
        }
        if (ok) {
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1600);
        }
      }}
    >
      {copied ? <Check size={14} /> : <Copy size={14} />}
      {label}
    </button>
  );
}

export function ZoomImage({ src, alt, remote = false }: { src: string; alt: string; remote?: boolean }) {
  const { locale } = useI18n();
  const [allowed, setAllowed] = useState('');
  const [zoom, setZoom] = useState(false);
  const [failed, setFailed] = useState('');
  useEffect(() => {
    if (!zoom) return;
    const close = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setZoom(false);
    };
    document.addEventListener('keydown', close);
    return () => document.removeEventListener('keydown', close);
  }, [zoom]);
  if (remote && !/^https:\/\/[^/]/i.test(src)) return <span>{alt}</span>;
  if (remote && allowed !== src) {
    let domain: string;
    try {
      domain = new URL(src).hostname;
    } catch {
      return <span>{alt}</span>;
    }
    return (
      <button type="button" className="image-load" onClick={() => setAllowed(src)}>
        <ImageIcon size={16} />
        {locale === 'zh' ? '加载外部图片' : 'Load image'} · {domain} {alt}
      </button>
    );
  }
  if (failed === src)
    return (
      <span>
        {locale === 'zh' ? '图片加载失败' : 'Image unavailable'} · {alt}
      </span>
    );
  return (
    <>
      <button type="button" className="zoom-trigger" onClick={() => setZoom(true)}>
        <img
          src={src}
          loading="lazy"
          alt={alt}
          referrerPolicy="no-referrer"
          onError={() => setFailed(src)}
        />
      </button>
      {zoom && (
        <span className="zoom-overlay" role="dialog" aria-label={alt} onClick={() => setZoom(false)}>
          <img src={src} alt={alt} referrerPolicy="no-referrer" onClick={(e) => e.stopPropagation()} />
          <a
            href={src}
            download={alt || 'opslink-image.png'}
            onClick={(e) => e.stopPropagation()}
            title={locale === 'zh' ? '下载原图' : 'Download'}
            className="fixed top-4 right-16 z-50 flex items-center gap-1 rounded-lg bg-black/70 px-3 py-1.5 text-xs font-medium text-white hover:bg-black/90"
          >
            <Download size={14} />
            {locale === 'zh' ? '下载' : 'Download'}
          </a>
          <button type="button" aria-label="Close" autoFocus>
            <X />
          </button>
        </span>
      )}
    </>
  );
}

function Diagram({ code }: { code: string }) {
  const { locale } = useI18n();
  const [result, setResult] = useState<string>();
  const id = 'graph' + useId().replace(/\W/g, '');
  useEffect(() => {
    let disposed = false;
    setResult(undefined);
    async function draw() {
      if (code.length > 20000 || /%%\s*\{|^\s*---|<\s*(script|iframe|img)\b/i.test(code)) throw Error();
      const { default: mermaid } = await import('mermaid');
      if (disposed) return;
      mermaid.initialize({
        startOnLoad: false,
        securityLevel: 'strict',
        theme: 'default',
        maxEdges: 300,
      });
      const { svg } = await mermaid.render(id, code);
      const clean = DOMPurify.sanitize(svg, {
        USE_PROFILES: { svg: true, svgFilters: true },
        FORBID_TAGS: ['foreignObject', 'image', 'a', 'animate', 'set'],
      });
      // Render as an inert image, never put generated SVG markup in the application DOM.
      if (!disposed) setResult('data:image/svg+xml;charset=utf-8,' + encodeURIComponent(clean));
    }
    void draw().catch(() => {
      if (!disposed) setResult('');
    });
    return () => {
      disposed = true;
    };
  }, [code, id]);
  if (result === undefined) return <div className="p-4 text-xs">Mermaid …</div>;
  return result ? (
    <div className="diagram">
      <ZoomImage src={result} alt="Mermaid" />
    </div>
  ) : (
    <div className="p-3 text-xs text-warning">
      {locale === 'zh' ? '无法绘制，已保留源码' : 'Could not render. Source shown below.'}
      <pre>{code}</pre>
    </div>
  );
}

function CodeBlock({
  children,
  streaming,
  onInsertCommand,
  onRunCommand,
}: {
  children: ReactNode;
  streaming: boolean;
  onInsertCommand?: (cmd: string) => void;
  onRunCommand?: (cmd: string) => void;
}) {
  const { locale } = useI18n();
  const child = children as ReactElement<{ className?: string; children?: string }>;
  const code = String(child?.props?.children ?? '').replace(/\n$/, '');
  const lang = child?.props?.className?.match(/language-([\w+.-]+)/)?.[1]?.toLowerCase() || 'text';
  const [source, setSource] = useState(false);
  const diagram = lang === 'mermaid' && !streaming;
  const isShell =
    ['bash', 'sh', 'shell', 'zsh', 'console', 'cmd', 'text'].includes(lang) &&
    code.trim().length > 0 &&
    code.trim().length <= 1200;
  const highlighted = useMemo(
    () =>
      !streaming && code.length < 80000 && hljs.getLanguage(lang)
        ? hljs.highlight(code, { language: lang, ignoreIllegals: true }).value
        : null,
    [lang, code, streaming],
  );
  return (
    <section className="code-block">
      <header>
        <span>{lang}</span>
        {diagram && (
          <button onClick={() => setSource(!source)}>
            {source ? (locale === 'zh' ? '图表' : 'Diagram') : locale === 'zh' ? '源码' : 'Source'}
          </button>
        )}
        {isShell && onInsertCommand && (
          <button
            type="button"
            title={locale === 'zh' ? '填入终端命令栏（不立即执行）' : 'Insert into terminal'}
            onClick={() => onInsertCommand(code.trim())}
            className="flex items-center gap-1 text-xs text-info hover-text-info"
          >
            <CornerDownLeft size={13} />
            {locale === 'zh' ? '填入' : 'Insert'}
          </button>
        )}
        {isShell && onRunCommand && (
          <button
            type="button"
            title={locale === 'zh' ? '直接发送到当前终端执行' : 'Run in terminal'}
            onClick={() => onRunCommand(code.trim())}
            className="flex items-center gap-1 text-xs text-success hover-text-success"
          >
            <Play size={13} />
            {locale === 'zh' ? '执行' : 'Run'}
          </button>
        )}
        <CopyButton text={code} />
        <a
          title="Download"
          download={'opslink.' + (lang === 'mermaid' ? 'mmd' : lang)}
          href={'data:text/plain;charset=utf-8,' + encodeURIComponent(code)}
        >
          <Download size={14} />
        </a>
      </header>
      {diagram && !source ? (
        <Diagram code={code} />
      ) : (
        <pre>
          {highlighted ? (
            <code className="hljs" dangerouslySetInnerHTML={{ __html: highlighted }} />
          ) : (
            <code>{code}</code>
          )}
        </pre>
      )}
    </section>
  );
}

export default memo(function RichMessage({
  content,
  streaming,
  showCopy = true,
  sources,
  onInsertCommand,
  onRunCommand,
}: {
  sources?: Array<{ evidence_id?: string; status: string }>;
  content: string;
  streaming: boolean;
  showCopy?: boolean;
  onInsertCommand?: (cmd: string) => void;
  onRunCommand?: (cmd: string) => void;
}) {
  const verified = useMemo(
    () =>
      new Set(
        sources?.filter((s) => s.status === 'ok' || s.status === 'failed').map((s) => s.evidence_id),
      ),
    [sources],
  );
  const components = useMemo<Components>(
    () => ({
      a: ({ href, children }) =>
        href?.startsWith('#ev-') && verified.has(href.slice(4)) ? (
          <button
            type="button"
            className="cite-source"
            onClick={() => {
              const el = document.getElementById(href.slice(1));
              if (el?.getAttribute('aria-pressed') !== 'true') el?.click();
              el?.scrollIntoView({ block: 'nearest' });
            }}
          >
            {children}
          </button>
        ) : href && /^(https?:\/\/|mailto:)/i.test(href) ? (
          <a href={href} target="_blank" referrerPolicy="no-referrer" rel="noopener noreferrer">
            {children}
          </a>
        ) : (
          <span>{children}</span>
        ),
      img: ({ src, alt }) => {
        if (typeof src !== 'string' || !src) return <span>{alt}</span>;
        const isLocalAsset = src.startsWith('/api/v1/ai/assets/') || src.startsWith('/api/v1/ai/files/');
        return <ZoomImage key={src} src={src} alt={alt || 'Image'} remote={!isLocalAsset} />;
      },
      table: ({ children }) => (
        <div className="table-scroll">
          <table>{children}</table>
        </div>
      ),
      pre: ({ children }) => (
        <CodeBlock
          streaming={streaming}
          onInsertCommand={onInsertCommand}
          onRunCommand={onRunCommand}
        >
          {children}
        </CodeBlock>
      ),
    }),
    [streaming, verified, onInsertCommand, onRunCommand],
  );
  return (
    <>
      <div className="prose-ops">
        <Markdown
          skipHtml
          remarkPlugins={[remarkGfm, remarkMath]}
          rehypePlugins={[[rehypeKatex, { trust: false, strict: 'ignore', maxExpand: 500 }]]}
          components={components}
        >
          {content.replace(/\[E:([0-9a-f-]{36})\]/gi, (raw, id: string) =>
            verified.has(id) ? '[↗ ' + id.slice(0, 8) + '](#ev-' + id + ')' : raw,
          )}
        </Markdown>
      </div>
      {showCopy && !streaming && (
        <div className="text-muted">
          <CopyButton text={content} />
        </div>
      )}
    </>
  );
});
