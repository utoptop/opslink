import { useRef } from 'react';
import { FileText, Loader2, Paperclip, X, Plus } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import type { ChatFile } from '../types';
import { ZoomImage } from './RichMessage';

const maxBytes = 2 * 1024 * 1024;
const mimeMap: Record<string, string> = {
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  webp: 'image/webp',
  gif: 'image/gif',
  pdf: 'application/pdf',
};
export function fileUrl(f: ChatFile) {
  return f.data ? 'data:' + f.mime + ';base64,' + f.data : '/api/v1/ai/files/' + encodeURIComponent(f.id);
}
export async function readFiles(files: File[], current: ChatFile[], zh: boolean): Promise<ChatFile[]> {
  const all = [...current];
  if (
    all.length + files.length > 6 ||
    [...current, ...files].reduce((sum, f) => sum + f.size, 0) > maxBytes
  )
    throw Error(zh ? '每轮最多 6 个附件，合计 2 MiB' : 'Up to 6 files, 2 MiB total');
  for (const f of files) {
    const ext = f.name.split('.').pop()?.toLowerCase() || '';
    const mime = Object.hasOwn(mimeMap, ext)
      ? mimeMap[ext]
      : Object.values(mimeMap).includes(f.type)
        ? f.type
        : 'text/plain';
    if (!f.size) throw Error((zh ? '空文件 ' : 'Empty file ') + f.name);
    if (mime === 'text/plain') {
      if (all.reduce((sum, item) => sum + (item.mime === mime ? item.size : 0), f.size) > 128 * 1024)
        throw Error(
          zh ? '纯文本、日志与源码合计上限 128 KiB' : 'Text, logs and source limited to 128 KiB total',
        );
      try {
        if (new TextDecoder('utf-8', { fatal: true }).decode(await f.arrayBuffer()).includes('\0'))
          throw Error();
      } catch {
        throw Error(zh ? '仅支持 UTF-8 文本、图片或 PDF' : 'Use UTF-8 text, an image or PDF');
      }
    }
    const data = await new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(reader.error);
      reader.onload = () => resolve(String(reader.result).split(',')[1]);
      reader.readAsDataURL(f);
    });
    all.push({
      name: f.name,
      mime,
      size: f.size,
      id: 'draft-' + Math.random().toString(36).slice(2),
      data,
    });
  }
  return all;
}

function githubBlob(name: string) {
  const match = /^([\w-]+)\/([\w.-]+)@([0-9a-f]{40})\/(.+)$/i.exec(name);
  if (!match) return null;
  const [, owner, repo, sha, path] = match,
    parts = path.split('/');
  if ([repo, ...parts].some((s) => !s || s === '.' || s === '..')) return null;
  return (
    <a
      href={
        'https://github.com/' +
        owner +
        '/' +
        repo +
        '/blob/' +
        sha +
        '/' +
        parts.map(encodeURIComponent).join('/')
      }
      target="_blank"
      rel="noopener noreferrer"
      title={sha}
    >
      GitHub · {sha.slice(0, 8)} ↗
    </a>
  );
}
export function FileList({
  files,
  remove,
  reuse,
}: {
  files: ChatFile[];
  remove?: (id: string) => void;
  reuse?: (file: ChatFile) => void;
}) {
  const { locale } = useI18n();
  return (
    <div className="chat-files">
      {files.map((f) => (
        <div key={f.id}>
          {f.mime.startsWith('image/') ? (
            <ZoomImage src={fileUrl(f)} alt={f.name} />
          ) : (
            <FileText size={18} />
          )}
          <a download={f.name.split('/').pop()} href={fileUrl(f)} title={f.name}>
            <strong>{f.name}</strong>
            <span>{f.size < 1024 ? f.size + ' B' : (f.size / 1024).toFixed(1) + ' KiB'}</span>
          </a>
          {!remove && githubBlob(f.name)}
          {remove ? (
            <button type="button" aria-label="Remove" onClick={() => remove(f.id)}>
              <X size={15} />
            </button>
          ) : (
            <button
              type="button"
              title={locale === 'zh' ? '再次附加' : 'Attach again'}
              onClick={() => reuse?.(f)}
            >
              <Plus size={16} />
            </button>
          )}
        </div>
      ))}
    </div>
  );
}

export function FileButtons({ add, busy }: { add: (files: File[]) => Promise<void>; busy: boolean }) {
  const input = useRef<HTMLInputElement>(null);
  const { locale } = useI18n();
  const zh = locale === 'zh';
  return (
    <>
      <input
        hidden
        ref={input}
        type="file"
        multiple
        onChange={(e) => {
          void add(Array.from(e.target.files || []));
          e.target.value = '';
        }}
      />
      <button
        type="button"
        className="copilot-attach"
        aria-label={zh ? '添加附件' : 'Attach files'}
        disabled={busy}
        onClick={() => input.current?.click()}
        title={zh ? '上传图片、PDF、源码、配置或日志' : 'Images, PDF, source, config or logs'}
      >
        {busy ? <Loader2 size={17} className="animate-spin" /> : <Paperclip size={17} />}
      </button>
    </>
  );
}
