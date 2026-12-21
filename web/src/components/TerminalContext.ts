import type { Terminal } from '@xterm/xterm';

export type ExcerptSource = 'selection' | 'command' | 20 | 50;
export interface TerminalExcerpt {
  source: ExcerptSource;
  text: string;
  clipped: boolean;
}

const invisible = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;

// Local preview uses the same text we post. The backend also redacts chat
// messages independently. Never retain unredacted snapshots in browser storage.
export function stripTerminalControls(value: string): string {
  return (
    value
      .replace(/\r\n?/g, '\n')
      .replace(/(?:\x1b\]|\x9d)[\s\S]*?(?:\x07|\x1b\\|\x9c|$)/g, '')
      .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, '')
      // Keep emoji joiners in, for example, family or profession emoji only.
      .replace(invisible, (ch, n, clean) =>
        ch === '\u200d' &&
        /\p{Extended_Pictographic}[\uFE0F\p{Emoji_Modifier}]*$/u.test(clean.slice(Math.max(0, n - 8), n)) &&
        /^\p{Extended_Pictographic}/u.test(clean.slice(n + 1, n + 3))
          ? ch
          : '',
      )
  );
}

export function redactTerminal(value: string): string {
  return stripTerminalControls(value)
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi,
      '[REDACTED]',
    )
    .replace(/((?:authorization|cookie|x-api-key|x-goog-api-key)\s*:\s*)[^\n]*/gi, '$1[REDACTED]')
    .replace(/(\b(?:bearer|token)[ \t]+)[A-Za-z0-9._~+\/=-]+/gi, '$1[REDACTED]')
    .replace(
      /(\b[\w.-]{0,96}(?:password|passwd|pwd|secret|api[-_]?key|token|private[-_]?key|passphrase|db_pass|auth_key|access_key)["']?(?:[ \t]*[:=][ \t]*|[ \t]+))(?:"[^"\n]*"?|'[^'\n]*'?|[^\s,;]+)/gi,
      '$1[REDACTED]',
    )
    .replace(/(:\/\/[^:\s/@]+:)[^@\s/]+@/g, '$1[REDACTED]@')
    .replace(
      /\b(?:olk_[\w-]{12,}|sk-[\w-]{12,}|(?:gh[pousr]|github_pat)_[\w-]{10,}|AIza[\w-]{30,}|AKIA[0-9A-Z]{16}|eyJ[\w-]+\.[\w-]+\.[\w-]+)/g,
      '[REDACTED]',
    )
    .replace(/^[A-Za-z0-9+/]{48,}={0,2}$/gm, '[REDACTED]');
}

export function terminalExcerpt(source: ExcerptSource, raw: string): TerminalExcerpt | null {
  // Refuse oversized selections, rather than masking part of a cut credential.
  if (raw.length > 256 * 1024) return null;
  const clean = redactTerminal(raw).trimEnd();
  if (!clean.trim()) return null;
  const lines = clean.split('\n');
  const text = typeof source === 'number' ? lines.slice(-source).join('\n') : clean;
  // JS strings count UTF-16 units. Never start a clipped excerpt with a low surrogate.
  let start = Math.max(0, text.length - 6000);
  if (start > 0 && /[\udc00-\udfff]/.test(text[start])) start++;
  return { source, text: text.slice(start), clipped: start > 0 };
}

// Reassemble wrapped terminal rows before masking. Joining after redaction
// could leave the wrapped half of a secret intact.
export function terminalTail(term: Terminal): string {
  const buf = term.buffer.active;
  const rows: string[] = [];
  const start = Math.max(0, buf.length - 500);
  let size = 0;
  let partial = !!buf.getLine(start)?.isWrapped;
  for (let i = start; i < buf.length; i++) {
    const row = buf.getLine(i);
    if (!row) continue;
    if (!row.isWrapped) partial = false;
    if (partial) continue;
    const text = row.translateToString(!buf.getLine(i + 1)?.isWrapped);
    if (row.isWrapped && rows.length) rows[rows.length - 1] += text;
    else rows.push(text);
    size += text.length;
    if (size > 256 * 1024) return '';
  }
  return rows.join('\n');
}

// Never flatten a script into an unrelated command. Require the human to
// inspect one line at a time, then explicitly submit it in the terminal.
export function suggestedCommand(text: string): string | null {
  const line = text.trim().replace(/^\$\s+/, '');
  if (
    !line ||
    line.length > 1200 ||
    line.includes('[REDACTED') ||
    /[\r\n\t\u2028\u2029]/.test(line) ||
    line.replace(invisible, '') !== line
  )
    return null;
  return line;
}
