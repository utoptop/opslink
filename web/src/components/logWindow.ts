import { redactTerminal, stripTerminalControls } from './TerminalContext';

export type LogRow = { id: number; stream: 'stdout' | 'stderr'; text: string };
const MAX_LINE = 128 * 1024;
const MAX_WINDOW = 512 * 1024;

// Kept outside React so rapid small frames cost one paint per animation frame.
// Mask whole lines only. A secret, a CSI sequence, or a key block may straddle messages.
export class LogWindow {
  private readonly state = {
    stdout: { line: '', privateKey: false, oversize: false },
    stderr: { line: '', privateKey: false, oversize: false },
  };
  private rows: LogRow[] = [];
  private size = 0;
  private next = 0;
  trimmed = false;
  read() {
    return this.rows.slice();
  }
  clear() {
    this.rows = [];
    this.size = 0;
    this.trimmed = false;
    for (const state of Object.values(this.state)) {
      // Keep suppressing incomplete or redacted lines after a user clears the view.
      if (state.line) state.oversize = true;
      state.line = '';
    }
  }
  push(stream: LogRow['stream'], input: string, final = false) {
    const s = this.state[stream];
    for (let at = 0; at < input.length || (final && s.line);) {
      const eol = input.indexOf('\n', at);
      const end = eol < 0 ? input.length : eol + 1;
      const partial = eol < 0 && !final;
      if (!s.oversize && s.line.length + end - at > MAX_LINE) {
        s.oversize = true;
        s.line = '';
        this.trimmed = true;
        this.emit(stream, '[Oversized line omitted]\n');
      }
      if (!s.oversize) s.line += input.slice(at, end);
      if (partial) break;
      if (s.line) s.line = stripTerminalControls(s.line);
      if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i.test(s.line)) {
        s.privateKey = true;
        this.emit(stream, '[REDACTED]\n');
      }
      if (!s.privateKey && s.line) this.emit(stream, redactTerminal(s.line));
      if (/-----END [A-Z0-9 ]*PRIVATE KEY-----/i.test(s.line)) s.privateKey = false;
      s.line = '';
      s.oversize = false;
      at = end;
    }
  }
  finish() {
    for (const stream of ['stdout', 'stderr'] as const) this.push(stream, '', true);
  }
  private emit(stream: LogRow['stream'], text: string) {
    this.rows.push({ id: this.next++, stream, text });
    this.size += text.length;
    while (this.rows.length > 1500 || this.size > MAX_WINDOW) {
      this.size -= this.rows.shift()!.text.length;
      this.trimmed = true;
    }
  }
}
