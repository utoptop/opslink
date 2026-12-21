//! Incremental decoding for terminal mirrors and capped SSH command output.
//! Each channel needs one decoder per stream. A partial scalar at a deliberate
//! byte cap is discarded; an invalid sequence inside the stream is replaced.
#[derive(Default)]
pub struct Utf8Stream {
    tail: Vec<u8>,
}
impl Utf8Stream {
    pub fn push(&mut self, data: &[u8]) -> String {
        if self.tail.is_empty()
            && let Ok(s) = std::str::from_utf8(data)
        {
            return s.to_owned();
        }
        let mut output = String::with_capacity(data.len());
        let mut previous = std::mem::take(&mut self.tail);
        let mut input = if previous.is_empty() {
            data
        } else {
            previous.extend_from_slice(data);
            &previous
        };
        while !input.is_empty() {
            match std::str::from_utf8(input) {
                Ok(valid) => {
                    output.push_str(valid);
                    break;
                }
                Err(e) => {
                    let (prefix, rest) = input.split_at(e.valid_up_to());
                    output.push_str(std::str::from_utf8(prefix).expect("checked UTF-8 prefix"));
                    if let Some(width) = e.error_len() {
                        output.push(char::REPLACEMENT_CHARACTER);
                        input = &rest[width..];
                    } else {
                        self.tail.extend_from_slice(rest);
                        break;
                    }
                }
            }
        }
        output
    }
    pub fn finish(&mut self) -> String {
        self.tail.clear();
        String::new()
    }
}

#[derive(Default)]
enum Escape {
    #[default]
    Ground,
    Esc,
    Intermediate,
    Csi,
    String,
    StringEsc,
}
/// Finite-state ECMA-48 filter for untrusted logs. Never buffers an arbitrarily
/// long control string, even if the sender omits the terminator.
#[derive(Default)]
pub struct PlainStream {
    utf8: Utf8Stream,
    escape: Escape,
}
impl PlainStream {
    fn filter(&mut self, text: &str) -> String {
        use Escape::*;
        let mut out = std::string::String::with_capacity(text.len());
        for c in text.chars() {
            self.escape = match (&self.escape, c) {
                (_, '\u{18}' | '\u{1a}' | '\u{9c}') => Ground,
                (String | StringEsc, '\u{7}') | (StringEsc, '\\') => Ground,
                (String | StringEsc, '\u{1b}') => StringEsc,
                (String | StringEsc, _) => String,
                (_, '\u{1b}') => Esc,
                (Esc, '[') | (_, '\u{9b}') => Csi,
                (Esc, ']' | 'P' | '_' | '^' | 'X')
                | (_, '\u{90}' | '\u{98}' | '\u{9d}'..='\u{9f}') => String,
                (Esc | Intermediate, ' '..='/') => Intermediate,
                (Esc | Intermediate, _) => Ground,
                (Csi, '@'..='~') => Ground,
                (Csi, _) => Csi,
                (Ground, c) => {
                    if matches!(c, '\n' | '\t')
                        || (!c.is_control()
                            && !matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'|'\u{200e}'|'\u{200f}'))
                    {
                        out.push(c)
                    }
                    Ground
                }
            }
        }
        out
    }
    pub fn push(&mut self, data: &[u8]) -> String {
        let decoded = self.utf8.push(data);
        self.filter(&decoded)
    }
    pub fn finish(&mut self) -> String {
        self.escape = Escape::Ground;
        self.utf8.finish()
    }
}
pub fn plain(s: &str) -> String {
    PlainStream::default().filter(s)
}

#[derive(Default)]
pub(super) struct Capture {
    bytes: Vec<u8>,
    total: usize,
}
impl Capture {
    pub(super) fn append(&mut self, data: &[u8], limit: usize) {
        self.total = self.total.saturating_add(data.len());
        let len = limit.saturating_sub(self.bytes.len()).min(data.len());
        self.bytes.extend_from_slice(&data[..len]);
    }
    pub(super) fn finish(self) -> (String, usize, bool) {
        let mut truncated = self.bytes.len() < self.total;
        let mut data = if truncated {
            Utf8Stream::default().push(&self.bytes)
        } else {
            String::from_utf8_lossy(&self.bytes).into_owned()
        };
        // U+FFFD encodes to three bytes, so malformed input can expand.
        if data.len() > self.bytes.len() {
            data.truncate(data.floor_char_boundary(self.bytes.len()));
            truncated = true;
        }
        (data, self.total, truncated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn byte_caps_never_split_utf8() {
        for symbol in ["中", "😃", "é", "Ａ", "⚡"] {
            let src = symbol.repeat(16384);
            for cap in 32766..=32770 {
                let mut capture = Capture::default();
                for chunk in src.as_bytes().chunks(119) {
                    capture.append(chunk, cap);
                }
                let (text, n, truncated) = capture.finish();
                assert_eq!(text, src[..src.floor_char_boundary(cap)]);
                assert_eq!(n, src.len());
                assert_eq!(truncated, src.len() > cap);
            }
        }
        let mut err = Capture::default();
        err.append(&[0xff; 2048], 1024);
        let (text, n, truncated) = err.finish();
        assert!(truncated && n == 2048 && text.len() <= 1024);
    }
    #[test]
    fn utf8_and_ansi_across_packets() {
        let src = "中文😃\x1b[31m红\x1b[0m\x1b]52;c;hidden\x1b\\\x1bPhidden\x1b\\文\r\n";
        for size in 1..src.len() {
            let mut d = PlainStream::default();
            let mut raw = Utf8Stream::default();
            let mut text = String::new();
            let mut bytes = String::new();
            for c in src.as_bytes().chunks(size) {
                text += &d.push(c);
                bytes += &raw.push(c);
            }
            assert_eq!(text, "中文😃红文\n");
            assert_eq!(bytes, src);
        }
        let mut d = Utf8Stream::default();
        assert_eq!(d.push(&[0xc2]), "");
        assert_eq!(d.push(&[0x61, 0xff, 0xe2, 0x80]), "�a�");
        assert_eq!(d.finish(), "");
    }
}
