//! Adversarial input normalization & symlink canonicalization.
//!
//! Defeats zero-width/bidi injection, fullwidth ASCII, Cyrillic/Greek homoglyphs,
//! ANSI-C `$'\xNN'` hex escapes, intra-token quote splitting (`c'a't`, `c''url`),
//! and backslash splitting (`ca\t`) before rule evaluation.

use std::path::{Path, PathBuf};

fn is_zero_width_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{00AD}'
    )
}

fn fold_homoglyph(c: char) -> char {
    // Fullwidth ASCII (!..~) -> standard ASCII
    if ('\u{FF01}'..='\u{FF5E}').contains(&c) {
        if let Some(folded) = char::from_u32((c as u32) - 0xFEE0) {
            return folded;
        }
    }
    if c == '\u{3000}' || c == '\u{00A0}' {
        return ' ';
    }
    match c {
        // Common Cyrillic lookalikes
        '\u{0430}' => 'a',
        '\u{0410}' => 'A',
        '\u{0435}' => 'e',
        '\u{0415}' => 'E',
        '\u{043E}' => 'o',
        '\u{041E}' => 'O',
        '\u{0440}' => 'p',
        '\u{0420}' => 'P',
        '\u{0441}' => 'c',
        '\u{0421}' => 'C',
        '\u{0445}' => 'x',
        '\u{0425}' => 'X',
        '\u{0443}' => 'y',
        '\u{0423}' => 'Y',
        '\u{0456}' => 'i',
        '\u{0406}' => 'I',
        '\u{0455}' => 's',
        '\u{0405}' => 'S',
        // Common Greek lookalikes
        '\u{03B1}' => 'a',
        '\u{03BF}' => 'o',
        '\u{03C1}' => 'p',
        '\u{03C7}' => 'x',
        '\u{03B5}' => 'e',
        _ => c,
    }
}

fn decode_ansi_c_quotes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'$' && bytes[i + 1] == b'\'' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\'' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let esc = bytes[i + 1];
                    // \xHH hex escape
                    if esc == b'x' && i + 3 < bytes.len() {
                        if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 4]) {
                            if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                                if (0x20..=0x7E).contains(&val) {
                                    out.push(val as char);
                                    i += 4;
                                    continue;
                                }
                            }
                        }
                    }
                    // \uHHHH or \UHHHHHHHH Unicode escape
                    if (esc == b'u' && i + 5 < bytes.len()) || (esc == b'U' && i + 9 < bytes.len()) {
                        let width = if esc == b'u' { 4 } else { 8 };
                        if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 2 + width]) {
                            if let Ok(cp) = u32::from_str_radix(hex_str, 16) {
                                if let Some(ch) = char::from_u32(cp) {
                                    if !is_zero_width_or_bidi(ch) && !ch.is_control() {
                                        out.push(fold_homoglyph(ch));
                                        i += 2 + width;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    // \NNN octal escape (1..=3 octal digits, e.g. $'\056\145\156\166' -> ".env")
                    if (b'0'..=b'7').contains(&esc) {
                        let mut end = i + 2;
                        while end < bytes.len() && end < i + 4 && (b'0'..=b'7').contains(&bytes[end]) {
                            end += 1;
                        }
                        if let Ok(oct_str) = std::str::from_utf8(&bytes[i + 1..end]) {
                            if let Ok(val) = u16::from_str_radix(oct_str, 8) {
                                if (0x20..=0x7E).contains(&val) {
                                    out.push((val as u8) as char);
                                    i = end;
                                    continue;
                                }
                            }
                        }
                    }
                    if esc == b't' {
                        out.push('\t');
                        i += 2;
                        continue;
                    }
                    if esc == b'n' {
                        out.push('\n');
                        i += 2;
                        continue;
                    }
                }
                if let Some(ch) = input[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Bounded single-level Bash brace expansion (`{cat,~/.env}` -> `cat ~/.env`,
/// `~/.{env,bashrc}` -> `~/.env ~/.bashrc`). Strictly linear: ignores ranges
/// (`{1..999999}`) and caps alternatives to 8 items & 256 bytes per token.
fn expand_simple_braces(input: &str) -> String {
    if !input.contains('{') || !input.contains(',') || !input.contains('}') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    for (idx, tok) in input.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        if tok.len() <= 256 && !tok.contains("..") {
            if let (Some(open), Some(close)) = (tok.find('{'), tok.rfind('}')) {
                if open < close && !tok[open + 1..close].contains('{') {
                    let prefix = &tok[..open];
                    let body = &tok[open + 1..close];
                    let suffix = &tok[close + 1..];
                    let alts: Vec<&str> = body.split(',').collect();
                    if alts.len() >= 2 && alts.len() <= 8 {
                        for (j, alt) in alts.iter().enumerate() {
                            if j > 0 {
                                out.push(' ');
                            }
                            out.push_str(prefix);
                            out.push_str(alt);
                            out.push_str(suffix);
                        }
                        continue;
                    }
                }
            }
        }
        out.push_str(tok);
    }
    out
}

fn collapse_shell_obfuscation(input: &str) -> String {
    // 1. Strip empty paired quotes (`c''at`, `c""url`)
    let mut s = input.replace("''", "").replace("\"\"", "");
    // 2. Replace $IFS / ${IFS} with space
    s = s.replace("${IFS}", " ").replace("$IFS", " ");

    // 3. Collapse intra-word single/double quotes (`c'a't` -> `cat`) & intra-word backslash (`ca\t` -> `cat`)
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        // Intra-word backslash escape before an ASCII letter/dot/dash (e.g. `ca\t`, `.\env`)
        if c == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            let prev_is_word = i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '.');
            if prev_is_word && (next.is_ascii_alphanumeric() || next == '.') {
                out.push(next);
                i += 2;
                continue;
            }
        }
        // Intra-word single-quote split: `a'b'c` or `c'a't`
        if (c == '\'' || c == '"') && i > 0 && i + 1 < chars.len() {
            let prev = chars[i - 1];
            let next = chars[i + 1];
            if (prev.is_ascii_alphanumeric() || prev == '.' || prev == '/' || prev == '~')
                && (next.is_ascii_alphanumeric() || next == '.' || next == '/' || next == '_' || next == '-')
            {
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Normalizes an untrusted tool command, path, or text payload against
/// Unicode/homoglyph/zero-width/shell-splitting evasions.
pub fn normalize_firewall_input(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut cleaned = String::with_capacity(raw.len());
    for c in raw.chars() {
        if is_zero_width_or_bidi(c) {
            continue;
        }
        cleaned.push(fold_homoglyph(c));
    }
    let decoded = decode_ansi_c_quotes(&cleaned);
    let collapsed = collapse_shell_obfuscation(&decoded);
    expand_simple_braces(&collapsed)
}

/// Normalizes Windows backslashes (`~\\.ssh\\id_rsa`, `C:\\...\\.aws\\credentials`) to forward slashes.
pub fn normalize_path_separators(raw: &str) -> String {
    if raw.contains('\\') {
        raw.replace('\\', "/")
    } else {
        raw.to_string()
    }
}

/// Resolves `~/` and symlinks for a file path so a symlink pointing to `.env`
/// or `~/.ssh/id_rsa` is caught by secret-file rules.
pub fn resolve_path_symlinks(raw_path: &str, cwd: &Path) -> String {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let expanded: PathBuf = if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            PathBuf::from(home).join(rest)
        } else {
            PathBuf::from(trimmed)
        }
    } else if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        cwd.join(trimmed)
    };

    if let Ok(canon) = std::fs::canonicalize(&expanded) {
        return canon.to_string_lossy().into_owned();
    }
    // Walk up to nearest existing ancestor to resolve symlinked parent directories.
    let mut tail = Vec::new();
    let mut cur = expanded.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        if let Some(parent) = cur.parent() {
            if parent.exists() {
                if let Ok(mut canon) = std::fs::canonicalize(parent) {
                    for seg in tail.into_iter().rev() {
                        canon.push(seg);
                    }
                    return canon.to_string_lossy().into_owned();
                }
                break;
            }
            cur = parent;
        } else {
            break;
        }
    }
    expanded.to_string_lossy().into_owned()
}
