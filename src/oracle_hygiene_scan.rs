//! Law G6 shell de-quoting, variable expansion, and raw-text search detection
//! for [`super::validate_oracle_hygiene`].

use std::collections::BTreeMap;

use super::is_sanctioned_ast_binary;

const RAW_SEARCH_TOOLS: &str = concat!(
    "grep egrep fgrep rg ripgrep ugrep ug ag ack ack-grep ",
    "sed gsed awk gawk mawk nawk perl findstr sls select-string"
);
const PATH_RAW_TOOLS: &str = "grep egrep fgrep rg ugrep awk gawk mawk nawk perl sed gsed findstr";
const SHELL_WRAPPERS: &str = "sh bash dash zsh ksh cmd powershell pwsh";
const EXEC_WRAPPERS: &str = "env xargs command exec sudo time nice nohup timeout";
const CALL_PATTERNS: &str = concat!(
    "re.compile( re.search( re.match( re.findall( re.fullmatch( re.finditer( ",
    "re.sub( re.split( regex::new( .read_text( .match( .matchall( ",
    ".includes( .indexof( .lastindexof( fnmatch. [regex]::"
);
const PHRASE_PATTERNS: &[&str] = &[
    "from re import",
    "import fnmatch",
    "from fnmatch import",
    "select-string",
    "findstr",
    "ripgrep",
];

fn in_words(list: &str, needle: &str) -> bool {
    list.split(' ').any(|w| w == needle)
}

/// Strips unquoted shell `#` comments while preserving `#` inside single/double quotes.
pub(super) fn strip_unquoted_shell_comments(cmd: &str) -> String {
    let mut out = String::with_capacity(cmd.len());
    for line in cmd.split('\n') {
        let (mut s, mut d, mut esc, mut pws) = (false, false, false, true);
        for ch in line.chars() {
            if esc {
                out.push(ch);
                (esc, pws) = (false, false);
                continue;
            }
            if ch == '\\' && !s {
                out.push(ch);
                (esc, pws) = (true, false);
                continue;
            }
            if ch == '\'' && !d {
                s = !s;
            } else if ch == '"' && !s {
                d = !d;
            } else if ch == '#' && !s && !d && pws {
                break;
            }
            out.push(ch);
            pws = ch.is_whitespace();
        }
        out.push('\n');
    }
    if !cmd.ends_with('\n') {
        out.pop();
    }
    out
}

/// Split a shell command on `;`, `&&`, `||`, `|`, and `\n` outside quotes (and optionally `&`).
pub(super) fn split_shell_segments(cmd: &str, split_amp: bool) -> Vec<String> {
    let (mut out, mut cur, cs) = (Vec::new(), String::new(), cmd.chars().collect::<Vec<_>>());
    let (mut i, mut s, mut d, mut esc) = (0usize, false, false, false);
    while i < cs.len() {
        let ch = cs[i];
        if esc {
            cur.push(ch);
            (esc, i) = (false, i + 1);
            continue;
        }
        if ch == '\\' && !s {
            cur.push(ch);
            (esc, i) = (true, i + 1);
            continue;
        }
        if (ch == '\'' && !d) || (ch == '"' && !s) {
            if ch == '\'' {
                s = !s;
            } else {
                d = !d;
            }
            cur.push(ch);
            i += 1;
            continue;
        }
        let nxt = cs.get(i + 1).copied();
        let adv =
            if !s && !d && ((ch == '&' && nxt == Some('&')) || (ch == '|' && nxt == Some('|'))) {
                2
            } else if !s && !d && (matches!(ch, ';' | '|' | '\n') || (split_amp && ch == '&')) {
                1
            } else {
                0
            };
        if adv > 0 {
            let t = cur.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
            cur.clear();
            i += adv;
        } else {
            cur.push(ch);
            i += 1;
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

/// De-quote and un-escape a single shell token (`g\rep`, `g''rep`, `g""rep`, `g^rep`).
/// Preserves Windows path backslashes (`C:\...` or `\\...`) as path separators.
pub(super) fn dequote_shell_token(tok: &str, strip_caret: bool) -> String {
    let tb = tok.trim_matches(|c| c == '"' || c == '\'').as_bytes();
    let win_path = tb.starts_with(br"\\")
        || (tb.len() >= 3 && tb[0].is_ascii_alphabetic() && tb[1] == b':' && tb[2] == b'\\');
    let (mut out, mut s, mut d, mut esc) = (String::with_capacity(tok.len()), false, false, false);
    for ch in tok.chars() {
        if esc {
            out.push(ch);
            esc = false;
        } else if (!win_path && !s && ch == '\\') || (!s && !d && strip_caret && ch == '^') {
            esc = true;
        } else if ch == '\'' && !d {
            s = !s;
        } else if ch == '"' && !s {
            d = !d;
        } else {
            out.push(ch);
        }
    }
    out
}

fn bin_basename(raw: &str, strip_caret: bool) -> String {
    let deq = dequote_shell_token(raw, strip_caret);
    let t = deq.trim_matches(|c| c == '"' || c == '\'');
    let base = t.rsplit(['/', '\\']).next().unwrap_or(t);
    base.strip_suffix(".exe").unwrap_or(base).to_string()
}

fn raw_bin_basename(raw: &str) -> String {
    let t = raw.trim_matches(|c| c == '"' || c == '\'');
    let base = t.rsplit(['/', '\\']).next().unwrap_or(t);
    base.strip_suffix(".exe").unwrap_or(base).to_string()
}

pub(super) fn is_env_assign(tok: &str) -> bool {
    tok.split_once('=').is_some_and(|(k, _)| {
        !k.is_empty()
            && !k.starts_with('-')
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

fn split_shell_words(seg: &str) -> Vec<String> {
    let (mut out, mut cur, mut s, mut d, mut esc) =
        (Vec::new(), String::new(), false, false, false);
    for ch in seg.chars() {
        if esc {
            cur.push(ch);
            esc = false;
        } else if ch == '\\' && !s {
            cur.push(ch);
            esc = true;
        } else if ch == '\'' && !d {
            s = !s;
            cur.push(ch);
        } else if ch == '"' && !s {
            d = !d;
            cur.push(ch);
        } else if ch.is_whitespace() && !s && !d {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unwrap_one_quote_layer(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return t[1..t.len() - 1].to_string();
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let (inner, mut out) = (&t[1..t.len() - 1], String::with_capacity(t.len()));
        let mut it = inner.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\\'
                && it
                    .peek()
                    .is_some_and(|n| matches!(n, '"' | '\\' | '$' | '`'))
            {
                out.push(it.next().unwrap());
            } else {
                out.push(c);
            }
        }
        return out;
    }
    t.to_string()
}

fn is_ps_encoded_flag(tok: &str) -> bool {
    let t = dequote_shell_token(tok, false);
    let body = t
        .strip_prefix("--")
        .or_else(|| t.strip_prefix('-'))
        .or_else(|| t.strip_prefix('/'))
        .unwrap_or("");
    body == "e" || body == "ec" || (body.len() >= 2 && "encodedcommand".starts_with(body))
}

fn extract_shell_wrapper_payload(seg: &str) -> (bool, Option<(bool, String)>) {
    let words = split_shell_words(seg);
    let idx = words
        .iter()
        .position(|w| !is_env_assign(w))
        .unwrap_or(words.len());
    let Some(cmd_raw) = words.get(idx) else {
        return (false, None);
    };
    let bin = bin_basename(cmd_raw, false);
    if !in_words(SHELL_WRAPPERS, &bin) {
        return (false, None);
    }
    let (is_ps, is_cmd) = (matches!(bin.as_str(), "powershell" | "pwsh"), bin == "cmd");
    for (j, w) in words.iter().enumerate().skip(idx + 1) {
        let fl = dequote_shell_token(w, false);
        if is_ps && is_ps_encoded_flag(&fl) {
            return (true, None);
        }
        let takes = if is_cmd {
            matches!(fl.as_str(), "/c" | "/k")
        } else if is_ps {
            fl == "-c" || (fl.starts_with('-') && "-command".starts_with(&fl) && fl.len() >= 2)
        } else {
            fl.starts_with('-') && !fl.starts_with("--") && fl.contains('c')
        };
        if takes {
            let rest = &words[j + 1..];
            if rest.is_empty() {
                return (false, None);
            }
            let joined = rest
                .iter()
                .map(|x| unwrap_one_quote_layer(x))
                .collect::<Vec<_>>()
                .join(" ");
            return (false, Some((is_cmd || is_ps, joined)));
        }
    }
    (false, None)
}

fn collect_shell_vars(sub_segs: &[String]) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    let is_key =
        |k: &str| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    for seg in sub_segs {
        let s = seg.trim();
        if let Some(r) = s.strip_prefix("set ") {
            let owned = unwrap_one_quote_layer(r.trim());
            if let Some((k, v)) = owned.split_once('=').filter(|(k, _)| is_key(k.trim())) {
                vars.insert(k.trim().to_string(), dequote_shell_token(v.trim(), true));
            }
            continue;
        }
        let cand = s.strip_prefix("export ").map_or(s, str::trim);
        let cand = cand.strip_prefix('$').unwrap_or(cand);
        if let Some((k, rhs)) = cand.split_once('=').filter(|(k, _)| is_key(k.trim())) {
            let tok = rhs.split_whitespace().next().unwrap_or("");
            vars.insert(k.trim().to_string(), dequote_shell_token(tok, false));
        }
    }
    vars
}

fn expand_shell_vars(seg: &str, vars: &BTreeMap<String, String>) -> String {
    let mut s = seg.to_string();
    if !vars.is_empty() {
        for (k, v) in vars {
            s = s
                .replace(&format!("${{{k}}}"), v)
                .replace(&format!("%{k}%"), v);
        }
        let (mut out, bytes, mut i) = (String::with_capacity(s.len()), s.as_bytes(), 0usize);
        while i < bytes.len() {
            if bytes[i] == b'$' && i + 1 < bytes.len() {
                let mut end = i + 1;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > i + 1 {
                    if let Some(val) = vars.get(&s[i + 1..end]) {
                        out.push_str(val);
                        i = end;
                        continue;
                    }
                }
            }
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        s = out;
    }
    s.replace("'+'", "").replace("\"+\"", "")
}

fn has_dynamic_shell_cmd(seg: &str) -> bool {
    let words = split_shell_words(seg);
    let idx = words
        .iter()
        .position(|w| !is_env_assign(w))
        .unwrap_or(words.len());
    let Some(first) = words.get(idx) else {
        return false;
    };
    let clean = first.trim_matches(|c| c == '"' || c == '\'');
    if clean.starts_with('$') || clean.starts_with('%') {
        return true;
    }
    let b = bin_basename(first, false);
    matches!(b.as_str(), "eval" | "iex" | "invoke-expression")
        || (clean == "&"
            && words
                .get(idx + 1)
                .is_some_and(|n| n.trim().starts_with('(') || n.trim().starts_with('$')))
}

fn extract_cmd_substitutions(seg: &str) -> Vec<String> {
    let (mut out, bytes, mut i) = (Vec::new(), seg.as_bytes(), 0usize);
    while i < bytes.len() {
        if bytes[i] == b'$' && bytes.get(i + 1) == Some(&b'(') {
            let (start, mut depth, mut j) = (i + 2, 1usize, i + 2);
            while j < bytes.len() && depth > 0 {
                depth = depth + usize::from(bytes[j] == b'(') - usize::from(bytes[j] == b')');
                j += 1;
            }
            if depth == 0 && j > start + 1 {
                out.push(seg[start..j - 1].to_string());
                i = j;
                continue;
            }
        } else if bytes[i] == b'`' {
            if let Some(rel) = seg[i + 1..].find('`') {
                out.push(seg[i + 1..i + 1 + rel].to_string());
                i += rel + 2;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn normalize_script_views(seg: &str) -> (String, String) {
    let compact = seg.split_whitespace().collect::<Vec<_>>().join(" ");
    let cs: Vec<char> = compact.chars().collect();
    let mut call_norm = String::with_capacity(compact.len());
    for (i, &ch) in cs.iter().enumerate() {
        let prev = i.checked_sub(1).map(|p| cs[p]);
        let next = cs.get(i + 1).copied();
        if ch == ' ' && (next == Some('(') || next == Some('.') || prev == Some('.')) {
            continue;
        }
        call_norm.push(ch);
    }
    (compact, call_norm)
}

fn contains_word_prefix_paren(hay: &str, word: &str) -> bool {
    let (needle, mut pos) = (format!("{word}("), 0usize);
    while let Some(rel) = hay[pos..].find(&needle) {
        let abs = pos + rel;
        if abs == 0
            || (!hay.as_bytes()[abs - 1].is_ascii_alphanumeric() && hay.as_bytes()[abs - 1] != b'_')
        {
            return true;
        }
        pos = abs + 1;
    }
    false
}

fn check_single_segment_raw(seg: &str, strip_caret: bool) -> bool {
    if extract_cmd_substitutions(seg)
        .iter()
        .any(|s| snippet_uses_raw_text_search(s))
    {
        return true;
    }
    if is_sanctioned_ast_binary(seg) {
        return false;
    }
    let words = split_shell_words(seg);
    let mut idx = 0usize;
    while idx < words.len() {
        if is_env_assign(&words[idx]) {
            idx += 1;
            continue;
        }
        let b = bin_basename(&words[idx], strip_caret);
        let rb = raw_bin_basename(&words[idx]);
        if in_words(RAW_SEARCH_TOOLS, &b) || in_words(RAW_SEARCH_TOOLS, &rb) {
            return true;
        }
        if in_words(EXEC_WRAPPERS, &b) {
            idx += 1;
            while idx < words.len() && words[idx].starts_with('-') {
                idx += 1;
            }
            continue;
        }
        break;
    }
    let (compact, call_norm) = normalize_script_views(seg);
    if CALL_PATTERNS.split(' ').any(|p| call_norm.contains(p))
        || contains_word_prefix_paren(&call_norm, "regexp")
        || PHRASE_PATTERNS.iter().any(|p| compact.contains(p))
    {
        return true;
    }
    for tok in &words {
        let deq = dequote_shell_token(tok, strip_caret);
        if deq.contains('/') || deq.contains('\\') || tok.contains('/') || tok.contains('\\') {
            if in_words(PATH_RAW_TOOLS, &bin_basename(tok, strip_caret))
                || in_words(PATH_RAW_TOOLS, &raw_bin_basename(tok))
            {
                return true;
            }
            continue;
        }
        let sw: Vec<&str> = deq
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .filter(|w| !w.is_empty())
            .collect();
        if sw.iter().any(|w| in_words(RAW_SEARCH_TOOLS, w))
            || sw.windows(2).any(|p| p[0] == "new" && p[1] == "regexp")
        {
            return true;
        }
    }
    false
}

/// Detect raw-text search, shell obfuscation (`g\rep`, `g''rep`, `$A$B`), PowerShell `-enc`,
/// and Python/JS/Rust regex or substring search over source code in a cleaned lowercase snippet.
pub(super) fn snippet_uses_raw_text_search(clean_lower: &str) -> bool {
    let segs = split_shell_segments(clean_lower, false);
    let mut vars = collect_shell_vars(&segs);
    let (mut saw_shell, mut saw_win) = (false, false);
    for seg in &segs {
        let (ps_enc, wrapped) = extract_shell_wrapper_payload(seg);
        if ps_enc {
            return true;
        }
        if let Some((is_win, payload)) = wrapped {
            (saw_shell, saw_win) = (true, saw_win || is_win);
            let inner = split_shell_segments(&payload, is_win);
            vars.extend(collect_shell_vars(&inner));
            for iseg in &inner {
                if has_dynamic_shell_cmd(iseg)
                    || check_single_segment_raw(iseg, is_win)
                    || check_single_segment_raw(&expand_shell_vars(iseg, &vars), is_win)
                {
                    return true;
                }
            }
            continue;
        }
        if (saw_shell && has_dynamic_shell_cmd(seg))
            || check_single_segment_raw(seg, saw_win)
            || check_single_segment_raw(&expand_shell_vars(seg, &vars), saw_win)
        {
            return true;
        }
    }
    false
}
