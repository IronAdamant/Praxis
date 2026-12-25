//! Markdown frontmatter and heading-list parsers for candidate lesson import.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::path_norm::{check_safe_path, is_symlink_or_reparse};
use crate::schema::{ErrorCode, PraxisError};

const MAX_MD_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FILES: usize = 2048;

/// One raw candidate extracted from a memory file, Relatum note, or markdown heading list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawCandidate {
    pub kind: String,
    pub path: String,
    pub locator: String,
    pub author: String,
    pub summary: String,
    pub text: String,
    pub tags: Vec<String>,
}

fn io_err(p: &Path, m: impl Into<String>) -> PraxisError {
    PraxisError::with_path(ErrorCode::IoError, m, p.display().to_string())
}

pub(crate) fn norm_lf(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n").trim().into()
}

fn read_md(p: &Path) -> Result<String, PraxisError> {
    check_safe_path(p, false)?;
    let m = fs::symlink_metadata(p).map_err(|e| io_err(p, e.to_string()))?;
    if is_symlink_or_reparse(&m) {
        return Err(PraxisError::with_path(
            ErrorCode::SymlinkEscape,
            "symlink refused during import",
            p.display().to_string(),
        ));
    }
    if !m.is_file() || m.len() > MAX_MD_BYTES {
        return Err(io_err(p, "not a regular file within 4 MiB cap"));
    }
    let bytes = fs::read(p).map_err(|e| io_err(p, e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| {
        PraxisError::with_path(
            ErrorCode::ParseError,
            format!("UTF-8: {e}"),
            p.display().to_string(),
        )
    })
}

fn collect_md_files(root: &Path) -> Result<Vec<PathBuf>, PraxisError> {
    check_safe_path(root, false)?;
    let meta = fs::symlink_metadata(root).map_err(|e| io_err(root, e.to_string()))?;
    if is_symlink_or_reparse(&meta) {
        return Err(PraxisError::with_path(
            ErrorCode::SymlinkEscape,
            "symlink directory refused",
            root.display().to_string(),
        ));
    }
    if !meta.is_dir() {
        return Err(io_err(root, "expected a directory"));
    }
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut files = Vec::new();
    while let Some((dir, depth)) = stack.pop() {
        if depth > 16 {
            continue;
        }
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .map_err(|e| io_err(&dir, e.to_string()))?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            let Ok(m) = fs::symlink_metadata(&p) else {
                continue;
            };
            if is_symlink_or_reparse(&m) {
                continue;
            }
            if m.is_dir() {
                stack.push((p, depth + 1));
            } else if m.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            {
                files.push(p);
                if files.len() >= MAX_FILES {
                    return Ok(files);
                }
            }
        }
    }
    files.sort();
    Ok(files)
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].trim().into()
    } else {
        t.into()
    }
}

fn parse_inline_list(s: &str) -> Vec<String> {
    let t = s.trim();
    let inner = t
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(t);
    inner
        .split(',')
        .map(unquote)
        .filter(|x| !x.is_empty())
        .collect()
}

/// Parse simple YAML frontmatter (`---\n...\n---`) supporting top-level keys and one level of
/// nested keys (such as `metadata:\n  type: feedback`).
pub fn parse_frontmatter(raw: &str) -> Option<(BTreeMap<String, String>, String)> {
    let lf = raw.replace("\r\n", "\n").replace('\r', "\n");
    let rest = lf.strip_prefix("---\n")?;
    let mut map = BTreeMap::new();
    let mut section = String::new();
    let mut body_start = None;
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim_end_matches('\n');
        offset += line.len();
        if trimmed.trim() == "---" {
            body_start = Some(offset);
            break;
        }
        let no_comment = trimmed.trim();
        if no_comment.is_empty() || no_comment.starts_with('#') {
            continue;
        }
        let indented = trimmed.starts_with(' ') || trimmed.starts_with('\t');
        if let Some((k, v)) = no_comment.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if !indented {
                if val.is_empty() {
                    section = key;
                } else {
                    section.clear();
                    map.insert(key, unquote(val));
                }
            } else if !section.is_empty() && !val.is_empty() {
                map.insert(format!("{section}.{key}"), unquote(val));
            }
        }
    }
    let start = body_start?;
    Some((map, norm_lf(&rest[start..])))
}

fn first_line(s: &str, max: usize) -> String {
    let line = s
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .trim_start_matches(['#', '-', '*', ' ']);
    let mut end = line.len().min(max);
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    line[..end].trim().into()
}

fn display_path(base_label: &str, root: &Path, file: &Path) -> String {
    let rel = file.strip_prefix(root).unwrap_or(file);
    let r = rel.to_string_lossy().replace('\\', "/");
    let b = base_label.trim_end_matches(['/', '\\']).replace('\\', "/");
    if b.is_empty() {
        r
    } else {
        format!("{b}/{r}")
    }
}

/// Parse host memory files (`feedback` and `project` kinds) from `dir`.
pub fn parse_memory_dir(dir: &Path, label: &str) -> Result<Vec<RawCandidate>, PraxisError> {
    let mut out = Vec::new();
    for file in collect_md_files(dir)? {
        let raw = read_md(&file)?;
        let Some((fm, body)) = parse_frontmatter(&raw) else {
            continue;
        };
        let kind_v = fm
            .get("metadata.type")
            .or_else(|| fm.get("type"))
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(kind_v.as_str(), "feedback" | "project") {
            continue;
        }
        let name = fm
            .get("name")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                file.file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into()
            });
        let desc = fm.get("description").cloned().unwrap_or_default();
        let author = fm.get("author").cloned().unwrap_or_default();
        let summary = if !desc.is_empty() {
            first_line(&desc, 160)
        } else if !name.is_empty() {
            first_line(&name, 160)
        } else {
            first_line(&body, 160)
        };
        let text = if body.is_empty() {
            norm_lf(&summary)
        } else {
            body
        };
        if text.is_empty() {
            continue;
        }
        let mut tags = fm
            .get("tags")
            .map(|s| parse_inline_list(s))
            .unwrap_or_default();
        tags.push(kind_v);
        out.push(RawCandidate {
            kind: "memory".into(),
            path: display_path(label, dir, &file),
            locator: name,
            author,
            summary,
            text,
            tags,
        });
    }
    Ok(out)
}

/// Parse Relatum `.swarmnotes` files (`rule`, `convention`, `decision`) from `dir`.
pub fn parse_relatum_dir(dir: &Path, label: &str) -> Result<Vec<RawCandidate>, PraxisError> {
    let mut out = Vec::new();
    for file in collect_md_files(dir)? {
        let raw = read_md(&file)?;
        let Some((fm, body)) = parse_frontmatter(&raw) else {
            continue;
        };
        let kind_v = fm
            .get("kind")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(kind_v.as_str(), "rule" | "convention" | "decision") {
            continue;
        }
        let rel = file
            .strip_prefix(dir)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        let note_id = rel.strip_suffix(".md").unwrap_or(&rel).to_string();
        let summary = fm
            .get("summary")
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| first_line(&body, 160));
        let author = fm.get("author").cloned().unwrap_or_default();
        let text = if body.is_empty() {
            norm_lf(&summary)
        } else {
            body
        };
        if text.is_empty() {
            continue;
        }
        let mut tags = fm
            .get("tags")
            .map(|s| parse_inline_list(s))
            .unwrap_or_default();
        tags.push(kind_v);
        out.push(RawCandidate {
            kind: "relatum".into(),
            path: display_path(label, dir, &file),
            locator: note_id,
            author,
            summary: first_line(&summary, 160),
            text,
            tags,
        });
    }
    Ok(out)
}

fn strip_list_marker(line: &str) -> Option<&str> {
    let t = line.trim_start();
    for p in ["- ", "* ", "+ "] {
        if let Some(rest) = t.strip_prefix(p) {
            return Some(rest.trim());
        }
    }
    let digits = t.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits > 0 {
        let rest = &t[digits..];
        if let Some(r) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
            return Some(r.trim());
        }
    }
    None
}

fn heading_level_and_text(line: &str) -> Option<(usize, &str)> {
    let t = line.trim();
    let hashes = t.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hashes) && t.as_bytes().get(hashes) == Some(&b' ') {
        Some((hashes, t[hashes + 1..].trim().trim_end_matches('#').trim()))
    } else {
        None
    }
}

/// Extract one candidate per list item under `heading` in markdown `file`.
pub fn parse_markdown_list(
    file: &Path,
    label: &str,
    heading: &str,
) -> Result<Vec<RawCandidate>, PraxisError> {
    let want = heading.trim().trim_start_matches('#').trim();
    if want.is_empty() {
        return Err(PraxisError::new(
            ErrorCode::UsageError,
            "heading cannot be empty",
        ));
    }
    let raw = read_md(file)?;
    let (author, body) = match parse_frontmatter(&raw) {
        Some((fm, b)) => (fm.get("author").cloned().unwrap_or_default(), b),
        None => (String::new(), norm_lf(&raw)),
    };
    let mut in_section: Option<usize> = None;
    let mut items: Vec<String> = Vec::new();
    for line in body.lines() {
        if let Some((lvl, text)) = heading_level_and_text(line) {
            if let Some(sec_lvl) = in_section {
                if lvl <= sec_lvl {
                    break;
                }
            } else if text.eq_ignore_ascii_case(want) {
                in_section = Some(lvl);
            }
            continue;
        }
        if in_section.is_none() {
            continue;
        }
        if let Some(item) = strip_list_marker(line) {
            if !item.is_empty() {
                items.push(item.to_string());
            }
        } else if (line.starts_with("  ") || line.starts_with('\t')) && !line.trim().is_empty() {
            if let Some(last) = items.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        }
    }
    let path_str = label.replace('\\', "/");
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let text = norm_lf(&item);
        let summary = first_line(&text, 160);
        out.push(RawCandidate {
            kind: "list".into(),
            path: path_str.clone(),
            locator: format!("{want}#{}", idx + 1),
            author: author.clone(),
            summary,
            text,
            tags: Vec::new(),
        });
    }
    Ok(out)
}
