//! Fail-closed secret redaction wrappers over verbatim `velum::privacy`.
//!
//! First principles:
//! - Never leak raw credentials (`ghp_...`, `AKIA...`, URL creds, PEM keys, etc.)
//!   into returned CLI/MCP output or persisted `.praxis/state.wal` records.
//! - Error keys often glue tokens after underscores (`auth_fail_ghp_...`,
//!   `err_AKIA..._foo`); `redact_error_key` scans both the full text and
//!   underscore-delimited segments so identifier-boundary rules cannot miss them.

use crate::schema::Episode;
use crate::velum::crypto::sha256_hex;
use crate::velum::privacy::{redact, PrivacyMode};

/// Redact secrets in `input`, failing closed to `"[REDACTED]"` if the privacy
/// scanner exceeds its internal step budget.
pub fn redact_or_mask(input: &str) -> String {
    match redact(input, PrivacyMode::Redact) {
        Ok(r) => r.text,
        Err(_) => "[REDACTED]".into(),
    }
}

/// Redact secrets inside snake_case / underscore-delimited `error_key` strings
/// (e.g. `auth_fail_ghp_...` or `err_AKIA..._fail`) without corrupting normal keys.
pub fn redact_error_key(raw: &str) -> String {
    let mut text = match redact(raw, PrivacyMode::Redact) {
        Ok(r) => r.text,
        Err(_) => return "[REDACTED]".into(),
    };
    if !text.contains('_') {
        return text;
    }

    // Pass 1: catch tokens glued after `_` (e.g. `auth_fail_ghp_...`, `err_sk_live_...`).
    let mut search_from = 0usize;
    let mut edits = 0usize;
    while edits < 64 {
        let Some(rel) = text[search_from..].find('_') else {
            break;
        };
        let start = search_from + rel + 1;
        if start >= text.len() {
            break;
        }
        match redact(&text[start..], PrivacyMode::Redact) {
            Ok(r) if !r.findings.is_empty() => {
                text = format!("{}{}", &text[..start], r.text);
                search_from = start.saturating_add(1).min(text.len());
                edits += 1;
            }
            Err(_) => return "[REDACTED]".into(),
            _ => search_from = start,
        }
    }

    // Pass 2: catch non-underscore secret tokens bounded on both sides by `_`
    // (e.g. `err_AKIAIOSFODNN7EXAMPLE_fail`). Replacing ASCII `_` with ASCII ` `
    // preserves 1-to-1 UTF-8 byte offsets into `text`.
    if text.contains('_') {
        let spaced = text.replace('_', " ");
        match redact(&spaced, PrivacyMode::Redact) {
            Ok(r) if !r.findings.is_empty() => {
                let mut out = String::with_capacity(text.len());
                let mut cur = 0usize;
                for f in &r.findings {
                    if f.start >= cur
                        && f.end <= text.len()
                        && text.is_char_boundary(f.start)
                        && text.is_char_boundary(f.end)
                    {
                        let orig_slice = &text[f.start..f.end];
                        if !orig_slice.contains("[REDACTED") {
                            out.push_str(&text[cur..f.start]);
                            out.push_str("[REDACTED:");
                            out.push_str(&f.rule);
                            out.push(']');
                            cur = f.end;
                        }
                    }
                }
                out.push_str(&text[cur..]);
                text = out;
            }
            Err(_) => return "[REDACTED]".into(),
            _ => {}
        }
    }
    text
}

/// Redact all `failure_signatures` fields on an [`Episode`] before WAL persistence.
pub fn redact_episode_signatures(ep: &mut Episode) {
    for sig in &mut ep.failure_signatures {
        let clean_key = redact_error_key(&sig.error_key);
        if clean_key != sig.error_key {
            sig.error_key = clean_key;
            if !sig.sig_hash.is_empty() {
                let h = sha256_hex(
                    format!(
                        "{}|{}|{}",
                        sig.failure_class.as_str(),
                        sig.error_key,
                        sig.file_glob
                    )
                    .as_bytes(),
                );
                sig.sig_hash = format!("sha256:{h}");
            }
        }
        if !sig.sig_hash.is_empty() {
            sig.sig_hash = redact_or_mask(&sig.sig_hash);
        }
        if !sig.file_glob.is_empty() {
            sig.file_glob = redact_or_mask(&sig.file_glob);
        }
    }
}
