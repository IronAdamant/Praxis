use std::fs;
use std::path::{Path, PathBuf};

use praxis::velum::toml::{self, TomlValue};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|e| e.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Tokenize Rust source into non-comment, non-string/char code fragments,
/// returning all standalone identifier/keyword tokens along with 1-based line numbers
/// and the count of code lines (lines containing at least one non-whitespace byte
/// outside `//` line comments and nested `/* ... */` block comments).
struct ScanReport {
    unsafe_lines: Vec<usize>,
    code_lines: usize,
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn try_raw_string_prefix(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Matches `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#` starting at index `i`.
    let after_prefix = match bytes.get(i).copied() {
        Some(b'r') => i + 1,
        Some(b'b' | b'c') if bytes.get(i + 1) == Some(&b'r') => i + 2,
        _ => return None,
    };
    let mut j = after_prefix;
    while bytes.get(j) == Some(&b'#') {
        j += 1;
    }
    if bytes.get(j) == Some(&b'"') {
        Some((j - after_prefix, j + 1))
    } else {
        None
    }
}

fn try_char_or_byte_lit(bytes: &[u8], i: usize) -> Option<usize> {
    // Handles `'a'`, `'\''`, `'\n'`, `'\x7f'`, `'\u{1234}'`, `b'a'`, `b'\''`.
    // Does NOT consume lifetimes like `'a` or `'static`.
    let quote_pos = if bytes.get(i) == Some(&b'\'') {
        i
    } else if bytes.get(i) == Some(&b'b') && bytes.get(i + 1) == Some(&b'\'') {
        i + 1
    } else {
        return None;
    };
    let start = quote_pos + 1;
    let first = *bytes.get(start)?;
    if first == b'\\' {
        // Escape sequence inside char/byte literal: scan until closing `'` on same line.
        let mut j = start + 1;
        if j < bytes.len() {
            j += 1; // skip escaped char (e.g. `'`, `\`, `n`, `x`, `u`)
        }
        while j < bytes.len() && bytes[j] != b'\n' && bytes[j] != b'\'' {
            j += 1;
        }
        if bytes.get(j) == Some(&b'\'') {
            return Some(j + 1);
        }
        None
    } else if first == b'\'' || first == b'\n' || first == b'\r' {
        None
    } else {
        // Single UTF-8 scalar followed immediately by `'`.
        let rest = std::str::from_utf8(&bytes[start..]).ok()?;
        let ch = rest.chars().next()?;
        let after_ch = start + ch.len_utf8();
        if bytes.get(after_ch) == Some(&b'\'') {
            Some(after_ch + 1)
        } else {
            None
        }
    }
}

fn scan_rust_source(src: &str) -> ScanReport {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut line_has_code = false;
    let mut code_lines = 0usize;
    let mut block_depth = 0usize;
    let mut unsafe_lines = Vec::new();

    let flush_line = |has_code: &mut bool, total: &mut usize| {
        if *has_code {
            *total += 1;
            *has_code = false;
        }
    };

    while i < len {
        if block_depth > 0 {
            if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_depth += 1;
                i += 2;
            } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    flush_line(&mut line_has_code, &mut code_lines);
                    line += 1;
                }
                i += 1;
            }
            continue;
        }

        // Line comment
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        // Nested block comment start
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            i += 2;
            continue;
        }

        if bytes[i] == b'\n' {
            flush_line(&mut line_has_code, &mut code_lines);
            line += 1;
            i += 1;
            continue;
        }

        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }

        line_has_code = true;

        // Raw string literal (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
        if let Some((hashes, mut j)) = try_raw_string_prefix(bytes, i) {
            while j < len {
                if bytes[j] == b'\n' {
                    flush_line(&mut line_has_code, &mut code_lines);
                    line += 1;
                    line_has_code = true;
                    j += 1;
                    continue;
                }
                if bytes[j] == b'"' {
                    let mut h = 0usize;
                    while h < hashes && bytes.get(j + 1 + h) == Some(&b'#') {
                        h += 1;
                    }
                    if h == hashes {
                        j += 1 + hashes;
                        break;
                    }
                }
                j += 1;
            }
            i = j;
            continue;
        }

        // Normal string literal (`"..."`, `b"..."`, `c"..."`)
        let normal_str_start = if bytes[i] == b'"' {
            Some(i + 1)
        } else if matches!(bytes[i], b'b' | b'c') && bytes.get(i + 1) == Some(&b'"') {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = normal_str_start {
            while j < len {
                match bytes[j] {
                    b'\\' => {
                        if bytes.get(j + 1) == Some(&b'\n') {
                            flush_line(&mut line_has_code, &mut code_lines);
                            line += 1;
                            line_has_code = true;
                        }
                        j = (j + 2).min(len);
                    }
                    b'"' => {
                        j += 1;
                        break;
                    }
                    b'\n' => {
                        flush_line(&mut line_has_code, &mut code_lines);
                        line += 1;
                        line_has_code = true;
                        j += 1;
                    }
                    _ => j += 1,
                }
            }
            i = j;
            continue;
        }

        // Char or byte literal
        if let Some(next_i) = try_char_or_byte_lit(bytes, i) {
            i = next_i;
            continue;
        }

        // Raw identifier (`r#ident`) - never treated as the `unsafe` keyword
        if bytes[i] == b'r'
            && bytes.get(i + 1) == Some(&b'#')
            && bytes.get(i + 2).is_some_and(|&b| is_ident_start(b))
        {
            i += 2;
            while i < len && is_ident_cont(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // Identifier or keyword
        if is_ident_start(bytes[i]) {
            let start = i;
            i += 1;
            while i < len && is_ident_cont(bytes[i]) {
                i += 1;
            }
            if &bytes[start..i] == b"unsafe" {
                unsafe_lines.push(line);
            }
            continue;
        }

        i += 1;
    }

    flush_line(&mut line_has_code, &mut code_lines);
    ScanReport {
        unsafe_lines,
        code_lines,
    }
}

#[test]
fn cargo_toml_has_zero_dependencies() {
    let path = manifest_dir().join("Cargo.toml");
    let raw = fs::read_to_string(&path).expect("read Cargo.toml");
    let doc = toml::parse(&raw).expect("parse Cargo.toml");

    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        let table = doc
            .get(section)
            .unwrap_or_else(|| panic!("Cargo.toml missing [{section}] section"))
            .as_table()
            .unwrap_or_else(|| panic!("Cargo.toml [{section}] must be a table"));
        assert!(
            table.is_empty(),
            "Cargo.toml [{section}] must be empty, found: {table:?}"
        );
    }

    if let Some(TomlValue::Table(targets)) = doc.get("target") {
        for (target_cfg, target_val) in targets {
            if let Some(entries) = target_val.as_table() {
                for (k, v) in entries {
                    if k.ends_with("dependencies") {
                        let dep_tbl = v.as_table().unwrap_or(&[]);
                        assert!(
                            dep_tbl.is_empty(),
                            "Cargo.toml [target.{target_cfg}.{k}] must be empty"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn cargo_lock_has_strictly_one_package_and_zero_sources() {
    let path = manifest_dir().join("Cargo.lock");
    let raw = fs::read_to_string(&path).expect("read Cargo.lock");

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim_start();
        assert!(
            !trimmed.starts_with("source =") && !trimmed.starts_with("source="),
            "Cargo.lock line {} must not contain a `source =` entry: {line}",
            idx + 1
        );
    }

    let doc = toml::parse(&raw).expect("parse Cargo.lock");
    let packages = doc
        .get("package")
        .and_then(TomlValue::as_array)
        .expect("Cargo.lock must contain [[package]] array");
    assert_eq!(
        packages.len(),
        1,
        "Cargo.lock must contain strictly 1 package, found {}",
        packages.len()
    );

    let pkg = &packages[0];
    assert_eq!(
        pkg.get("name").and_then(TomlValue::as_str),
        Some("praxis"),
        "sole Cargo.lock package must be `praxis`"
    );
    assert!(
        pkg.get("source").is_none(),
        "sole Cargo.lock package must not have `source`"
    );
    assert!(
        pkg.get("dependencies").is_none(),
        "sole Cargo.lock package must not have `dependencies`"
    );
    assert!(
        pkg.get("checksum").is_none(),
        "sole Cargo.lock package must not have `checksum`"
    );
}

#[test]
fn unsafe_code_is_strictly_confined_to_oslock() {
    let root = manifest_dir();
    let lib_src = fs::read_to_string(root.join("src/lib.rs")).expect("read src/lib.rs");
    let main_src = fs::read_to_string(root.join("src/main.rs")).expect("read src/main.rs");
    let mcp_src =
        fs::read_to_string(root.join("src/praxis_mcp.rs")).expect("read src/praxis_mcp.rs");

    assert!(
        lib_src.lines().any(|l| l.trim() == "#![deny(unsafe_code)]"),
        "src/lib.rs must declare `#![deny(unsafe_code)]`"
    );
    let lib_lines: Vec<&str> = lib_src.lines().map(str::trim).collect();
    for (idx, line) in lib_lines.iter().enumerate() {
        if let Some(rest) = line.strip_prefix("pub mod ") {
            let mod_name = rest.trim_end_matches(';').trim();
            let prev = idx.checked_sub(1).map(|i| lib_lines[i]).unwrap_or("");
            if mod_name == "oslock" {
                assert_eq!(
                    prev, "#[allow(unsafe_code)]",
                    "src/lib.rs `pub mod oslock` must explicitly carry `#[allow(unsafe_code)]`"
                );
            } else {
                assert_eq!(
                    prev, "#[forbid(unsafe_code)]",
                    "src/lib.rs `pub mod {mod_name}` must carry `#[forbid(unsafe_code)]`"
                );
            }
        }
    }
    assert!(
        main_src
            .lines()
            .any(|l| l.trim() == "#![forbid(unsafe_code)]"),
        "src/main.rs must declare `#![forbid(unsafe_code)]`"
    );
    assert!(
        mcp_src
            .lines()
            .any(|l| l.trim() == "#![forbid(unsafe_code)]"),
        "src/praxis_mcp.rs must declare `#![forbid(unsafe_code)]`"
    );

    // Sanity-check the Rust scanner against tricky comments, strings, lifetimes, and attributes.
    let clean_sample = r##"
        #![forbid(unsafe_code)]
        // unsafe { std::ptr::null::<u8>().read(); }
        /* outer /* nested unsafe fn nope() {} */ still comment unsafe impl Send for X {} */
        const A: &str = "unsafe fn in string";
        const B: &str = r#"unsafe { raw string }"#;
        const C: char = '\'';
        fn life<'a>(x: &'a str) -> &'a str { let _ = "/*"; x }
    "##;
    assert!(
        scan_rust_source(clean_sample).unsafe_lines.is_empty(),
        "scanner false-positived on comments/strings/attributes"
    );
    let dirty_sample = "fn f() { unsafe { let _ = 1; } }\nunsafe fn g() {}\nunsafe trait T {}\n";
    assert_eq!(scan_rust_source(dirty_sample).unsafe_lines, vec![1, 2, 3]);

    let src_dir = root.join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty(), "expected .rs files under src/");

    let mut saw_oslock = false;
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .expect("strip manifest prefix")
            .to_string_lossy()
            .replace('\\', "/");
        let content =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let report = scan_rust_source(&content);
        if rel == "src/oslock.rs" {
            saw_oslock = true;
            assert!(
                !report.unsafe_lines.is_empty(),
                "expected isolated OS locking unsafe calls in src/oslock.rs"
            );
        } else {
            assert!(
                report.unsafe_lines.is_empty(),
                "{rel} contains forbidden `unsafe` token on line(s) {:?}",
                report.unsafe_lines
            );
        }
    }
    assert!(saw_oslock, "src/oslock.rs must exist");
}

#[test]
fn non_verbatim_source_modules_obey_500_code_line_ceiling() {
    let root = manifest_dir();
    let src_dir = root.join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);

    let mut checked = 0usize;
    let mut violations = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .expect("strip manifest prefix")
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("src/velum/") || rel == "src/sigillum_core.rs" {
            continue;
        }
        let content =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let report = scan_rust_source(&content);
        checked += 1;
        if report.code_lines > 500 {
            violations.push(format!("{rel}: {} code lines (> 500)", report.code_lines));
        }
    }

    assert!(
        checked >= 20,
        "expected >= 20 non-verbatim source modules under src/, checked {checked}"
    );
    assert!(
        violations.is_empty(),
        "modularity ceiling (<= 500 code lines) violated:\n{}",
        violations.join("\n")
    );
}
