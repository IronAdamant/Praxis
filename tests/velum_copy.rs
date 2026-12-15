use std::fs;
use std::path::PathBuf;

use praxis::schema::VELUM_EXPECTED_STAMP;
use praxis::velum::crypto::{hex_encode, sha256_hex, Sha256};

const PINNED_VELUM_STAMP: &str = "4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae";

const EXPECTED_VELUM_FILES: &[&str] = &[
    "crypto.rs",
    "deflate.rs",
    "fence.rs",
    "http.rs",
    "json.rs",
    "mcp.rs",
    "mod.rs",
    "os_tools.rs",
    "privacy.rs",
    "ssrf.rs",
    "toml.rs",
    "unicode.rs",
];

fn normalize_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn compute_combined_stamp(entries: &[(String, Vec<u8>)]) -> String {
    let mut sorted: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, data)| (name.as_str(), data.as_slice()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut combined = Sha256::new();
    for (filename, raw) in sorted {
        let normalized = normalize_crlf(raw);
        let file_hex = sha256_hex(&normalized);
        combined.update(filename.as_bytes());
        combined.update(b"\0");
        combined.update(file_hex.as_bytes());
        combined.update(b"\n");
    }
    hex_encode(&combined.finalize())
}

#[test]
fn velum_verbatim_copy_matches_expected_sha256_stamp() {
    assert_eq!(
        VELUM_EXPECTED_STAMP, PINNED_VELUM_STAMP,
        "schema::VELUM_EXPECTED_STAMP drifted from pinned Velum core stamp"
    );

    let velum_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/velum");
    assert!(
        velum_dir.is_dir(),
        "expected verbatim Velum directory at {}",
        velum_dir.display()
    );

    let mut rs_entries: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in fs::read_dir(&velum_dir).expect("read src/velum") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        assert!(
            !path.is_dir(),
            "unexpected subdirectory in verbatim src/velum/: {}",
            path.display()
        );
        let name = entry
            .file_name()
            .into_string()
            .expect("UTF-8 filename in src/velum/");
        if name.ends_with(".rs") {
            let bytes = fs::read(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            rs_entries.push((name, bytes));
        }
    }

    rs_entries.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        rs_entries.len(),
        12,
        "verbatim src/velum/ must contain exactly 12 *.rs files"
    );

    let actual_names: Vec<&str> = rs_entries.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        actual_names, EXPECTED_VELUM_FILES,
        "src/velum/ file list mismatch"
    );

    let actual_stamp = compute_combined_stamp(&rs_entries);
    assert_eq!(
        actual_stamp, VELUM_EXPECTED_STAMP,
        "src/velum/ combined SHA-256 stamp mismatch (never edit verbatim src/velum/)"
    );

    // Prove CRLF normalization invariance across macOS/Linux/Windows checkouts.
    let crlf_entries: Vec<(String, Vec<u8>)> = rs_entries
        .iter()
        .map(|(name, bytes)| {
            let lf = normalize_crlf(bytes);
            let mut crlf = Vec::with_capacity(lf.len() + 64);
            for &b in &lf {
                if b == b'\n' {
                    crlf.push(b'\r');
                }
                crlf.push(b);
            }
            (name.clone(), crlf)
        })
        .collect();
    assert_eq!(
        compute_combined_stamp(&crlf_entries),
        VELUM_EXPECTED_STAMP,
        "CRLF-converted src/velum/ must produce the exact same stamp"
    );
}
