use std::fs;
use std::path::PathBuf;

use praxis::schema::VELUM_EXPECTED_STAMP;
use praxis::velum::crypto::{hex_encode, sha256_hex, Sha256};
use praxis::velum::json::JsonValue;
use praxis::velum::stamp::{canonicalise, hash, verify, CanonError, Scheme, Stamp};

const PINNED_VELUM_STAMP: &str = "e14b05ccd992987d2e389f0c4550cb5ffc28d84bfee1c2686a3ee46654abfaf7";

const EXPECTED_VELUM_FILES: &[&str] = &[
    "compact.rs",
    "crypto.rs",
    "deflate.rs",
    "deflate_ooxml.rs",
    "deflate_pdf.rs",
    "deflate_zip.rs",
    "fence.rs",
    "git_config.rs",
    "git_union.rs",
    "health.rs",
    "http.rs",
    "http_parse.rs",
    "json.rs",
    "json_parse.rs",
    "mcp.rs",
    "mcp_dispatch.rs",
    "mod.rs",
    "os_tools.rs",
    "os_tools_resolve.rs",
    "privacy.rs",
    "privacy_context.rs",
    "privacy_context_eval.rs",
    "privacy_pem.rs",
    "privacy_placeholders.rs",
    "privacy_tokens.rs",
    "privacy_tokens_helpers.rs",
    "privacy_tokens_more.rs",
    "privacy_tokens_prefixes.rs",
    "privacy_tokens_urls.rs",
    "root.rs",
    "ssrf.rs",
    "stamp.rs",
    "toml.rs",
    "toml_parse.rs",
    "toml_scalar.rs",
    "unicode.rs",
    "unicode_nfkc.rs",
    "unicode_tables.rs",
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

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "odd hex length: {hex:?}");
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).expect("hex hi");
        let lo = (pair[1] as char).to_digit(16).expect("hex lo");
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

#[test]
fn velum_verbatim_copy_matches_expected_sha256_stamp() {
    assert_eq!(
        VELUM_EXPECTED_STAMP, PINNED_VELUM_STAMP,
        "schema::VELUM_EXPECTED_STAMP drifted from pinned Velum core stamp"
    );

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    assert!(
        !root.join("src/sigillum_core.rs").exists(),
        "Praxis must embed only Velum (src/sigillum_core.rs must stay removed)"
    );

    let velum_dir = root.join("src/velum");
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
        38,
        "verbatim src/velum/ must contain exactly 38 *.rs files"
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

#[test]
fn velum_stamp_conformance_vectors_all_pass() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let raw = fs::read_to_string(root.join("tests/sigillum/vectors.json"))
        .expect("read tests/sigillum/vectors.json");
    let doc = JsonValue::parse(&raw).expect("parse vectors.json");

    let cases = doc
        .get("cases")
        .and_then(JsonValue::as_array)
        .expect("cases array");
    assert_eq!(cases.len(), 30, "expected all 30 stamp conformance cases");

    let (mut ok_n, mut err_n) = (0usize, 0usize);
    for case in cases {
        let name = case.get("name").and_then(JsonValue::as_str).unwrap();
        let scheme =
            Scheme::from_name(case.get("scheme").and_then(JsonValue::as_str).unwrap()).unwrap();
        let input: Vec<u8> = match (case.get("input"), case.get("input_hex")) {
            (Some(v), None) => v.as_str().unwrap().as_bytes().to_vec(),
            (None, Some(v)) => decode_hex(v.as_str().unwrap()),
            other => panic!("case '{name}' bad input: {other:?}"),
        };
        if case.get("error").is_some() {
            assert!(matches!(
                canonicalise(&input, scheme),
                Err(CanonError::NotUtf8 { .. })
            ));
            assert!(matches!(
                hash(&input, scheme),
                Err(CanonError::NotUtf8 { .. })
            ));
            let dummy = Stamp {
                scheme,
                digest: [0u8; 32],
            };
            assert!(matches!(
                verify(&input, &dummy),
                Err(CanonError::NotUtf8 { .. })
            ));
            err_n += 1;
            continue;
        }
        if let Some(canon) = case.get("canonical").and_then(JsonValue::as_str) {
            assert_eq!(canonicalise(&input, scheme).unwrap(), canon.as_bytes());
        }
        let stamp_str = case.get("stamp").and_then(JsonValue::as_str).unwrap();
        let expected = Stamp::parse(stamp_str).unwrap();
        let actual = hash(&input, scheme).unwrap();
        assert_eq!(actual, expected, "case '{name}'");
        assert_eq!(actual.to_string(), stamp_str, "case '{name}'");
        assert!(verify(&input, &expected).unwrap().matches);
        let mut flipped = expected;
        flipped.digest[0] ^= 0x01;
        assert!(!verify(&input, &flipped).unwrap().matches);
        ok_n += 1;
    }
    assert_eq!((ok_n, err_n), (26, 4));

    let manifests = doc
        .get("manifests")
        .and_then(JsonValue::as_array)
        .expect("manifests array");
    let mut verified_manifests = 0usize;
    for m in manifests.iter().filter(|m| m.get("error").is_none()) {
        let text = m.get("manifest").and_then(JsonValue::as_str).unwrap();
        let expected = Stamp::parse(m.get("stamp").and_then(JsonValue::as_str).unwrap()).unwrap();
        assert!(verify(text.as_bytes(), &expected).unwrap().matches);
        verified_manifests += 1;
    }
    assert_eq!(verified_manifests, 7);
}
