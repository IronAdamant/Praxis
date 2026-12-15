use std::fs;
use std::path::PathBuf;

use praxis::sigillum_core::{canonicalise, hash, verify, CanonError, Scheme, Stamp};
use praxis::velum::json::JsonValue;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "odd hex length: {hex:?}");
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char)
            .to_digit(16)
            .unwrap_or_else(|| panic!("bad hex char: {:?}", pair[0] as char));
        let lo = (pair[1] as char)
            .to_digit(16)
            .unwrap_or_else(|| panic!("bad hex char: {:?}", pair[1] as char));
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

#[test]
fn sigillum_core_copy_stamp_is_listed_in_core_stamps_crlf_safe() {
    let root = manifest_dir();
    let core_bytes =
        fs::read(root.join("src/sigillum_core.rs")).expect("read src/sigillum_core.rs");
    let actual = hash(&core_bytes, Scheme::C1).expect("src/sigillum_core.rs must be valid UTF-8");

    // Verify CRLF invariance on the embedded file itself.
    let lf = String::from_utf8(core_bytes.clone())
        .expect("UTF-8")
        .replace("\r\n", "\n");
    let crlf = lf.replace('\n', "\r\n");
    let crlf_stamp = hash(crlf.as_bytes(), Scheme::C1).expect("CRLF hash");
    assert_eq!(
        actual, crlf_stamp,
        "sha256-c1 stamp must be identical under LF and CRLF line endings"
    );

    let stamps_txt =
        fs::read_to_string(root.join("tests/sigillum/core-stamps.txt")).expect("read core-stamps");
    let mut allowed: Vec<(String, Stamp)> = Vec::new();
    for (idx, line) in stamps_txt.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let ver = parts
            .next()
            .unwrap_or_else(|| panic!("missing version on line {}", idx + 1));
        let stamp_str = parts
            .next()
            .unwrap_or_else(|| panic!("missing stamp on line {}", idx + 1));
        assert!(
            parts.next().is_none(),
            "unexpected extra columns on line {}: {line:?}",
            idx + 1
        );
        let parsed = Stamp::parse(stamp_str)
            .unwrap_or_else(|e| panic!("invalid stamp on line {}: {e}", idx + 1));
        allowed.push((ver.to_string(), parsed));
    }

    assert!(
        !allowed.is_empty(),
        "tests/sigillum/core-stamps.txt must list at least one release stamp"
    );

    // Also prove CRLF-formatted core-stamps.txt parses identically.
    let crlf_stamps = stamps_txt.replace("\r\n", "\n").replace('\n', "\r\n");
    let parsed_crlf: Vec<Stamp> = crlf_stamps
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| Stamp::parse(l.split_whitespace().nth(1).expect("stamp col")).expect("parse"))
        .collect();
    assert_eq!(
        parsed_crlf,
        allowed.iter().map(|(_, s)| *s).collect::<Vec<_>>()
    );

    let matched = allowed.iter().find(|(_, expected)| {
        verify(&core_bytes, expected)
            .expect("verify sigillum_core.rs")
            .matches
    });
    assert!(
        matched.is_some(),
        "src/sigillum_core.rs stamp {actual} is not in tests/sigillum/core-stamps.txt ({allowed:?})"
    );
}

#[test]
fn sigillum_conformance_vectors_all_pass() {
    let root = manifest_dir();
    let raw = fs::read_to_string(root.join("tests/sigillum/vectors.json"))
        .expect("read tests/sigillum/vectors.json");
    let doc = JsonValue::parse(&raw).expect("parse vectors.json with velum::json::JsonValue");

    let cases = doc
        .get("cases")
        .and_then(JsonValue::as_array)
        .expect("vectors.json must contain `cases` array");
    assert_eq!(
        cases.len(),
        30,
        "expected all 30 Sigillum conformance cases in vectors.json"
    );

    let mut executed_ok = 0usize;
    let mut executed_err = 0usize;

    for (idx, case) in cases.iter().enumerate() {
        let name = case
            .get("name")
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("case[{idx}] missing name"));
        let scheme_str = case
            .get("scheme")
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("case '{name}' missing scheme"));
        let scheme = Scheme::from_name(scheme_str)
            .unwrap_or_else(|| panic!("case '{name}' unknown scheme {scheme_str:?}"));

        let input: Vec<u8> = match (case.get("input"), case.get("input_hex")) {
            (Some(v), None) => v
                .as_str()
                .unwrap_or_else(|| panic!("case '{name}' input must be string"))
                .as_bytes()
                .to_vec(),
            (None, Some(v)) => decode_hex(
                v.as_str()
                    .unwrap_or_else(|| panic!("case '{name}' input_hex must be string")),
            ),
            other => panic!("case '{name}' must have exactly one of input/input_hex: {other:?}"),
        };

        if let Some(err_val) = case.get("error") {
            let err_kind = err_val
                .as_str()
                .unwrap_or_else(|| panic!("case '{name}' error must be string"));
            assert_eq!(
                err_kind, "not-utf8",
                "unexpected error kind {err_kind:?} in case '{name}'"
            );
            assert!(
                matches!(
                    canonicalise(&input, scheme),
                    Err(CanonError::NotUtf8 { .. })
                ),
                "case '{name}': expected canonicalise to fail with NotUtf8"
            );
            assert!(
                matches!(hash(&input, scheme), Err(CanonError::NotUtf8 { .. })),
                "case '{name}': expected hash to fail with NotUtf8"
            );
            let dummy = Stamp {
                scheme,
                digest: [0u8; 32],
            };
            assert!(
                matches!(verify(&input, &dummy), Err(CanonError::NotUtf8 { .. })),
                "case '{name}': expected verify to fail with NotUtf8"
            );
            executed_err += 1;
            continue;
        }

        if let Some(canon_val) = case.get("canonical") {
            let expected_canon = canon_val
                .as_str()
                .unwrap_or_else(|| panic!("case '{name}' canonical must be string"));
            let actual_canon = canonicalise(&input, scheme)
                .unwrap_or_else(|e| panic!("case '{name}' canonicalise failed: {e}"));
            assert_eq!(
                actual_canon,
                expected_canon.as_bytes(),
                "case '{name}': canonical bytes mismatch"
            );
        }

        let stamp_str = case
            .get("stamp")
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("case '{name}' missing stamp"));
        let expected_stamp = Stamp::parse(stamp_str)
            .unwrap_or_else(|e| panic!("case '{name}' invalid expected stamp {stamp_str:?}: {e}"));
        assert_eq!(
            expected_stamp.scheme, scheme,
            "case '{name}': stamp scheme mismatch"
        );

        let actual_stamp =
            hash(&input, scheme).unwrap_or_else(|e| panic!("case '{name}' hash failed: {e}"));
        assert_eq!(
            actual_stamp, expected_stamp,
            "case '{name}': stamp mismatch"
        );
        assert_eq!(
            actual_stamp.to_string(),
            stamp_str,
            "case '{name}': formatted stamp mismatch"
        );

        let verdict = verify(&input, &expected_stamp)
            .unwrap_or_else(|e| panic!("case '{name}' verify failed: {e}"));
        assert!(
            verdict.matches && verdict.actual == expected_stamp,
            "case '{name}': verify must match expected stamp"
        );

        let mut flipped = expected_stamp;
        flipped.digest[0] ^= 0x01;
        let bad_verdict = verify(&input, &flipped)
            .unwrap_or_else(|e| panic!("case '{name}' negative verify failed: {e}"));
        assert!(
            !bad_verdict.matches && bad_verdict.actual == expected_stamp,
            "case '{name}': mutated digest must not verify"
        );

        executed_ok += 1;
    }

    assert_eq!(executed_ok, 26, "expected 26 positive vector cases");
    assert_eq!(executed_err, 4, "expected 4 error vector cases");

    // Also verify all non-error manifest vectors' manifest-level c1 stamps and per-file hashes.
    let manifests = doc
        .get("manifests")
        .and_then(JsonValue::as_array)
        .expect("vectors.json must contain `manifests` array");
    let mut verified_manifests = 0usize;
    for m in manifests {
        if m.get("error").is_some() {
            continue;
        }
        let name = m.get("name").and_then(JsonValue::as_str).unwrap_or("?");
        let manifest_text = m
            .get("manifest")
            .and_then(JsonValue::as_str)
            .expect("manifest text");
        let stamp_str = m.get("stamp").and_then(JsonValue::as_str).expect("stamp");
        let expected = Stamp::parse(stamp_str).expect("parse manifest stamp");
        let verdict = verify(manifest_text.as_bytes(), &expected)
            .unwrap_or_else(|e| panic!("manifest '{name}' verify failed: {e}"));
        assert!(
            verdict.matches,
            "manifest '{name}': expected {expected}, got {}",
            verdict.actual
        );
        verified_manifests += 1;
    }
    assert_eq!(verified_manifests, 7, "expected 7 valid manifest vectors");
}
