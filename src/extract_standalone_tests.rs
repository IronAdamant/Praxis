use super::*;

fn check_parse(
    raw: &str,
    runner: TestRunner,
    ex: u32,
    pa: u32,
    fa: u32,
    hon: bool,
) -> TestRunSummary {
    let s = parse_test_output(raw);
    let got = (
        s.runner,
        s.executed,
        s.passed,
        s.failed,
        s.denominator_honest,
    );
    assert_eq!(got, (runner, ex, pa, fa, hon));
    s
}

#[test]
fn standalone_extraction_full_matrix() {
    use TestRunner::*;

    let cargo_log = concat!(
        "\x1b[32mtest a::one ... ok\x1b[0m\n",
        "test b::two ... FAILED\n",
        "test result: FAILED. 1 passed; 1 failed; 0 ignored;\n",
        "test result: ok. 2 passed; 0 failed; 0 ignored;",
    );
    let s = check_parse(cargo_log, Cargo, 4, 3, 1, true);
    assert!(s.error_keys.contains(&"b_two".into()));
    assert_eq!(
        s.to_json().get("runner"),
        Some(&JsonValue::Str("cargo".into()))
    );

    check_parse(
        "test result: ok. 5 passed; 0 failed; 1 ignored;",
        Cargo,
        5,
        5,
        0,
        false,
    );
    check_parse(
        "test result: ok. 0 passed; 0 failed; 0 ignored;",
        Cargo,
        0,
        0,
        0,
        false,
    );

    let pytest_log = concat!(
        "=== test session starts ===\n",
        "FAILED test_vitest.py::test_jwt\n",
        "=== 1 failed, 4 passed in 0.3s ===",
    );
    check_parse(pytest_log, Pytest, 5, 4, 1, true);
    check_parse(
        "=== 2 passed, 1 skipped in 0.1s ===",
        Pytest,
        2,
        2,
        0,
        false,
    );

    let unit_log = concat!(
        "FAIL: test_login (a.T)\n",
        "Ran 6 tests in 0.01s\n",
        "FAILED (failures=1, errors=1)",
    );
    check_parse(unit_log, Unittest, 6, 4, 2, true);
    check_parse(
        "Ran 3 tests in 0.01s\nOK (skipped=1)",
        Unittest,
        2,
        2,
        0,
        false,
    );

    let jest_log = concat!(
        "FAIL a.test.ts\n  ● Auth\n",
        "Test Suites: 1 failed\n",
        "Tests: 1 failed, 5 passed, 6 total",
    );
    check_parse(jest_log, Jest, 6, 5, 1, true);
    let jest_suite_fail = "Test Suites: 1 failed, 1 passed\nTests: 5 passed, 5 total";
    check_parse(jest_suite_fail, Jest, 6, 5, 1, true);
    let jest_skip = "Test Suites: 1 passed\nTests: 1 skipped, 2 passed";
    check_parse(jest_skip, Jest, 2, 2, 0, false);

    let vitest_log = concat!(
        " × a.test.ts\n",
        " Test Files  1 failed | 1 passed (2)\n",
        "      Tests  1 failed | 3 passed (4)",
    );
    check_parse(vitest_log, Vitest, 4, 3, 1, true);
    let vitest_skip = "Test Files  1 passed (1)\nTests  1 skipped | 2 passed";
    check_parse(vitest_skip, Vitest, 2, 2, 0, false);

    let go_fail = "=== RUN TestA\n--- PASS: TestA (0s)\n--- FAIL: TestB (0s)\nFAIL\tex/m\t0s";
    check_parse(go_fail, GoTest, 2, 1, 1, true);
    let go_bld = "=== RUN TestA\n--- PASS: TestA (0s)\nFAIL\tpkg/b [build failed]";
    check_parse(go_bld, GoTest, 2, 1, 1, true);
    check_parse("ok  \tex/m\t0s [no tests to run]", GoTest, 0, 0, 0, false);

    check_parse(
        "TAP version 13\n1..2\nok 1 - a # 日本語\nnot ok 2 - b",
        Tap,
        2,
        1,
        1,
        true,
    );
    check_parse(
        "TAP version 13\n1..2\nok 1 - a\nok 2 - b # SKIP",
        Tap,
        1,
        1,
        0,
        false,
    );
    check_parse("TAP version 13\n1..3\nok 1 - only one", Tap, 1, 1, 0, false);
    check_parse("random output", Unknown, 0, 0, 0, false);

    let diff = concat!(
        "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,3 +10,5 @@\n",
        "-#[allow(x)]\n #[ignore]\n+#[allow(y)]\n",
        "+it.skip('a'); // eslint-disable\n+//nolint",
    );
    let h = scan_diff_suppressions(diff);
    assert_eq!(
        (h.len(), h[0].file.as_str(), h[0].line, h[0].token.as_str()),
        (4, "src/lib.rs", 11, "#[allow(")
    );

    let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    assert_eq!(
        compute_baseline_risk_tier(&sv(&["src/m.rs"]), 10, 5),
        RiskTier::R0
    );
    assert_eq!(
        compute_baseline_risk_tier(&sv(&["a.rs", "b.rs", "c.rs", "d.rs"]), 5, 5),
        RiskTier::R1
    );
    assert_eq!(
        compute_baseline_risk_tier(&sv(&["src/oslock.rs"]), 1, 0),
        RiskTier::R2
    );
    assert_eq!(
        compute_baseline_risk_tier(&sv(&[".github/workflows/c.yml"]), 1, 0),
        RiskTier::R2
    );
    assert_eq!(
        detect_languages(&sv(&["a.rs", "b.py", "c.tsx", "d.rs"])),
        ["python", "rust", "typescript"]
    );

    let b = parse_attestation_json(r#"{"signals":{"tests_executed":0,"denominator_honest":true}}"#)
        .unwrap();
    let o = parse_attestation_json(
        r#"{"gen1_pass":true,"tests_passed":8,"tokens_in":1000,"tokens_out":100}"#,
    )
    .unwrap();
    assert!(!b.denominator_honest);
    assert!(o.denominator_honest);
    assert_eq!(o.tests_executed, 8);
    assert_eq!(o.prefill_to_decode, Some(10.0));

    let log = "test result: ok. 4 passed; 0 failed; 0 ignored;";
    let d = "--- a/src/store.rs\n+++ b/src/store.rs\n@@ -1,1 +1,2 @@\n+// gitleaks:allow";
    let ex = extract_from_log(log, Some(d), &[]);
    assert_eq!(ex.risk_tier, RiskTier::R2);
    assert_eq!(ex.signals.suppressions_added, 1);
    assert!(!ex.signals.gen1_pass);
    assert_eq!(ex.languages, vec!["rust".to_string()]);
}
