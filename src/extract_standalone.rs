//! Standalone test-runner output parsers, diff suppression scan, and baseline risk tiering.

use std::borrow::Cow;
use std::fmt;
use std::path::Path;

use crate::schema::{EpisodeSignals, FailureClass, FailureSignature, PraxisError, RiskTier};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TestRunner {
    Cargo,
    Pytest,
    Unittest,
    Jest,
    Vitest,
    GoTest,
    Tap,
    #[default]
    Unknown,
}

impl TestRunner {
    pub fn as_str(self) -> &'static str {
        [
            "cargo", "pytest", "unittest", "jest", "vitest", "go_test", "tap", "unknown",
        ][self as usize]
    }
    pub fn to_json(self) -> JsonValue {
        JsonValue::Str(self.as_str().into())
    }
}

impl fmt::Display for TestRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TestRunSummary {
    pub runner: TestRunner,
    pub executed: u32,
    pub passed: u32,
    pub failed: u32,
    pub skipped: u32,
    pub denominator_honest: bool,
    pub error_keys: Vec<String>,
}

impl TestRunSummary {
    pub fn to_json(&self) -> JsonValue {
        let i = |n: u32| JsonValue::Int(i64::from(n));
        let ks = JsonValue::Array(
            self.error_keys
                .iter()
                .cloned()
                .map(JsonValue::Str)
                .collect(),
        );
        let h = JsonValue::Bool(self.denominator_honest);
        JsonValue::object(vec![
            ("runner", self.runner.to_json()),
            ("executed", i(self.executed)),
            ("passed", i(self.passed)),
            ("failed", i(self.failed)),
            ("skipped", i(self.skipped)),
            ("denominator_honest", h),
            ("error_keys", ks),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppressionHit {
    pub file: String,
    pub line: usize,
    pub token: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StandaloneExtraction {
    pub signals: EpisodeSignals,
    pub failure_signatures: Vec<FailureSignature>,
    pub risk_tier: RiskTier,
    pub languages: Vec<String>,
    pub summary: TestRunSummary,
}

const SUPPRESSIONS: &str = "#[allow( #[ignore] .skip( @pytest.mark.skip @ts-ignore eslint-disable //nolint gitleaks:allow --no-verify";
const SENSITIVE: &str = "auth authn authz oauth security crypto lock oslock lockfile constitution policy store keystore";
const LANG_MAP: &str = "rs:rust py:python pyi:python go:go rb:ruby ts:typescript tsx:typescript mts:typescript cts:typescript js:javascript jsx:javascript mjs:javascript cjs:javascript c:c h:c cc:cpp cpp:cpp cxx:cpp hpp:cpp java:java kt:kotlin kts:kotlin cs:csharp swift:swift zig:zig sh:shell bash:shell zsh:shell ps1:powershell sql:sql";
const GEN_ERR_PFX: &str = "TypeError: ReferenceError: ValueError: RuntimeError: KeyError: FATAL:";

fn strip_any<'a>(s: &'a str, ps: &[&str]) -> Option<&'a str> {
    ps.iter().find_map(|p| s.strip_prefix(p))
}

fn strip_ansi(raw: &str) -> Cow<'_, str> {
    if !raw.contains('\x1b') {
        return Cow::Borrowed(raw);
    }
    let (mut out, mut it) = (String::with_capacity(raw.len()), raw.chars().peekable());
    while let Some(c) = it.next() {
        match (c, it.peek()) {
            ('\x1b', Some(&'[')) => {
                let _ = (it.next(), it.by_ref().find(|n| ('@'..='~').contains(n)));
            }
            _ => out.push(c),
        }
    }
    Cow::Owned(out)
}

fn push_key(ks: &mut Vec<String>, raw: &str) {
    let (mut out, mut sep) = (String::new(), true);
    for ch in raw.trim().chars() {
        match ch {
            c if c.is_ascii_alphanumeric() => (out.push(c.to_ascii_lowercase()), sep = false).0,
            _ if !sep => (out.push('_'), sep = true).0,
            _ => {}
        }
        if out.len() >= 80 {
            break;
        }
    }
    let s = out.trim_end_matches('_');
    if !s.is_empty() {
        ks.push(s.into());
    }
}

fn counts(text: &str) -> (u32, u32, u32) {
    let (mut p, mut f, mut s, mut prev) = (0u32, 0u32, 0u32, None);
    for tok in text.split(|c: char| !c.is_ascii_alphanumeric()) {
        if let Ok(n) = tok.parse::<u32>() {
            prev = Some(n);
        } else if let Some(n) = prev.take() {
            match tok {
                "passed" => p = p.saturating_add(n),
                "failed" | "error" | "errors" => f = f.saturating_add(n),
                "ignored" | "skipped" | "pending" | "todo" | "xfailed" | "xpassed" => {
                    s = s.saturating_add(n)
                }
                _ => {}
            }
        }
    }
    (p, f, s)
}

/// Parse denominator-honest test execution counts and normalized `error_keys` from raw logs.
pub fn parse_test_output(raw: &str) -> TestRunSummary {
    let clean = strip_ansi(raw);
    let (mut csr, mut csl, mut cr, mut cfb) = (false, false, (0u32, 0, 0), (0u32, 0, 0));
    let (mut vit, mut jest, mut jsf, mut vl, mut jl) = (false, false, 0u32, None, None);
    let (mut pyh, mut pyr, mut utn, mut utv, mut utfs) =
        (false, None, None::<u32>, false, (0u32, 0));
    let (mut gov, mut gop, mut gpan, mut gv, mut gp) =
        (false, false, false, (0u32, 0, 0), (0u32, 0));
    let (mut th, mut tp, mut tb, mut tc) = (false, None::<u32>, false, (0u32, 0, 0));
    let mut ks = Vec::new();
    let mut pk = |s: &str| push_key(&mut ks, s);
    fn w1(s: &str) -> &str {
        s.split_whitespace().next().unwrap_or(s)
    }
    let tskip = |t: &str| {
        let d = t.split_once('#').map_or("", |x| x.1.trim());
        d.get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("skip") || p.eq_ignore_ascii_case("todo"))
    };
    for l in clean.lines() {
        let (t, gok) = (l.trim(), l.starts_with("ok  \t") || l.starts_with("ok\t"));
        match () {
            _ if t.starts_with("test result:") => {
                let d = counts(&t[12..]);
                (csr, cr) = (true, (cr.0 + d.0, cr.1 + d.1, cr.2 + d.2));
            }
            _ if t.starts_with("test ") && t.contains(" ... ") => {
                let (nm, st) = t[5..].rsplit_once(" ... ").unwrap();
                csl = true;
                match w1(st) {
                    "ok" => cfb.0 += 1,
                    "FAILED" => (cfb.1 += 1, pk(nm)).0,
                    "ignored" => cfb.2 += 1,
                    _ => {}
                }
            }
            _ if t.starts_with("thread '") && t.contains("' panicked at") => {
                let (nm, a) = t[8..].split_once("' panicked at").unwrap();
                pk(nm);
                pk(a.trim().trim_start_matches(':'));
            }
            _ if t.starts_with("Tests:") => (jest, jl) = (true, Some(&t[6..])),
            _ if t.starts_with("Tests  ") => {
                (vl, vit) = (Some(&t[7..]), vit || t.contains('|') || t.contains('('));
            }
            _ if t.starts_with("Test Suites:") => (jest, jsf) = (true, counts(&t[12..]).1),
            _ if t.starts_with("=== RUN") => gov = true,
            _ if t.starts_with("--- PASS:") => (gov, gv.0) = (true, gv.0 + 1),
            _ if t.starts_with("--- FAIL:") => (gov, gv.1, ()) = (true, gv.1 + 1, pk(w1(&t[9..]))),
            _ if t.starts_with("--- SKIP:") => (gov, gv.2) = (true, gv.2 + 1),
            _ if gok => {
                let real = !l.contains("[no tests to run]") && !l.contains("[no test files]");
                (gop, gp.0) = (true, gp.0 + u32::from(real));
            }
            _ if l.starts_with("FAIL\t") => (gop, gp.1, ()) = (true, gp.1 + 1, pk(w1(&l[5..]))),
            _ if l.starts_with("?   \t") && l.contains("[no test files]") => gop = true,
            _ if t.starts_with("panic:") => (gpan, ()) = (true, pk(&t[6..])),
            _ if t.starts_with("TAP version ") => th = true,
            _ if t.starts_with("1..") => {
                let n = w1(&t[3..]);
                if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
                    (th, tp) = (true, n.parse().ok());
                }
            }
            _ if t.starts_with("Bail out!") => {
                let r = t[9..].trim();
                (th, tb, ()) = (true, true, pk(if r.is_empty() { "bail_out" } else { r }));
            }
            _ if t == "not ok" || t.starts_with("not ok ") => {
                let d = t[6..]
                    .trim()
                    .trim_start_matches(|x: char| x.is_ascii_digit() || x == ' ' || x == '-');
                (th, ()) = (
                    true,
                    if tskip(t) {
                        tc.2 += 1
                    } else {
                        tc.1 += 1;
                        pk(if d.is_empty() { t } else { d })
                    },
                );
            }
            _ if (t == "ok" || t.starts_with("ok ")) && !gok => {
                if th || t[2..].trim().starts_with(|c: char| c.is_ascii_digit()) {
                    (th, ()) = (true, if tskip(t) { tc.2 += 1 } else { tc.0 += 1 });
                }
            }
            _ => {}
        }
        let v_f = t.starts_with("Test Files") && !t.starts_with("Test Files:");
        vit |= v_f || t.contains("RUN  v");
        if let Some(r) = strip_any(t, &["× ", "● ", "FAIL ", "E   ", "FAIL: ", "ERROR: "]) {
            pk(r);
        }
        let col = t.starts_with("collected ") && t.contains(" item");
        pyh |= t.contains("test session starts") || col || t.contains("no tests ran in ");
        if let Some(r) = strip_any(t, &["FAILED ", "ERROR "]).filter(|r| r.contains("::")) {
            (pyh, ()) = (true, pk(r.split(" - ").next().unwrap_or(r)));
        } else if let Some(r) = t.strip_prefix("Ran ") {
            let mut it = r.split_whitespace();
            if let (Some(n), Some(u)) = (it.next(), it.next()) {
                if u.starts_with("test") {
                    utn = n.parse::<u32>().ok().or(utn);
                }
            }
        } else if utn.is_some() && (t == "OK" || t.starts_with("OK (") || t.starts_with("FAILED")) {
            utv = true;
            let inn = t
                .split_once('(')
                .and_then(|x| x.1.rsplit_once(')'))
                .map_or("", |x| x.0);
            for (k, v) in inn.split(',').filter_map(|p| p.split_once('=')) {
                let n = v.trim().parse::<u32>().unwrap_or(0);
                match k.trim() {
                    "failures" | "errors" | "unexpected successes" => utfs.0 += n,
                    "skipped" | "expected failures" => utfs.1 += n,
                    _ => {}
                }
            }
        }
        let pc = t.trim_matches('=').trim();
        let kw = "passed failed skipped error"
            .split(' ')
            .any(|k| pc.contains(k));
        let p_ok = (kw || pc.contains("no tests ran")) && pc.contains(" in ") && pc.ends_with('s');
        if p_ok && (t.starts_with('=') || pyh) {
            (pyh, pyr) = (true, Some(counts(pc)));
        }
        if let Some(i) = t.find("panicked at ").or_else(|| t.find("AssertionError")) {
            pk(&t[i..]);
        } else if let Some(e) = t.strip_prefix("error[E").and_then(|r| r.split(']').next()) {
            pk(&format!("e{e}"));
        } else if GEN_ERR_PFX.split(' ').any(|p| t.starts_with(p)) {
            pk(t);
        }
    }
    use TestRunner::*;
    let cc = if csr { cr } else { cfb };
    let mut up = 0;
    if utv {
        up = utn.unwrap_or(0).saturating_sub(utfs.0 + utfs.1);
    }
    let mut gc = if gov && (gv.0 | gv.1 | gv.2) > 0 {
        gv
    } else {
        (gp.0, gp.1, gv.2)
    };
    gc.1 = gc.1.max(gp.1).max(u32::from(gpan));
    let jc = jl.map_or((0, jsf, 0), |s| {
        let c = counts(s);
        (c.0, c.1.max(jsf), c.2)
    });
    let tok = !tb && tp.map_or(true, |n| tc.0 + tc.1 + tc.2 >= n);
    let table = [
        (csr || csl, Cargo, cc, csr || (cc.0 | cc.1) > 0),
        (vit, Vitest, vl.map_or((0, 0, 0), counts), true),
        (jest, Jest, jc, jl.is_some()),
        (pyh, Pytest, pyr.unwrap_or((0, 0, 0)), true),
        (utn.is_some(), Unittest, (up, utfs.0, utfs.1), utv),
        (gov || gop, GoTest, gc, !gpan),
        (th, Tap, tc, tok),
    ];
    let def = (false, Unknown, (0, 0, 0), false);
    let (_, runner, (p, f, s), ok) = table.into_iter().find(|x| x.0).unwrap_or(def);
    ks.sort();
    ks.dedup();
    let ex = p.saturating_add(f);
    let mut out = TestRunSummary::default();
    (out.runner, out.executed, out.passed, out.failed) = (runner, ex, p, f);
    (out.skipped, out.denominator_honest, out.error_keys) = (s, ex > 0 && s == 0 && ok, ks);
    out
}

fn scan_diff(diff: &str) -> (Vec<SuppressionHit>, usize, usize, Vec<String>) {
    let (mut hits, mut files, mut file) = (Vec::new(), Vec::new(), String::new());
    let (mut ln, mut add, mut rem) = (1usize, 0usize, 0usize);
    for l in diff.lines().map(|x| x.trim_end_matches('\r')) {
        if let Some(p) = l.strip_prefix("+++ ").map(str::trim) {
            let np = p.strip_prefix("b/").unwrap_or(p);
            (file, ln) = (if p == "/dev/null" { "" } else { np }.into(), 1);
            if !file.is_empty() {
                files.push(file.clone());
            }
        } else if let Some((_, r)) = l.strip_prefix("@@ ").and_then(|s| s.split_once(" +")) {
            let d: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
            ln = d.parse().unwrap_or(ln);
        } else if let Some(a) = l.strip_prefix('+') {
            add += 1;
            let ig = a.contains("#[ignore =") || a.contains("#[ignore(");
            let ex = (!a.contains("#[ignore]") && ig).then_some("#[ignore]");
            for tok in SUPPRESSIONS.split(' ').filter(|t| a.contains(t)).chain(ex) {
                let (file, token, content) = (file.clone(), tok.into(), a.into());
                hits.push(SuppressionHit {
                    file,
                    line: ln,
                    token,
                    content,
                });
            }
            ln += 1;
        } else if !l.starts_with("--- ") {
            rem += usize::from(l.starts_with('-'));
            ln += usize::from(l.starts_with(' '));
        }
    }
    files.sort();
    files.dedup();
    (hits, add, rem, files)
}

/// Scan ONLY added lines (`+`, ignoring `+++` headers) of a unified diff for bypass suppressions.
pub fn scan_diff_suppressions(unified_diff: &str) -> Vec<SuppressionHit> {
    scan_diff(unified_diff).0
}

/// Deterministic baseline risk tier (`R0`/`R1`/`R2`) from path sensitivity, fan-out, and diff size.
pub fn compute_baseline_risk_tier(touched: &[String], added: usize, removed: usize) -> RiskTier {
    let is_sens = |p: &String| {
        let n = p.replace('\\', "/").to_ascii_lowercase();
        let seg = n
            .split(['/', '.', '_', '-'])
            .any(|s| SENSITIVE.split(' ').any(|k| k == s));
        n.contains(".github/workflows") || seg
    };
    let tot = added.saturating_add(removed);
    if touched.iter().any(is_sens) || touched.len() >= 10 || tot >= 400 {
        RiskTier::R2
    } else if touched.len() >= 4 || tot >= 80 {
        RiskTier::R1
    } else {
        RiskTier::R0
    }
}

/// Detect sorted, deduplicated language slugs from touched file paths.
pub fn detect_languages(touched_files: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for p in touched_files {
        if let Some(e) = Path::new(p).extension().and_then(|x| x.to_str()) {
            let el = e.to_ascii_lowercase();
            let hit = LANG_MAP
                .split(' ')
                .find_map(|x| x.split_once(':').filter(|y| y.0 == el));
            if let Some((_, l)) = hit {
                out.push(l.into());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Parse a generic JSON attestation (`EpisodeSignals` or `{"signals": ...}`), failing closed on honesty.
pub fn parse_attestation_json(raw: &str) -> Result<EpisodeSignals, PraxisError> {
    let val = JsonValue::parse(raw)?;
    let tgt = val.get("signals").unwrap_or(&val);
    let mut s = EpisodeSignals::from_json(tgt)?;
    if tgt.get("tests_executed").is_none() && (s.tests_passed | s.tests_failed) > 0 {
        s.tests_executed = s.tests_passed.saturating_add(s.tests_failed);
    }
    let hon = s.tests_executed > 0 && s.tests_skipped == 0;
    let dh = tgt.get("denominator_honest");
    s.denominator_honest = dh.is_none_or(|_| s.denominator_honest) && hon;
    if s.mutation_kill_rate.is_none() && (s.mutation_killed | s.mutation_survived) > 0 {
        let den = f64::from(s.mutation_killed.saturating_add(s.mutation_survived));
        s.mutation_kill_rate = Some(f64::from(s.mutation_killed) / den);
    }
    if s.prefill_to_decode.is_none() && s.tokens_in > 0 && s.tokens_out > 0 {
        s.prefill_to_decode = Some(s.tokens_in as f64 / s.tokens_out as f64);
    }
    Ok(s)
}

/// Extract signals, failure signatures, risk tier, and languages from a test log and optional diff.
pub fn extract_from_log(raw: &str, diff: Option<&str>, touched: &[String]) -> StandaloneExtraction {
    let summary = parse_test_output(raw);
    let (hits, add, rem, dfiles) = diff.map_or_else(Default::default, scan_diff);
    let sup = hits.len() as u32;
    let mut files = touched;
    if files.is_empty() {
        files = &dfiles;
    }
    let risk_tier = compute_baseline_risk_tier(files, add, rem);
    let languages = detect_languages(files);
    let mut signals = EpisodeSignals::default();
    let pass = summary.denominator_honest && summary.failed == 0 && sup == 0;
    (signals.gen1_pass, signals.denominator_honest) = (pass, summary.denominator_honest);
    (signals.attempts, signals.suppressions_added) = (1, sup);
    (signals.tests_executed, signals.tests_passed) = (summary.executed, summary.passed);
    (signals.tests_failed, signals.tests_skipped) = (summary.failed, summary.skipped);
    let glob = files.first().cloned().unwrap_or_else(|| "*".into());
    let mut failure_signatures = Vec::new();
    for ek in &summary.error_keys {
        let h = sha256_hex(format!("deterministic_regression|{ek}|{glob}").as_bytes());
        let mut fs = FailureSignature::default();
        (fs.sig_hash, fs.failure_class) =
            (format!("sha256:{h}"), FailureClass::DeterministicRegression);
        (fs.error_key, fs.file_glob) = (ek.clone(), glob.clone());
        failure_signatures.push(fs);
    }
    StandaloneExtraction {
        signals,
        failure_signatures,
        risk_tier,
        languages,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! t {
        (eq $a:expr => $b:expr) => {
            assert_eq!($a, $b);
        };
        ($raw:expr => $r:ident $ex:expr, $pa:expr, $fa:expr, $hon:expr) => {{
            let s = parse_test_output($raw);
            let got = (
                s.runner,
                s.executed,
                s.passed,
                s.failed,
                s.denominator_honest,
            );
            assert_eq!(got, (TestRunner::$r, $ex, $pa, $fa, $hon));
            s
        }};
    }

    #[test]
    fn standalone_extraction_full_matrix() {
        let c = "\x1b[32mtest a::one ... ok\x1b[0m\ntest b::two ... FAILED\ntest result: FAILED. 1 passed; 1 failed; 0 ignored;\ntest result: ok. 2 passed; 0 failed; 0 ignored;";
        let s = t!(c => Cargo 4, 3, 1, true);
        assert!(s.error_keys.contains(&"b_two".into()));
        t!(eq s.to_json().get("runner") => Some(&JsonValue::Str("cargo".into())));
        t!("test result: ok. 5 passed; 0 failed; 1 ignored;" => Cargo 5, 5, 0, false);
        t!("test result: ok. 0 passed; 0 failed; 0 ignored;" => Cargo 0, 0, 0, false);
        t!("=== test session starts ===\nFAILED test_vitest.py::test_jwt\n=== 1 failed, 4 passed in 0.3s ===" => Pytest 5, 4, 1, true);
        t!("=== 2 passed, 1 skipped in 0.1s ===" => Pytest 2, 2, 0, false);
        t!("FAIL: test_login (a.T)\nRan 6 tests in 0.01s\nFAILED (failures=1, errors=1)" => Unittest 6, 4, 2, true);
        t!("Ran 3 tests in 0.01s\nOK (skipped=1)" => Unittest 2, 2, 0, false);
        t!("FAIL a.test.ts\n  ● Auth\nTest Suites: 1 failed\nTests: 1 failed, 5 passed, 6 total" => Jest 6, 5, 1, true);
        t!("Test Suites: 1 failed, 1 passed\nTests: 5 passed, 5 total" => Jest 6, 5, 1, true);
        t!("Test Suites: 1 passed\nTests: 1 skipped, 2 passed" => Jest 2, 2, 0, false);
        t!(" × a.test.ts\n Test Files  1 failed | 1 passed (2)\n      Tests  1 failed | 3 passed (4)" => Vitest 4, 3, 1, true);
        t!("Test Files  1 passed (1)\nTests  1 skipped | 2 passed" => Vitest 2, 2, 0, false);
        t!("=== RUN TestA\n--- PASS: TestA (0s)\n--- FAIL: TestB (0s)\nFAIL\tex/m\t0s" => GoTest 2, 1, 1, true);
        t!("=== RUN TestA\n--- PASS: TestA (0s)\nFAIL\tpkg/b [build failed]" => GoTest 2, 1, 1, true);
        t!("ok  \tex/m\t0s [no tests to run]" => GoTest 0, 0, 0, false);
        t!("TAP version 13\n1..2\nok 1 - a # 日本語\nnot ok 2 - b" => Tap 2, 1, 1, true);
        t!("TAP version 13\n1..2\nok 1 - a\nok 2 - b # SKIP" => Tap 1, 1, 0, false);
        t!("TAP version 13\n1..3\nok 1 - only one" => Tap 1, 1, 0, false);
        t!("random output" => Unknown 0, 0, 0, false);
        let diff = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,3 +10,5 @@\n-#[allow(x)]\n #[ignore]\n+#[allow(y)]\n+it.skip('a'); // eslint-disable\n+//nolint";
        let h = scan_diff_suppressions(diff);
        t!(eq (h.len(), h[0].file.as_str(), h[0].line, h[0].token.as_str()) => (4, "src/lib.rs", 11, "#[allow("));
        let sv = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        let rt = |xs: &[&str], a, r| compute_baseline_risk_tier(&sv(xs), a, r);
        t!(eq (rt(&["src/m.rs"], 10, 5), rt(&["a.rs", "b.rs", "c.rs", "d.rs"], 5, 5)) => (RiskTier::R0, RiskTier::R1));
        t!(eq (rt(&["src/oslock.rs"], 1, 0), rt(&[".github/workflows/c.yml"], 1, 0)) => (RiskTier::R2, RiskTier::R2));
        t!(eq detect_languages(&sv(&["a.rs", "b.py", "c.tsx", "d.rs"])) => ["python", "rust", "typescript"]);
        let b_s = r#"{"signals":{"tests_executed":0,"denominator_honest":true}}"#;
        let o_s = r#"{"gen1_pass":true,"tests_passed":8,"tokens_in":1000,"tokens_out":100}"#;
        let b = parse_attestation_json(b_s).unwrap();
        let o = parse_attestation_json(o_s).unwrap();
        t!(eq (b.denominator_honest, o.denominator_honest, o.tests_executed, o.prefill_to_decode) => (false, true, 8, Some(10.0)));
        let log = "test result: ok. 4 passed; 0 failed; 0 ignored;";
        let d = "--- a/src/store.rs\n+++ b/src/store.rs\n@@ -1,1 +1,2 @@\n+// gitleaks:allow";
        let ex = extract_from_log(log, Some(d), &[]);
        t!(eq (ex.risk_tier, ex.signals.suppressions_added, ex.signals.gen1_pass, ex.languages) => (RiskTier::R2, 1, false, vec!["rust".to_string()]));
    }
}
