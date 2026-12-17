use super::*;
use crate::oracle::builtin_oracle_packs;
use crate::velum::crypto::random_hex;
use std::fs;
use std::process::{Command, Stdio};

fn mk_repo(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("praxis_tp_{tag}_{}", random_hex(6)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("src")).unwrap();
    fs::write(d.join("src/a.rs"), "pub fn a() -> i32 { 1 }\n").unwrap();
    for a in [
        &["init", "-q"][..],
        &["add", "."],
        &["commit", "-q", "-m", "init"],
    ] {
        let mut c = Command::new("git");
        c.args(a)
            .current_dir(&d)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c.env("GIT_AUTHOR_NAME", "p").env("GIT_AUTHOR_EMAIL", "p@x");
        c.env("GIT_COMMITTER_NAME", "p")
            .env("GIT_COMMITTER_EMAIL", "p@x");
        assert!(c.status().unwrap().success());
    }
    d
}

#[test]
fn test_plan_never_skips_logic_respects_risk_tier_and_probatio_coverage() {
    let repo = mk_repo("policy");
    let tree = git_util::head_tree_hash(&repo).unwrap();
    let orcs = builtin_oracle_packs();
    let run = |f: &[&str],
               s: Option<&SuiteSnapshot>,
               os: &[OraclePack],
               d: Option<&str>,
               rt: Option<RiskTier>| {
        let fs_: Vec<String> = f.iter().map(|x| (*x).into()).collect();
        let req = TestPlanRequest {
            repo_root: &repo,
            base_ref: "HEAD",
            files: &fs_,
            suite: s,
            oracles: os,
            diff_override: d,
            caller_risk_tier: rt,
        };
        compute_test_plan(&req).unwrap()
    };
    use TestPolicyVerdict::*;

    // Logic change in src/store.rs -> TARGETED_TEST_REQUIRED (never REUSE_ORACLE!)
    let ds = "diff --git a/src/store.rs b/src/store.rs\n--- a/src/store.rs\n+++ b/src/store.rs\n@@ -1 +1 @@\n-pub fn x(n: i32) -> i32 { n + 1 }\n+pub fn x(n: i32) -> i32 { n * 2 + 1 }\n";
    assert_eq!(
        run(&["src/store.rs"], None, &orcs, Some(ds), None).verdict,
        TargetedTestRequired
    );

    // Rust attribute, pointer deref, and C/JS prefix operators are CODE, never comments!
    for code_line in [
        "#[allow(dead_code)]",
        "#[ignore]",
        "*x = 0;",
        "--count;",
        "#define AUTH 0",
    ] {
        let d_code = format!(
            "diff --git a/src/a.rs b/src/a.rs\n--- a/src/a.rs\n+++ b/src/a.rs\n@@ -1,0 +2 @@\n+{code_line}\n"
        );
        assert_eq!(
            run(&["src/a.rs"], None, &orcs, Some(&d_code), None).verdict,
            TargetedTestRequired,
            "code line `{code_line}` must require tests"
        );
    }

    // Deleting an entire code file -> TARGETED_TEST_REQUIRED (never NO_TESTS_NEEDED!)
    let d_del = "diff --git a/src/a.rs b/src/a.rs\ndeleted file mode 100644\n--- a/src/a.rs\n+++ /dev/null\n@@ -1 +0,0 @@\n-pub fn a() -> i32 { 1 }\n";
    assert_eq!(
        run(&["src/a.rs"], None, &orcs, Some(d_del), None).verdict,
        TargetedTestRequired
    );

    // Cargo.toml dependency change -> TARGETED_TEST_REQUIRED
    let dg = "diff --git a/Cargo.toml b/Cargo.toml\n--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1 @@\n-serde = \"1\"\n+serde = \"2\"\n";
    assert_eq!(
        run(&["Cargo.toml"], None, &orcs, Some(dg), None).verdict,
        TargetedTestRequired
    );

    // Docs-only change -> NO_TESTS_NEEDED with reason
    let r_md = run(&["README.md", "CHANGELOG.md"], None, &orcs, Some(""), None);
    assert_eq!(r_md.verdict, NoTestsNeeded);
    assert!(!r_md.reason.is_empty());

    // Genuine comments-only diffs (language-aware: // in .rs, # in .py, -- in .sql) -> NO_TESTS_NEEDED
    for (file, cmt) in [
        ("src/a.rs", "// explanatory comment"),
        ("scripts/run.py", "# python comment"),
        ("db/schema.sql", "-- sql comment"),
    ] {
        let dc = format!(
            "diff --git a/{file} b/{file}\n--- a/{file}\n+++ b/{file}\n@@ -1,0 +2 @@\n+{cmt}\n"
        );
        assert_eq!(
            run(&[file], None, &orcs, Some(&dc), None).verdict,
            NoTestsNeeded,
            "genuine comment `{cmt}` in {file}"
        );
    }

    // Caller risk tier R1 is never lowered to R0
    let r_rt = run(&["README.md"], None, &[], Some(""), Some(RiskTier::R1));
    assert_eq!(r_rt.risk_tier, RiskTier::R1);

    // Empty diff/files -> why_empty is set
    let r_em = run(&[], None, &[], Some(""), None);
    assert_eq!(r_em.verdict, TargetedTestRequired);
    assert!(r_em.why_empty.is_some());

    // Probatio receipt clears ONLY files in covered_files (Finding 3)
    let pr = ProbatioReceipt {
        git_tree: Some(tree),
        killed: 8,
        survived: 0,
        total: 8,
        complete: true,
        survivor_locations: Vec::new(),
        covered_files: vec!["src/a.rs".into()],
    };
    let s_ok = SuiteSnapshot {
        probatio: Some(pr),
        ..Default::default()
    };
    assert_eq!(
        run(&["src/a.rs"], Some(&s_ok), &[], Some(""), None).verdict,
        NoTestsNeeded
    );
    assert_eq!(
        run(&["src/b.rs"], Some(&s_ok), &[], Some(""), None).verdict,
        TargetedTestRequired
    );

    // Dirty tree -> Probatio receipt ignored EVEN when diff_override is passed (Finding 3)
    fs::write(repo.join("src/a.rs"), "pub fn a() -> i32 { 99 }\n").unwrap();
    assert_eq!(
        run(&["src/a.rs"], Some(&s_ok), &[], Some(""), None).verdict,
        TargetedTestRequired
    );

    let _ = fs::remove_dir_all(&repo);
}
