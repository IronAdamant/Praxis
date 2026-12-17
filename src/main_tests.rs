use super::*;
use std::fs;
use std::process::Command as P;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn rj(ctx: &EnvCtx, cmd: &str) -> (i32, JsonValue) {
    let a: Vec<String> = cmd.split_whitespace().map(Into::into).collect();
    let (c, out, _) = run_cli(&a, Some(ctx));
    (c, JsonValue::parse(out.trim()).expect(cmd))
}

#[test]
fn cli_end_to_end_readonly_lifecycle_and_constitution() {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("praxis_cli_{}_{n}", std::process::id()));
    let (repo, glob) = (base.join("repo"), base.join("global"));
    fs::create_dir_all(&repo).unwrap();
    let ctx = EnvCtx::for_test(repo.clone(), repo.join(".praxis"), Some(glob.clone()));
    let r = |s: &str| rj(&ctx, s);
    let w = |nm: &str, b: &str| {
        let p = base.join(nm);
        fs::write(&p, b).unwrap();
        p.display().to_string()
    };

    let vo = run_cli(&["--version".into()], Some(&ctx)).1;
    let ho = run_cli(&["--help".into()], Some(&ctx)).1;
    assert!(vo.starts_with("praxis ") && ho.contains("USAGE:") && r("bogus").0 == 2);

    let ro_cmds = [
        "ready",
        "doctor",
        "select --files src/store.rs",
        "test-plan --files src/store.rs",
        "oracle list",
        "inspect",
        "stats",
        "tombstone list",
        "tombstone check --summary bad",
        "hook --host claude",
        "distill --dry-run",
        "evaluate --dry-run",
    ];
    for c in ro_cmds {
        let ok = r(c).0 == 0 && !ctx.project_dir.exists() && !glob.exists();
        assert!(ok, "{c}");
    }

    let hm = run_cli(&["ready".into(), "--human".into()], Some(&ctx)).1;
    assert!(hm.contains("missing") && r("init").0 == 0 && r("init --global").0 == 0);

    let lt = "test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
    let lp = w("t.log", lt);
    let c1_cmd = format!("ingest --from-log {lp} --files src/a.rs --model-id m1");
    let (c1, v1) = r(&c1_cmd);
    let (c2, v2) =
        r("ingest --terminated-abnormally --episode-token ep_abn --injected-lessons lsn_x");
    let he = v2
        .get("episode")
        .unwrap()
        .get("signals")
        .unwrap()
        .get("halt_escalate");
    assert!(c1 == 0 && v1.get("ok") == Some(&Bool(true)) && c2 == 0 && he == Some(&Bool(true)));

    let d_body = r#"{
        "id": "lsn_1",
        "kind": "anti_pattern",
        "summary": "Avoid skip",
        "body": "No skip.",
        "match": { "error_keys": ["e_skip"], "path_globs": ["src/*.rs"] }
    }"#;
    let dp = w("d.json", d_body);
    let d0 = r(&format!("distill --submit-file {dp} --dry-run")).1;
    let d1 = r(&format!("distill --submit-file {dp}")).1;
    assert_eq!(d0.get("persisted"), Some(&Bool(false)));
    assert_eq!(d1.get("persisted"), Some(&Bool(true)));
    assert_eq!(r("evaluate --cohort-size 4 --rationale causal").0, 0);

    let cp = r("inspect --state canary").1;
    let ca = cp.get("canary_progress").and_then(JsonValue::as_array);
    assert!(ca.map(<[_]>::len) == Some(1) && r("stats").1.get("episodes") == Some(&Int(2)));

    let s_body = r#"{
        "id": "ep_sup",
        "model_id": "m1",
        "touched_files": ["src/a.rs"],
        "injected_lessons": [{"id": "lsn_1", "version": 1, "state_at_inject": "canary"}],
        "signals": { "suppressions_added": 1 }
    }"#;
    let sp = w("s.json", s_body);
    let (cs, vs) = r(&format!("ingest --episode-file {sp} --shadow"));
    let (cr, vr) = r(&format!("ingest --episode-file {sp}"));
    assert!(cs == 0 && vs.get("reverts_triggered") == Some(&Bool(true)));
    assert!(cr == 1 && vr.get("reverts_triggered") == Some(&Bool(true)));

    let d2_body = r#"{
        "kind": "heuristic",
        "summary": "Check X",
        "body": "Check.",
        "match": { "error_keys": ["e_x"] }
    }"#;
    let d2 = w("d2.json", d2_body);
    let (rc2, v2d) = r(&format!("distill --submit-file {d2}"));
    let recs = v2d.get("records").and_then(JsonValue::as_array).unwrap();
    let gid = recs[0]
        .get("data")
        .unwrap()
        .get("id")
        .unwrap()
        .as_str()
        .unwrap();
    let rv = r(&format!("revert --id {gid} --reason no")).0;
    assert!(rc2 == 0 && gid.starts_with("lsn_") && rv == 0);

    let ta = "tombstone add --kind anti_pattern --error-keys e_bad --summary Never_X --reason no";
    let tc = "tombstone check --kind anti_pattern --error-keys E_BAD --summary never_x";
    assert!(r(ta).0 == 0 && r(tc).0 == 1);

    let o_body = r#"{
        "id": "orc_c1",
        "kind": "probatio_fault_pack",
        "summary": "Custom",
        "spec": { "probe_type": "probatio_fault_pack", "faults": [{"id": "f1", "kind": "k1"}] }
    }"#;
    let op = w("o.json", o_body);
    let tok = format!("ghp_{}", "A1b2".repeat(9));
    let bs = format!(r#"{{"id":"orc_sec","summary":"leak {tok}","spec":{{}}}}"#);
    let bo = w("ob.json", &bs);
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"t\"\nversion = \"0.1.0\"\n[dependencies]\n",
    )
    .unwrap();
    fs::write(
        repo.join("Cargo.lock"),
        "version = 3\n[[package]]\nname = \"t\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    let o1 = r("oracle export --id orc_cargo_zero_deps_00000002").0;
    let o2 = r("oracle run --id orc_cargo_zero_deps_00000002 --record").0;
    let o3 = r(&format!("oracle add --file {op}")).0;
    let o4 = r("oracle run --id orc_c1").0;
    let (osc, osv) = r(&format!("oracle add --file {bo}"));
    assert!(o1 == 0 && o2 == 0 && o3 == 0 && o4 == 0 && osc == 1);
    assert_eq!(osv.get("error_code"), Some(&Str("SECRET_REJECTED".into())));

    let bundle_line = concat!(
        r#"{"id":"ep_r1","seq":1,"signals":"#,
        r#"{"gen1_pass":true,"denominator_honest":true,"redundant_tests_avoided":3}}"#,
        "\n"
    );
    let bp = w("b.jsonl", bundle_line);
    let rep = r(&format!("replay --bundle {bp}")).1;
    let sav = rep.get("kpis").unwrap().get("redundant_tests_avoided");
    let (c_ok, c_bad) = if cfg!(windows) {
        ("run -- cmd /C exit 0", "run -- cmd /C exit 1")
    } else {
        ("run -- sh -c true", "run -- sh -c false")
    };
    assert_eq!(sav, Some(&Int(3)));
    assert_eq!(r(c_ok).0, 0);
    assert_eq!(r(c_bad).0, 1);
    assert_eq!(r("promote --id lsn_1 --target relatum").0, 1);

    let has_ssh = praxis::velum::os_tools::probe_binary("ssh-keygen")
        == praxis::velum::os_tools::ToolLedgerState::Pass;
    if has_ssh {
        let ps = |nm: &str| base.join(nm).display().to_string();
        let (ks, kr) = (ps("k"), ps("kr"));
        let rk = |a: &[&str]| assert!(P::new("ssh-keygen").args(a).status().unwrap().success());
        for (kf, id) in [(&ks, "p@t"), (&kr, "r@t")] {
            rk(&["-q", "-t", "ed25519", "-N", "", "-f", kf, "-C", id]);
        }
        fs::create_dir_all(repo.join(".agent")).unwrap();
        let pk = fs::read_to_string(base.join("k.pub")).unwrap();
        let rk_pub = fs::read_to_string(base.join("kr.pub")).unwrap();
        fs::write(repo.join(".agent/allowed_signers"), format!("p@t {pk}")).unwrap();
        let r_sig = w("rogue_signers", &format!("r@t {rk_pub}"));
        let nt = w("t.toml", "[budget]\nmax_brief_bytes = 2000\n");
        let wk = w("w.toml", "[gates]\nrequire_zero_suppressions = false\n");
        let rg = w("r.toml", "[budget]\nmax_brief_bytes = 1500\n");
        for f in [&nt, &wk] {
            rk(&["-Y", "sign", "-f", &ks, "-n", "praxis", f]);
        }
        rk(&["-Y", "sign", "-f", &kr, "-n", "praxis", &rg]);
        let ce = |p: &str| r(&format!("constitution-edit --file {p} --sig {p}.sig")).0;
        assert!(ce(&wk) == 1 && ce(&nt) == 0 && r("doctor").0 == 0);
        let cp_f = ctx.project_dir.join("constitution.toml");
        let before = fs::read_to_string(&cp_f).unwrap();
        let cmd = format!("constitution-edit --file {rg} --sig {rg}.sig --allowed-signers {r_sig}");
        let r_ok = r(&cmd).0 == 1 && fs::read_to_string(&cp_f).unwrap() == before;
        assert!(r_ok && r("doctor").0 == 0);
        fs::write(&cp_f, "# tampered\n").unwrap();
        assert_eq!((r("doctor").0, r("ready").0), (1, 1));
    }

    let _ = fs::remove_dir_all(&base);
}
