use super::*;
use crate::velum::crypto::random_hex;
use std::process::Command;

fn mk_repo(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("praxis_orc_{tag}_{}", random_hex(6)));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("src")).unwrap();
    let m = "[package]\nname = \"d\"\nversion = \"0.1.0\"\n[dependencies]\n";
    let lk = "version = 3\n[[package]]\nname = \"d\"\nversion = \"0.1.0\"\n";
    fs::write(d.join("Cargo.toml"), m).unwrap();
    fs::write(d.join("Cargo.lock"), lk).unwrap();
    fs::write(d.join("src/lib.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    let git = |a: &str| {
        let mut cm = Command::new("git");
        cm.args(a.split(' ')).current_dir(&d);
        assert!(cm.output().unwrap().status.success());
    };
    git("init -q");
    git("add .");
    git("-c maintenance.auto=0 -c gc.auto=0 -c user.name=p -c user.email=p@x commit -q -m i");
    d
}

fn custom_pack(id: &str, kind: OracleKind, spec: &str) -> OraclePack {
    let mut p = OraclePack {
        id: id.into(),
        kind,
        summary: format!("custom {id}"),
        spec: JsonValue::parse(spec).unwrap(),
        ..Default::default()
    };
    p.stamp = p.compute_stamp();
    p
}

#[test]
fn real_builtins_defects_symlinks_timeout_and_quarantine() {
    let (packs, repo, clean) = (builtin_oracle_packs(), mk_repo("two"), mk_repo("cln"));
    assert_eq!(packs.len(), 2);
    for p in &packs {
        let r = run_oracle(p, &repo, true);
        assert!(p.state == OracleState::Active && p.stamp == p.compute_stamp() && r.passed);
        assert!(!r.quarantined && r.to_json().get("passed") == Some(&JsonValue::Bool(true)));
    }

    let mut q = packs[0].clone();
    q.state = OracleState::QuarantinedOracle;
    let (fs_, ls_) = (vec!["Cargo.toml".into()], vec!["rust".into()]);
    assert_eq!(
        match_active_oracles(&[q, packs[0].clone()], &fs_, &ls_, RiskTier::R1).len(),
        1
    );
    assert_eq!(
        js(&export_oracle_template(&packs[0]), "format"),
        Some("praxis_oracle_pack")
    );
    let pf = custom_pack(
        "orc_pf",
        OracleKind::ProbatioFaultPack,
        r#"{"probe_type":"probatio_fault_pack","faults":[{"id":"f1","kind":"k1"}]}"#,
    );
    let cg = custom_pack(
        "orc_cg",
        OracleKind::ChiselGuard,
        r#"{"probe_type":"chisel_always_run","rules":[{"glob":"Cargo.toml","tests":["t1"]}]}"#,
    );
    assert_eq!(
        js(&export_oracle_template(&pf), "format"),
        Some("probatio_fault_pack")
    );
    assert_eq!(
        js(&export_oracle_template(&cg), "format"),
        Some("chisel_always_run")
    );

    let mut dep = packs[0].clone();
    let bad = "[package]\nname=\"d\"\n[dependencies]\ns=\"1\"\n";
    fs::write(repo.join("Cargo.toml"), bad).unwrap();
    let df = run_oracle(&dep, &repo, true);
    apply_oracle_run_telemetry(&mut dep, &df);
    assert!(!df.passed && df.caught_defect && !df.quarantined && dep.telemetry.catches == 1);

    let sup = "#[allow(dead_code)]\npub fn ok() -> bool { true }\n";
    fs::write(repo.join("src/lib.rs"), sup).unwrap();
    assert!(dep.state == OracleState::Active && !run_oracle(&packs[1], &repo, false).passed);

    // Empty commands must fail instead of silently passing 0 commands.
    let empty_ro = custom_pack(
        "orc_empty",
        OracleKind::CommandProbe,
        r#"{"probe_type":"readonly_fs_diff","commands":[]}"#,
    );
    assert!(!run_oracle(&empty_ro, &clean, false).passed);

    let mut ro = custom_pack(
        "orc_leak",
        OracleKind::CommandProbe,
        r#"{"probe_type":"readonly_fs_diff","commands":[],"assert_zero_new_entries":true}"#,
    );
    #[cfg(windows)]
    let cstr = r#"[["cmd","/C","echo x > leak.tmp"]]"#;
    #[cfg(not(windows))]
    let cstr = r#"[["sh","-c","echo x > leak.tmp"]]"#;
    ro.spec.set_key("commands", JsonValue::parse(cstr).unwrap());
    let qr = run_oracle(&ro, &clean, true);
    apply_oracle_run_telemetry(&mut ro, &qr);
    assert!(!qr.passed && qr.fixture_defect && qr.quarantined && !qr.caught_defect);

    // Quarantined check recovers when a clean passing run is recorded.
    let mut two = packs[1].clone();
    let mut fx = run_oracle(&two, &clean, false);
    (fx.passed, fx.fixture_defect, fx.quarantined) = (false, true, false);
    apply_oracle_run_telemetry(&mut two, &fx);
    assert!(ro.state == OracleState::QuarantinedOracle && two.state == OracleState::Active);
    apply_oracle_run_telemetry(&mut two, &fx);
    assert!(two.state == OracleState::QuarantinedOracle && !repo.join(".praxis").exists());
    let ok_r = run_oracle(&two, &clean, false);
    apply_oracle_run_telemetry(&mut two, &ok_r);
    assert_eq!(two.state, OracleState::Active);

    #[cfg(unix)]
    {
        let ext = std::env::temp_dir().join(format!("praxis_ext_{}", random_hex(6)));
        fs::write(&ext, "s").unwrap();
        std::os::unix::fs::symlink(&ext, clean.join("src/esc.rs")).unwrap();
        let sp = custom_pack(
            "orc_sp",
            OracleKind::ContractVector,
            r#"{"probe_type":"path_confinement_probe","target":"src/esc.rs"}"#,
        );
        let sr = run_oracle(&sp, &clean, false);
        assert!(!sr.passed && sr.findings.iter().any(|f| f.contains("SYMLINK_ESCAPE")));
        let _ = fs::remove_file(&ext);
    }

    let _ = (fs::remove_dir_all(&repo), fs::remove_dir_all(&clean));
}
