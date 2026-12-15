use super::*;
use crate::schema::{Episode, Lesson};
use crate::velum::crypto::random_hex;
use std::process::Command;

fn ep(n: u64) -> WalRecord {
    WalRecord::AppendEpisode(Episode {
        id: format!("ep_{n:06}"),
        seq: n,
        ..Default::default()
    })
}

fn lv(v: u32) -> WalRecord {
    WalRecord::UpsertLesson(Lesson {
        id: "lsn_1".into(),
        version: v,
        ..Default::default()
    })
}

#[test]
fn store_full_lifecycle_crash_concurrency_and_symlinks() {
    let r = Path::new("/r");
    let pb = |s: &str| PathBuf::from(s);
    let ev = |kvs: &'static [(&str, &str)]| {
        move |k: &str| kvs.iter().find(|(a, _)| *a == k).map(|(_, v)| pb(v))
    };

    assert_eq!(
        proj_dir(
            r,
            &ev(&[("PRAXIS_DIR", "/x"), ("MEM_HARNESS_DATA_DIR", "/m")])
        ),
        pb("/x")
    );
    assert_eq!(
        proj_dir(r, &ev(&[("MEM_HARNESS_DATA_DIR", "/m")])),
        pb("/m/praxis")
    );
    assert_eq!(proj_dir(r, &ev(&[("PRAXIS_DIR", "rel/p")])), pb("/r/rel/p"));
    assert_eq!(
        proj_dir(r, &ev(&[("MEM_HARNESS_DATA_DIR", "mh")])),
        pb("/r/mh/praxis")
    );
    assert_eq!(proj_dir(r, &ev(&[])), pb("/r/.praxis"));

    assert_eq!(
        glob_dir(false, &ev(&[("PRAXIS_HOME", "/h"), ("HOME", "/u")])),
        Some(pb("/h"))
    );
    assert_eq!(
        glob_dir(false, &ev(&[("HOME", "/u")])),
        Some(pb("/u/.praxis"))
    );
    assert_eq!(
        glob_dir(true, &ev(&[("LOCALAPPDATA", "C:\\L")])),
        Some(pb("C:\\L").join("praxis"))
    );

    let root = std::env::temp_dir().join(format!("praxis-st-{}", random_hex(6)));
    fs::create_dir_all(&root).unwrap();
    let mut gc = Command::new("git");
    gc.args(["init", "-q"]).current_dir(&root);
    assert!(gc.status().unwrap().success());
    let (dir, g) = (root.join(".praxis"), root.join("g"));

    assert!(load_readonly(&dir).unwrap().is_none());
    assert!(!inspect_store_health(&dir).exists);
    assert!(
        !load_merged_readonly(Some(&g), Some(&dir))
            .unwrap()
            .local_exists
    );
    assert!(!dir.exists());

    let bl = Lesson {
        id: "l".into(),
        body: "x".repeat(MAX_LESSON_BODY_BYTES + 1),
        ..Default::default()
    };
    let be = Episode {
        id: "e".into(),
        touched_files: vec!["a".repeat(MAX_WAL_FRAME_BYTES + 8)],
        ..Default::default()
    };
    assert_eq!(
        append_records(&dir, Some(&root), &[WalRecord::UpsertLesson(bl)])
            .unwrap_err()
            .code,
        BodyTooLarge
    );
    assert_eq!(
        append_records(&dir, Some(&root), &[WalRecord::AppendEpisode(be)])
            .unwrap_err()
            .code,
        FrameTooLarge
    );
    assert!(!dir.exists());

    let st = append_records(&dir, Some(&root), &[ep(1), ep(2)]).unwrap();
    let ex = fs::read_to_string(root.join(".git/info/exclude")).unwrap();
    assert_eq!(
        load_readonly(&dir).unwrap().unwrap().state_hash(),
        st.state_hash()
    );
    assert!(ex.lines().any(|l| l == ".praxis/"));

    init_store(&g, None).unwrap();
    append_records(&g, None, &[ep(99)]).unwrap();
    let mv = load_merged_readonly(Some(&g), Some(&dir)).unwrap();
    assert!(mv.local_exists && mv.global_exists);
    assert_eq!(mv.global.episodes.len(), 1);

    let wp = dir.join(WAL);
    let mut raw = fs::read(&wp).unwrap();
    let vlen = raw.len();
    raw.extend_from_slice(&[32, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef, b'{', b'b']);
    fs::write(&wp, &raw).unwrap();
    let h = inspect_store_health(&dir);
    assert!(h.exists && !h.damaged);
    assert_eq!((h.torn_tail_bytes, h.wal_frames), (10, 2));
    assert_eq!(load_readonly(&dir).unwrap().unwrap().episodes.len(), 2);
    assert_eq!(fs::read(&wp).unwrap().len(), vlen + 10);
    assert_eq!(load_readonly_strict(&dir).unwrap_err().code, CorruptWal);
    assert_eq!(
        append_records(&dir, None, &[ep(3)]).unwrap().episodes.len(),
        3
    );
    let torn_count = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".torn"))
        .count();
    assert_eq!(torn_count, 1);

    let mut mid = fs::read(&wp).unwrap();
    mid[12] ^= 0xff;
    for bad in [&mid[..], b"not a wal at all", &[0, 0, 0, 0, 0, 0, 0, 0, 1]] {
        fs::write(&wp, bad).unwrap();
        assert_eq!(load_readonly(&dir).unwrap_err().code, CorruptWal);
        assert_eq!(
            append_records(&dir, None, &[ep(4)]).unwrap_err().code,
            CorruptWal
        );
        assert_eq!(compact_store(&dir).unwrap_err().code, CorruptWal);
        assert!(inspect_store_health(&dir).damaged);
    }

    let d2 = root.join("conc");
    let hs: Vec<_> = (0..8)
        .map(|t| {
            let d = d2.clone();
            std::thread::spawn(move || {
                for i in 0..34 {
                    let _ = append_records(&d, None, &[ep(t * 100 + i + 1)]).unwrap();
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    append_records(&d2, None, &[lv(1), lv(2)]).unwrap();
    let (sp, w2, s2) = (
        d2.join(SNAP),
        d2.join(WAL),
        load_readonly(&d2).unwrap().unwrap(),
    );
    assert!(sp.is_file());
    assert_eq!(s2.episodes.len(), 272);
    assert!(inspect_store_health(&d2).wal_frames < COMPACT_FRAME_THRESHOLD);
    assert_eq!(compact_store(&d2).unwrap().state_hash(), s2.state_hash());
    assert_eq!(fs::metadata(&w2).unwrap().len(), 0);

    fs::write(&w2, encode_recs(&[ep(1), lv(1), lv(2)], &w2).unwrap()).unwrap();
    let sr = load_readonly(&d2).unwrap().unwrap();
    assert_eq!(
        (
            sr.episodes.len(),
            sr.lessons["lsn_1"].version,
            sr.lesson_history.len()
        ),
        (272, 2, 1)
    );

    let mut sb = fs::read(&sp).unwrap();
    *sb.last_mut().unwrap() ^= 1;
    fs::write(&sp, &sb).unwrap();
    assert_eq!(&sb[0..4], &SNAP_MAGIC[..]);
    assert_eq!(load_readonly(&d2).unwrap_err().code, CorruptWal);

    #[cfg(unix)]
    {
        let (out, link, real) = (root.join("out"), root.join("link"), root.join("real"));
        fs::create_dir_all(&out).unwrap();
        std::os::unix::fs::symlink(&out, &link).unwrap();
        assert_eq!(load_readonly(&link).unwrap_err().code, SymlinkEscape);
        assert_eq!(
            init_store(&link, Some(&root)).unwrap_err().code,
            SymlinkEscape
        );
        assert_eq!(
            append_records(&link, Some(&root), &[ep(1)])
                .unwrap_err()
                .code,
            SymlinkEscape
        );
        init_store(&real, None).unwrap();
        fs::write(out.join("w"), b"").unwrap();
        std::os::unix::fs::symlink(out.join("w"), real.join(WAL)).unwrap();
        assert_eq!(load_readonly(&real).unwrap_err().code, SymlinkEscape);
        assert_eq!(
            append_records(&real, None, &[ep(1)]).unwrap_err().code,
            SymlinkEscape
        );
    }

    let _ = fs::remove_dir_all(&root);
}
