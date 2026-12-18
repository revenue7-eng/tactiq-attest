//! Inputs are read with a size limit (audit, low): a file past it is refused
//! before it is read, not read whole into memory and then parsed.

use std::fs::File;
use std::path::PathBuf;
use std::process::Command;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crates/attest-appraise/tests/fixtures/swtpm")
}

/// A sparse file of `len` bytes: no disk, and no memory unless it is read.
fn sparse(name: &str, len: u64) -> PathBuf {
    let p = std::env::temp_dir().join(format!("envelope-verify-{name}-{}", std::process::id()));
    File::create(&p).unwrap().set_len(len).unwrap();
    p
}

fn zero_reference() -> PathBuf {
    let z = "0".repeat(64);
    let pcr: Vec<String> = (0..10).map(|i| format!("\"{i}\":\"{z}\"")).collect();
    let p = std::env::temp_dir().join(format!("envelope-verify-limits-ref-{}.json", std::process::id()));
    std::fs::write(&p, format!(r#"{{"format":"tactiq-pcr-reference/2","bank":"sha256","pcr":{{{}}}}}"#, pcr.join(","))).unwrap();
    p
}

fn run(ak: &PathBuf, extra: &[&str]) -> String {
    let f = fixtures();
    let r = zero_reference();
    let out = Command::new(env!("CARGO_BIN_EXE_tactiq-envelope-verify"))
        .arg("check")
        .arg(f.join("v2"))
        .args(["--ak", ak.to_str().unwrap()])
        .args(["--device", "rock5a-swtpm-01"])
        .args(["--pcr-ref", r.to_str().unwrap()])
        .args(extra)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn a_key_file_past_the_limit_is_refused_unread() {
    let ak = sparse("ak", (1 << 20) + 1);
    let err = run(&ak, &[]);
    let _ = std::fs::remove_file(&ak);
    assert!(err.contains("larger than"), "{err}");
}

#[test]
fn an_ima_list_past_the_limit_is_refused_unread() {
    let ima = sparse("ima", (64 << 20) + 1);
    let err = run(&fixtures().join("ak.pub"), &["--ima-log", ima.to_str().unwrap()]);
    let _ = std::fs::remove_file(&ima);
    assert!(err.contains("larger than"), "{err}");
}
