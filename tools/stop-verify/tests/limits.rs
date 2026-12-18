//! Inputs are read with a size limit (audit, low): a receipt past it is
//! refused before it is read.

use std::fs::File;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn a_receipt_past_the_limit_is_refused_unread() {
    let p: PathBuf = std::env::temp_dir().join(format!("stop-verify-receipt-{}", std::process::id()));
    File::create(&p).unwrap().set_len((1 << 20) + 1).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_tactiq-stop-verify"))
        .arg("check")
        .arg(&p)
        .args(["--ak", p.to_str().unwrap(), "--device", "rock5a-swtpm-01"])
        .args(["--pcr-ref", p.to_str().unwrap(), "--no-nonce"])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&p);
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(err.contains("larger than"), "{err}");
}
