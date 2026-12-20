//! tactiq-anchor: the journal anchor service of DDR-008.
//!
//! A separate service beside tactiq-stop, not a mode of it (decision 6): the
//! stop service must fail closed and the gateway depends on it; a fault here
//! must not reach it. This service holds the anchor index (`0x0150001A`)
//! and the gateway epoch counter (`0x01500019`); journal writers hold
//! neither and reach it over a local socket.
//!
//! ```text
//! tactiq-anchor serve     listen on the socket
//! tactiq-anchor define    define both indexes (needs the owner secret)
//! tactiq-anchor check     read and report; write nothing
//! tactiq-anchor receipt NONCE_HEX OUT
//!                         the anchor receipt (TQAR) for a verifier's nonce,
//!                         and OUT.ledger beside it
//! ```
//!
//! Paths, as tactiq-agent does it, default to the device's and can be moved
//! for a test run: `TACTIQ_ANCHOR_DIR` (ledger and lock),
//! `TACTIQ_ANCHOR_PEERS` (peer table), `TACTIQ_ANCHOR_RUN` (socket and
//! scratch), `TACTIQ_KEYS_DIR` (the agent's device id, read-only), and
//! `TACTIQ_AK_HANDLE` for the AK as everywhere. The TPM is whatever
//! `TPM2TOOLS_TCTI` names.

mod bucket;
mod core;
mod proto;
mod receipt;
#[cfg(test)]
mod tests;

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use attest_anchor::ledger::Stamp;

use crate::core::{inspect, AnchorTpm, LedgerStore, Reply, Seen, Service};
use crate::proto::{encode_reply, parse_peers, parse_request, Request, LINE_MAX};

const DATA_DIR: &str = "/data/tactiq/anchor";
const PEERS: &str = "/etc/tactiq/anchor/peers";
const RUN_DIR: &str = "/run/tactiq-anchor";
const KEYS_DIR: &str = "/data/tactiq/keys";

fn env_or(key: &str, default: &str) -> PathBuf {
    PathBuf::from(std::env::var(key).unwrap_or_else(|_| default.to_string()))
}
fn ledger_path() -> PathBuf {
    env_or("TACTIQ_ANCHOR_DIR", DATA_DIR).join("ledger")
}
/// Held for the life of any process that opens the ledger: one writer of
/// ledger and index at a time, `check` included.
fn lock_path() -> PathBuf {
    env_or("TACTIQ_ANCHOR_DIR", DATA_DIR).join("lock")
}
fn peers_path() -> PathBuf {
    env_or("TACTIQ_ANCHOR_PEERS", PEERS)
}
fn run_dir() -> PathBuf {
    env_or("TACTIQ_ANCHOR_RUN", RUN_DIR)
}
/// A local peer that has connected has its line ready; one that is slower
/// than this holds up the seal of the gateway behind it, so it is cut off.
const IO_TIMEOUT: Duration = Duration::from_millis(250);
/// How often the loop looks for waiting heads when nobody calls.
const TICK: Duration = Duration::from_millis(500);

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("serve") => serve(),
        Some("define") => define(),
        Some("check") => check(),
        Some("receipt") => match (args.get(1), args.get(2)) {
            (Some(n), Some(o)) => make_receipt(n, Path::new(o)),
            _ => Err("usage: tactiq-anchor receipt NONCE_HEX OUT".into()),
        },
        _ => Err("usage: tactiq-anchor serve|define|check|receipt".into()),
    };
    if let Err(e) = r {
        eprintln!("tactiq-anchor: {e}");
        std::process::exit(1);
    }
}

/// The chip, through attest-tpm and tpm2-tools.
struct Real {
    work: PathBuf,
}

impl AnchorTpm for Real {
    fn nv_read(&self) -> Result<[u8; 32], String> {
        attest_tpm::anchor_nv_read()
    }
    fn nv_extend(&self, a: &[u8; 32]) -> Result<(), String> {
        attest_tpm::anchor_nv_extend(a, &self.work)
    }
    fn clock(&self) -> Result<Stamp, String> {
        let (clock, reset_count, restart_count) = attest_tpm::read_clock()?;
        Ok(Stamp { clock, reset_count, restart_count })
    }
    fn epoch_read(&self) -> Result<u64, String> {
        attest_tpm::gateway_epoch_read()
    }
    fn epoch_increment(&self) -> Result<(), String> {
        attest_tpm::gateway_epoch_increment()
    }
}

/// The ledger file: appended with O_APPEND, each line fsynced before the
/// append returns (decision 13).
struct LedgerFile {
    path: PathBuf,
}

impl LedgerStore for LedgerFile {
    fn load(&mut self) -> Result<Vec<u8>, String> {
        match std::fs::read(&self.path) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // First start: create it and make its directory entry
                // durable, so the first anchor cannot vanish with it.
                OpenOptions::new()
                    .create_new(true)
                    .append(true)
                    .mode(0o600)
                    .open(&self.path)
                    .and_then(|f| f.sync_all())
                    .map_err(|e| format!("create {}: {e}", self.path.display()))?;
                sync_dir(&self.path)?;
                Ok(Vec::new())
            }
            Err(e) => Err(format!("read {}: {e}", self.path.display())),
        }
    }

    fn truncate(&mut self, len: u64) -> Result<(), String> {
        let f = OpenOptions::new().write(true).open(&self.path).map_err(|e| format!("open ledger: {e}"))?;
        f.set_len(len).and_then(|_| f.sync_all()).map_err(|e| format!("cut torn ledger tail: {e}"))
    }

    fn append(&mut self, line: &str) -> Result<(), String> {
        let mut f = OpenOptions::new().append(true).open(&self.path).map_err(|e| format!("open ledger: {e}"))?;
        let mut b = line.as_bytes().to_vec();
        b.push(b'\n');
        f.write_all(&b).and_then(|_| f.sync_all()).map_err(|e| format!("append ledger: {e}"))
    }
}

fn sync_dir(p: &Path) -> Result<(), String> {
    let d = p.parent().ok_or("ledger path has no directory")?;
    File::open(d).and_then(|f| f.sync_all()).map_err(|e| format!("sync {}: {e}", d.display()))
}

fn work_dir() -> Result<PathBuf, String> {
    let w = run_dir().join("work");
    std::fs::create_dir_all(&w).map_err(|e| format!("create {}: {e}", w.display()))?;
    std::fs::set_permissions(&w, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {e}", w.display()))?;
    Ok(w)
}

/// Take the service lock or refuse: a second process that reconciled while
/// the first one runs would see the first one's extends as foreign and
/// write a break, destroying the proof of the history.
fn lock(path: &Path) -> Result<File, String> {
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    // SAFETY: flock on an fd owned by `f`, which outlives the call.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "{} is held by another tactiq-anchor process; stop it first ({})",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(f)
}

fn open_service() -> Result<(File, Service<Real, LedgerFile>, core::Start), String> {
    let held = lock(&lock_path())?;
    let tpm = Real { work: work_dir()? };
    let (svc, st) = Service::start(tpm, LedgerFile { path: ledger_path() })?;
    Ok((held, svc, st))
}

/// The uid of the process on the other end of the socket.
fn peer_uid(s: &UnixStream) -> Result<u32, String> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: cred and len are valid for writes of the sizes given; the fd
    // is an open socket owned by `s` for the duration of the call.
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if r != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(format!("SO_PEERCRED: {}", std::io::Error::last_os_error()));
    }
    Ok(cred.uid)
}

/// The TPM path `serve` runs on, refused unless it is named and, where it is
/// a device, is the kernel resource manager (`/dev/tpmrmN`). Through the
/// raw device a tool killed mid-command leaves its session or object in the
/// TPM; a few of those and the TPM refuses every user, tactiq-stop included,
/// and a fault of this service must not reach the stop service (decision
/// 6). No default is taken: tpm2-tools would pick one on its own.
pub(crate) fn check_tcti(v: Option<&str>) -> Result<(), String> {
    let v = v.unwrap_or("").trim();
    if v.is_empty() {
        return Err("TPM2TOOLS_TCTI is not set; serve takes no default (device:/dev/tpmrm0 on a device)".into());
    }
    let (name, conf) = v.split_once(':').unwrap_or((v, ""));
    if name == "device" {
        let rm = conf
            .strip_prefix("/dev/tpmrm")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if !rm {
            return Err(format!(
                "TPM2TOOLS_TCTI={v} is not the kernel resource manager; use device:/dev/tpmrm0"
            ));
        }
    }
    Ok(())
}

fn serve() -> Result<(), String> {
    check_tcti(std::env::var("TPM2TOOLS_TCTI").ok().as_deref())?;
    for l in verify_indexes()? {
        eprintln!("tactiq-anchor: index {l}");
    }
    let pp = peers_path();
    let peers = parse_peers(&std::fs::read_to_string(&pp).map_err(|e| format!("read {}: {e}", pp.display()))?)?;
    let (_held, mut svc, st) = open_service()?;
    eprintln!(
        "tactiq-anchor: ledger {} entries, torn tail cut {} bytes, index {:?}, expects {}",
        st.entries,
        st.torn_tail_cut,
        st.reconciled,
        svc.expected()
    );
    let sock = run_dir().join("anchor.sock");
    let _ = std::fs::remove_file(&sock);
    let l = UnixListener::bind(&sock).map_err(|e| format!("bind {}: {e}", sock.display()))?;
    // Anyone may connect; only a uid in the peer table is answered with
    // anything but a refusal. SELinux narrows who may connect (decision 10).
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("chmod {}: {e}", sock.display()))?;
    eprintln!("tactiq-anchor: listening on {}", sock.display());
    l.set_nonblocking(true).map_err(|e| format!("nonblocking: {e}"))?;
    loop {
        // Wait for a connection or the next tick, whichever comes first: a
        // seal is answered when it arrives, not at the end of a sleep.
        if readable(&l, TICK) {
            match l.accept() {
                Ok((mut s, _)) => {
                    let reply = handle(&mut s, &peers, &mut svc);
                    let _ = s.write_all(format!("{}\n", encode_reply(&reply)).as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => eprintln!("tactiq-anchor: accept: {e}"),
            }
        }
        svc.tick();
    }
}

/// Whether the listener has a connection within `wait`.
fn readable(l: &UnixListener, wait: Duration) -> bool {
    let mut p = libc::pollfd { fd: l.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    // SAFETY: one pollfd, valid for the call.
    let n = unsafe { libc::poll(&mut p, 1, wait.as_millis() as libc::c_int) };
    n > 0 && p.revents & libc::POLLIN != 0
}

fn handle(
    s: &mut UnixStream,
    peers: &std::collections::BTreeMap<u32, core::Peer>,
    svc: &mut Service<Real, LedgerFile>,
) -> Reply {
    let _ = s.set_nonblocking(false);
    let _ = s.set_read_timeout(Some(IO_TIMEOUT));
    let _ = s.set_write_timeout(Some(IO_TIMEOUT));
    let uid = match peer_uid(s) {
        Ok(u) => u,
        Err(e) => return Reply::Refused(e),
    };
    let Some(peer) = peers.get(&uid) else {
        return Reply::Refused(format!("uid {uid} is not in the peer table"));
    };
    let mut line = String::new();
    let mut r = BufReader::new(s.take(LINE_MAX as u64 + 1));
    match r.read_line(&mut line) {
        Ok(_) if line.ends_with('\n') => line.pop(),
        Ok(_) => return Reply::Refused("request is not one line under 256 bytes".into()),
        Err(e) => return Reply::Refused(format!("read: {e}")),
    };
    match parse_request(&line) {
        Ok(Request::Head { ctx, seq, head }) => svc.head(peer, ctx, seq, head),
        Ok(Request::Seal { ctx, seq, head }) => svc.seal(peer, ctx, seq, head),
        Ok(Request::Epoch) => svc.new_epoch(peer),
        Err(e) => Reply::Refused(e),
    }
}

/// Both indexes must be exactly the ones DDR-008 defines, or the service
/// does not start. The anchor index: extend, authwrite, authread, not
/// orderly. The epoch counter: counter, authwrite, authread, not orderly,
/// already written. An orderly counter keeps its value in RAM and writes NV
/// only at an orderly shutdown; after a power cut it would read lower, an
/// epoch would come again, and an approval of that earlier epoch with it
/// (decision 11, DDR-006). Once written, the name the TPM reports must be
/// the one computed from the definition: a certify names the index by it.
/// Returns one line per index for the log.
fn verify_indexes() -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (idx, want_attrs, want_name, must_be_written) in [
        (attest_tpm::ANCHOR_NV_INDEX, attest_tpm::ANCHOR_NV_ATTRIBUTES, attest_anchor::anchor_index_name(), false),
        (
            attest_tpm::GATEWAY_EPOCH_NV,
            attest_tpm::GATEWAY_EPOCH_NV_ATTRIBUTES,
            attest_anchor::gateway_epoch_index_name(),
            true,
        ),
    ] {
        let attrs = attest_tpm::nv_attributes(idx)?;
        attest_tpm::check_exact_attributes(idx, attrs, want_attrs)?;
        if !attest_tpm::nv_written(attrs) {
            if must_be_written {
                return Err(format!("{idx} was defined but never written; run tactiq-anchor define"));
            }
            out.push(format!("{idx} attributes 0x{attrs:08x}, not written yet"));
            continue;
        }
        let got = attest_tpm::nv_name(idx)?;
        if got != want_name {
            return Err(format!(
                "{idx}: the TPM names it {}, the definition gives {}",
                attest_anchor::hex(&got),
                attest_anchor::hex(&want_name)
            ));
        }
        out.push(format!("{idx} attributes 0x{attrs:08x}, name {} matches the definition", attest_anchor::hex(&got)));
    }
    Ok(out)
}

/// Reads, reports, writes nothing: no lock, no torn tail cut, no extend
/// finished, no break written. It may run beside serve.
fn make_receipt(nonce_hex: &str, out: &Path) -> Result<(), String> {
    if !nonce_hex.len().is_multiple_of(2) || !nonce_hex.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("nonce: want an even number of hex digits".into());
    }
    let nonce: Vec<u8> =
        (0..nonce_hex.len()).step_by(2).map(|i| u8::from_str_radix(&nonce_hex[i..i + 2], 16).unwrap()).collect();
    for l in verify_indexes()? {
        eprintln!("tactiq-anchor: index {l}");
    }
    let work = run_dir().join(format!("receipt-{}", std::process::id()));
    std::fs::create_dir_all(&work).map_err(|e| format!("create {}: {e}", work.display()))?;
    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod {}: {e}", work.display()))?;
    let keys = env_or("TACTIQ_KEYS_DIR", KEYS_DIR);
    let made = receipt::make(&nonce, out, &ledger_path(), &keys, &work);
    let _ = std::fs::remove_dir_all(&work);
    let m = made?;
    println!("receipt          {}", out.display());
    println!("ledger           {}.ledger, {} bytes, {} anchors", out.display(), m.ledger_len, m.anchors);
    println!("index            {:?} (the verifier decides; this is the device's view)", m.seen);
    if m.tries > 1 {
        println!("tries            {} (serve wrote while the receipt was being made)", m.tries);
    }
    Ok(())
}

fn check() -> Result<(), String> {
    for l in verify_indexes()? {
        println!("index {l}");
    }
    let lp = ledger_path();
    let bytes = match std::fs::read(&lp) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("read {}: {e}", lp.display())),
    };
    let i = inspect(&Real { work: PathBuf::new() }, &bytes)?;
    println!("ledger entries   {}", i.entries);
    println!("torn tail        {} bytes", i.torn_tail);
    println!("ledger expects   {}", attest_anchor::hex(&i.expected));
    let seen = match i.seen {
        Seen::InStep => "in step".to_string(),
        Seen::Untaken(_) => "the last anchor was not extended; serve finishes it".to_string(),
        Seen::Cleared => format!("cleared: {}", core::CLEARED),
        Seen::Foreign(v) => format!("holds {}, which the ledger does not give; serve writes a break", attest_anchor::hex(&v)),
    };
    println!("index            {seen}");
    Ok(())
}

fn define() -> Result<(), String> {
    let (a, e) = (attest_tpm::ANCHOR_NV_INDEX, attest_tpm::GATEWAY_EPOCH_NV);
    if attest_tpm::nv_defined(a)? {
        let attrs = attest_tpm::nv_attributes(a)?;
        attest_tpm::check_exact_attributes(a, attrs, attest_tpm::ANCHOR_NV_ATTRIBUTES)?;
        println!("{a} already defined, attributes 0x{attrs:08x}");
    } else {
        attest_tpm::anchor_nv_define()?;
        println!("{a} defined");
    }
    if attest_tpm::nv_defined(e)? {
        let attrs = attest_tpm::nv_attributes(e)?;
        attest_tpm::check_exact_attributes(e, attrs, attest_tpm::GATEWAY_EPOCH_NV_ATTRIBUTES)?;
        if !attest_tpm::nv_written(attrs) {
            attest_tpm::gateway_epoch_increment()?;
        }
        println!("{e} already defined, attributes 0x{attrs:08x}");
    } else {
        attest_tpm::gateway_epoch_nv_define()?;
        println!("{e} defined, value {}", attest_tpm::gateway_epoch_read()?);
    }
    Ok(())
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    #[test]
    fn second_holder_is_refused() {
        let d = std::env::temp_dir().join(format!("tactiq-anchor-lock-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("lock");
        let first = lock(&p).unwrap();
        let e = lock(&p).unwrap_err();
        assert!(e.contains("held by another"), "{e}");
        drop(first);
        assert!(lock(&p).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_waiting_connection_is_seen_at_once() {
        let d = std::env::temp_dir().join(format!("tactiq-anchor-poll-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("s");
        let _ = std::fs::remove_file(&p);
        let l = UnixListener::bind(&p).unwrap();
        assert!(!readable(&l, Duration::from_millis(20)));
        let _c = UnixStream::connect(&p).unwrap();
        let t0 = std::time::Instant::now();
        assert!(readable(&l, Duration::from_secs(5)));
        assert!(t0.elapsed() < Duration::from_millis(100));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn peer_uid_is_ours() {
        let (a, _b) = UnixStream::pair().unwrap();
        // SAFETY: getuid has no preconditions.
        assert_eq!(peer_uid(&a).unwrap(), unsafe { libc::getuid() });
    }
}
