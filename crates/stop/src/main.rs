//! tactiq-stop: the agent stop service.
//!
//! agentgateway asks it before every tool call (`extAuthz`, http mode). The
//! answer is decided by one TPM NV counter whose parity is the stop state
//! (odd = stopped). A refusal carries a receipt the TPM signed: the AK quote
//! over the boot PCRs, and the TPM's own `NV_Certify` of the counter, both
//! bound to the stop record, which the service checks before handing it out.
//!
//! Commands
//!   serve                          answer the gateway on the Unix socket systemd hands over
//!   status [nonce-hex]             write a signed status receipt to standard output
//!                                  (nonce 32..128 hex chars); the state goes to stderr
//!   trip                           stop the agent (idempotent), then confirm through the service
//!   recover                        lift the stop with the operator's release (idempotent),
//!                                  then confirm through the service
//!   define [--initial stopped|running]   create the stop counter (default: stopped)
//!   watch-input                    trip on every press of the physical stop input
//!                                  (input.rs); a lost input is a stop
//!   recover-from DIR               install the operator's release from DIR (the
//!                                  operator's USB flash drive) if it verifies for
//!                                  the next running epoch, then recover
//!
//! `watch-input` and `recover-from` also write a status receipt to
//! `/data/tactiq/stop/receipts`, bound to the verifier nonce of this boot when
//! `/run/tactiq-operator/nonce` holds one: the receipt shows the state after
//! the press or the release, signed by the TPM after the verifier chose the
//! nonce.
//!
//! Paths, the index and the listener are fixed in the binary, not taken from
//! the environment, so the service and the operator commands cannot end up
//! looking at different counters or different locks.
//!
//! The listener is a Unix socket that systemd creates from
//! `tactiq-stop.socket` before any service starts and hands to `serve`
//! (`LISTEN_FDS`). The service never binds it itself: a socket that a process
//! binds can be taken first by another process, and whoever holds it answers
//! the gateway. It was TCP 127.0.0.1:49318, which any local process could bind
//! before the service did (audit of 24395dd, medium). `serve` refuses to run
//! without a handed-over socket at the fixed path.
//!
//! Lifting a stop takes the operator's release: a record naming this device
//! and the epoch the counter moves to, signed with the operator's key, whose
//! public half is on the dm-verity root (release.rs). Stopping takes nothing.
//! A call passes only while the counter is even and the release for exactly
//! that value verifies, so a counter moved around `recover` stays a stop.
//!
//! Known limits of this version, stated rather than hidden:
//!   * the counter is written with its own empty auth, so any process with
//!     TPM access can trip, or move the counter to a value no release names,
//!     which is also a stop. Without the operator's key it cannot make a call
//!     pass. Neither the service nor the operator commands use the owner
//!     hierarchy at run time, so its authorization can be set at provisioning
//!     and kept off the device; until it is, the owner can still delete and
//!     redefine the index (which, again, ends stopped);
//!   * the AK is shared with tactiq-agent and has no authorization, so a
//!     valid receipt proves the device and its measured build, not which
//!     process on it asked for the signatures;
//!   * a release image gives no shell: there the operator stops the agent
//!     with the physical input and lifts the stop with a release on a USB
//!     flash drive, read at boot (`recover-from`); both depend on units of
//!     the operating system that run these commands;
//!   * a call whose check finished just before `trip` returned was allowed:
//!     a stop applies to checks that begin after `trip` returns.

mod config;
mod core;
mod http;
mod input;
mod port;
mod release;

use std::fs::{self, File};
use std::io::{IsTerminal, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use attest_stop::State;
use sha2::{Digest, Sha256};

use crate::core::{Admission, Ctx, Gate, Lift, Transition, TransitionError};
use crate::port::{Real, ReleaseFiles, StopTpm};
use crate::release::OperatorKey;

/// The socket systemd creates (`tactiq-stop.socket`) and the gateway asks.
const LISTEN: &str = "/run/tactiq-stop-authz.sock";
/// The same socket as the gateway config names it (`extAuthz.host`).
const GATEWAY_HOST: &str = "unix:/run/tactiq-stop-authz.sock";
/// The first descriptor systemd passes (`SD_LISTEN_FDS_START`).
const LISTEN_FDS_START: i32 = 3;
const KEYS_DIR: &str = "/data/tactiq/keys";
const WORK_DIR: &str = "/run/tactiq-stop";
/// Boot measurements: bootloader (0), the signed device tree with the kernel
/// command line and the dm-verity root hash, which covers the whole root
/// filesystem including agentgateway and this service (1), the kernel (8).
const PCR_SPEC: &str = "sha256:0,1,8";
const POLICY: &str = "/etc/tactiq/agentgateway/config.yaml";
const DEVICE_ID_LEN: usize = attest_envelope::DEVICE_ID_LEN;
/// The operator's public key for releases, on the dm-verity root.
const OPERATOR_KEY: &str = "/usr/share/tactiq/stop-operator.pem";
/// The operator's release and its signature.
const RELEASE: ReleaseFiles = ReleaseFiles {
    record: "/data/tactiq/stop/release",
    sig: "/data/tactiq/stop/release.sig",
};
/// The verifier nonce of this boot, hex, put there from the operator's USB
/// flash drive by the operating system before the services start.
const NONCE_FILE: &str = "/run/tactiq-operator/nonce";
/// Status receipts written after a press of the stop input and a release.
const RECEIPTS: &str = "/data/tactiq/stop/receipts";
/// File names of the release on the operator's media, inside the given dir.
const MEDIA_RECORD: &str = "release";
const MEDIA_SIG: &str = "release.sig";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    let r = match cmd {
        "serve" => serve(),
        "status" => cmd_status(args.get(2).map(String::as_str)),
        "trip" => cmd_trip(),
        "recover" => cmd_recover(),
        "define" => define(&args[2..]),
        "watch-input" if args.len() == 2 => cmd_watch_input(),
        "recover-from" if args.len() == 3 => cmd_recover_from(Path::new(&args[2])),
        _ => Err("usage: tactiq-stop serve | status [nonce-hex] | trip | recover | define [--initial stopped|running] \
                  | watch-input | recover-from DIR"
            .into()),
    };
    if let Err(e) = r {
        eprintln!("tactiq-stop: {e}");
        std::process::exit(1);
    }
}

/// The shared work directory, holding the admin lock and each process's
/// private scratch directory. Refused if it is a symlink, not a directory,
/// writable by group or others, or owned by anyone other than the caller or
/// root. Root may use a directory the service user owns, so an operator
/// running as root is never locked out of `trip` by ownership. (The scratch
/// directories are 0700 regardless, and the counter is never read from a
/// file.)
///
/// Never created here. The operating system creates it at boot (tmpfiles,
/// with the service's owner and SELinux label) and keeps it across service
/// restarts. A directory created by whichever command ran first gets that
/// command's owner and label: on the bench a root `define` before the first
/// start made it root-owned `var_run_t`, and the service could not write it.
fn work_dir() -> Result<PathBuf, String> {
    let w = PathBuf::from(WORK_DIR);
    let md = fs::symlink_metadata(&w).map_err(|e| {
        format!("{WORK_DIR}: {e}; it is created at boot by the tactiq-stop tmpfiles entry, not by this command")
    })?;
    let me = fs::metadata("/proc/self").map_err(|e| format!("stat /proc/self: {e}"))?.uid();
    let mode = md.permissions().mode() & 0o7777;
    let owner_ok = md.uid() == me || me == 0 || md.uid() == 0;
    if !md.is_dir() || !owner_ok || mode & 0o022 != 0 {
        return Err(format!(
            "{WORK_DIR} must be a real directory, not writable by group or others, owned by uid {me} or root \
             (is uid {}, mode {mode:o})",
            md.uid()
        ));
    }
    Ok(w)
}

/// A scratch directory private to this process, removed on drop. The TPM
/// tools write their outputs here, so no other process can swap them.
struct Scratch(PathBuf);

impl Scratch {
    fn new(work: &Path) -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = work.join(format!("p{}-{nanos}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .map_err(|e| format!("create {}: {e}", p.display()))?;
        Ok(Scratch(p))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The device id the agent provisioned, read-only. Same rules as the agent's.
fn read_device_id(keys: &Path) -> Result<String, String> {
    let p = keys.join("device_id");
    let id = fs::read_to_string(&p)
        .map_err(|e| format!("read {}: {e}", p.display()))?
        .trim()
        .to_string();
    if id.is_empty() || id.len() > DEVICE_ID_LEN || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("{}: not a valid device id", p.display()));
    }
    Ok(id)
}

/// The operator's public key, read once. A service without it refuses to
/// start, and the gateway then denies every call.
fn load_operator_key() -> Result<OperatorKey, String> {
    let pem = fs::read_to_string(OPERATOR_KEY).map_err(|e| format!("read {OPERATOR_KEY}: {e}"))?;
    OperatorKey::from_pem(&pem).map_err(|e| format!("{OPERATOR_KEY}: {e}"))
}

struct Owned {
    operator_key: OperatorKey,
    device_id: String,
    pcr_alg: u16,
    pcr_bitmap: [u8; 3],
    policy: [u8; 32],
    index_name: Vec<u8>,
}

impl Owned {
    fn load(scratch: &Path) -> Result<Self, String> {
        let keys = PathBuf::from(KEYS_DIR);
        let device_id = read_device_id(&keys)?;
        let operator_key = load_operator_key()?;
        // Never sign with whatever happens to sit at the AK handle.
        attest_tpm::verify_ak(&keys.join("ak.pub"), scratch)?;
        attest_tpm::verify_stop_counter()?;
        let index_name = attest_tpm::stop_nv_name()?;
        let (pcr_alg, pcr_bitmap) = attest_tpm::parse_pcr_spec(PCR_SPEC)?;
        // The policy file is read once: it lives on the dm-verity root and
        // cannot change under a running service without a reboot into
        // another measured build.
        let text = fs::read(POLICY).map_err(|e| format!("read {POLICY}: {e}"))?;
        config::check_gateway_config(&String::from_utf8_lossy(&text), GATEWAY_HOST)?;
        Ok(Owned {
            operator_key,
            device_id,
            pcr_alg,
            pcr_bitmap,
            policy: Sha256::digest(&text).into(),
            index_name,
        })
    }

    fn ctx(&self) -> Ctx<'_> {
        Ctx {
            lift: Lift { device_id: &self.device_id, operator_key: &self.operator_key, release: &RELEASE },
            device_id: &self.device_id,
            pcr_spec: PCR_SPEC,
            pcr_alg: self.pcr_alg,
            pcr_bitmap: self.pcr_bitmap,
            policy_digest: self.policy,
            stop_index_name: &self.index_name,
        }
    }
}

fn serve() -> Result<(), String> {
    let work = work_dir()?;
    let scratch = Scratch::new(&work)?;
    let owned = Owned::load(&scratch.0)?;
    let tpm = Real { scratch: &scratch.0 };
    let l = activated_listener()?;
    let at = tpm.read_counter()?;
    match core::gate(&owned.ctx().lift, at)? {
        Gate::Open => eprintln!("tactiq-stop: serving on {LISTEN}, counter {at}, Running (operator release valid)"),
        Gate::Stopped => eprintln!("tactiq-stop: serving on {LISTEN}, counter {at}, Stopped"),
        Gate::Unreleased(why) => eprintln!("tactiq-stop: serving on {LISTEN}, counter {at}, Stopped: {why}"),
    }
    for conn in l.incoming() {
        match conn {
            Ok(mut s) => handle(&mut s, &tpm, &owned.ctx()),
            // Do not spin on a persistent accept error.
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Ok(())
}

/// The socket systemd handed over. Only one descriptor, only for this
/// process, only a Unix socket bound at `LISTEN`; anything else is refused,
/// and the service does not fall back to binding one itself.
fn activated_listener() -> Result<UnixListener, String> {
    check_activation(
        std::env::var("LISTEN_PID").ok().as_deref(),
        std::env::var("LISTEN_FDS").ok().as_deref(),
        std::process::id(),
    )?;
    // Not for the tpm2-tools children this process runs.
    std::env::remove_var("LISTEN_PID");
    std::env::remove_var("LISTEN_FDS");
    std::env::remove_var("LISTEN_FDNAMES");
    // SAFETY: check_activation established that systemd passed exactly one
    // descriptor, at LISTEN_FDS_START, to this process; nothing in this
    // process has opened, used or closed it before this point.
    let fd = unsafe { OwnedFd::from_raw_fd(LISTEN_FDS_START) };
    let passed = UnixListener::from(fd);
    // systemd passes the socket without close-on-exec; the clone has it, and
    // dropping `passed` closes descriptor 3, so tpm2-tools never inherits the
    // listener.
    let l = passed.try_clone().map_err(|e| format!("socket from systemd: {e}"))?;
    drop(passed);
    let addr = l.local_addr().map_err(|e| format!("socket from systemd is not a Unix socket: {e}"))?;
    check_listen_path(addr.as_pathname())?;
    Ok(l)
}

fn check_activation(listen_pid: Option<&str>, listen_fds: Option<&str>, pid: u32) -> Result<(), String> {
    const HOW: &str = "serve takes its socket from systemd (tactiq-stop.socket) and never binds one itself";
    match listen_pid.map(str::parse::<u32>) {
        Some(Ok(p)) if p == pid => {}
        Some(_) => return Err(format!("LISTEN_PID is not this process; {HOW}")),
        None => return Err(format!("no socket was handed over (LISTEN_PID unset); {HOW}")),
    }
    match listen_fds {
        Some("1") => Ok(()),
        Some(n) => Err(format!("LISTEN_FDS is {n:?}, want exactly 1; {HOW}")),
        None => Err(format!("LISTEN_FDS unset; {HOW}")),
    }
}

fn check_listen_path(p: Option<&Path>) -> Result<(), String> {
    match p {
        Some(p) if p == Path::new(LISTEN) => Ok(()),
        Some(p) => Err(format!("socket from systemd is bound at {}, want {LISTEN}", p.display())),
        None => Err(format!("socket from systemd is not bound to a path, want {LISTEN}")),
    }
}

/// One gateway question, one answer. Every path that is not a clean
/// "running" ends in a non-2xx response, which the gateway treats as deny.
fn handle(s: &mut impl http::Conn, tpm: &dyn StopTpm, ctx: &Ctx) {
    let (code, ctype, body) = match http::read_request(s) {
        Err(e) => (400, "text/plain", e.into_bytes()),
        Ok(req) => {
            let d = attest_stop::request_digest(&req.method, &req.path, &req.body);
            match core::admit(tpm, ctx, d) {
                Ok(Admission::Allow) => (200, "text/plain", Vec::new()),
                Ok(Admission::Refuse(receipt)) => (403, "application/octet-stream", receipt),
                Err(e) => {
                    eprintln!("tactiq-stop: refusing, cannot decide: {e}");
                    (503, "text/plain", b"stop state unavailable".to_vec())
                }
            }
        }
    };
    let _ = http::respond(s, code, ctype, &body);
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) || !s.len().is_multiple_of(2) {
        return Err("nonce: must be an even number of hex digits".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "nonce: not hex".to_string()))
        .collect()
}

/// Exclusive lock for every operator command. Waits at most `LOCK_WAIT`, so a
/// stuck command cannot leave `trip` waiting forever behind it.
const LOCK_WAIT: Duration = Duration::from_secs(20);

fn admin_lock(work: &Path) -> Result<File, String> {
    let p = work.join("admin.lock");
    let f = File::create(&p).map_err(|e| format!("create {}: {e}", p.display()))?;
    let deadline = std::time::Instant::now() + LOCK_WAIT;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "another tactiq-stop command has held {} for {}s; nothing was changed",
                    p.display(),
                    LOCK_WAIT.as_secs()
                ))
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(format!("lock {}: {e}", p.display())),
        }
    }
}

/// The receipt goes to standard output, so the caller names where it lands
/// (`tactiq-stop status > /tmp/s.tqsr`). Writing it into the current
/// directory failed on the bench from /root, which is on the read-only root,
/// and would land wherever the operator happened to stand. Refused before any
/// TPM work when standard output is a terminal: a binary receipt there is
/// lost, and the signature spent.
fn cmd_status(nonce_hex: Option<&str>) -> Result<(), String> {
    let nonce = match nonce_hex {
        Some(h) => hex_decode(h)?,
        None => Vec::new(),
    };
    let mut stdout = std::io::stdout();
    if stdout.is_terminal() {
        return Err("status writes the receipt, a binary file, to standard output; redirect it, \
                    for example: tactiq-stop status > /tmp/stop-status.tqsr"
            .into());
    }
    let work = work_dir()?;
    let _lock = admin_lock(&work)?;
    let scratch = Scratch::new(&work)?;
    let owned = Owned::load(&scratch.0)?;
    let tpm = Real { scratch: &scratch.0 };
    let receipt = core::status(&tpm, &owned.ctx(), &nonce)?;
    let rec = core::record_of(&receipt)?;
    stdout
        .write_all(&receipt)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("write the receipt to standard output: {e}"))?;
    eprintln!(
        "status receipt: stop counter {}, {:?}, {} bytes{}",
        rec.stop_epoch,
        rec.state,
        receipt.len(),
        if nonce.is_empty() { "" } else { ", bound to the given nonce" }
    );
    Ok(())
}

/// Stop the agent. Needs nothing but the counter: no key, no device
/// identity, so a broken or missing release never keeps anyone from stopping.
fn cmd_trip() -> Result<(), String> {
    admin(|tpm| core::trip(tpm), State::Stopped)
}

/// Lift a stop, with the operator's release for the next epoch.
fn cmd_recover() -> Result<(), String> {
    let device_id = read_device_id(Path::new(KEYS_DIR))?;
    let operator_key = load_operator_key()?;
    let lift = Lift { device_id: &device_id, operator_key: &operator_key, release: &RELEASE };
    admin(|tpm| core::recover(tpm, &lift), State::Running)
}

fn admin(f: impl Fn(&dyn StopTpm) -> Result<Transition, TransitionError>, want: State) -> Result<(), String> {
    let work = work_dir()?;
    let _lock = admin_lock(&work)?;
    attest_tpm::verify_stop_counter()?;
    // Read and increment go through tpm2-tools' standard output; nothing is
    // written to the scratch path, so none is created.
    let tpm = Real { scratch: &work };
    match f(&tpm) {
        Ok(Transition::Changed { from, to }) => {
            println!("stop counter {from} -> {to}: {:?}", core::state_of(to))
        }
        Ok(Transition::AlreadyThere { at }) => {
            println!("stop counter {at}: already {:?}, nothing done", core::state_of(at))
        }
        Err(e) => return Err(describe_failure(&e)),
    }
    confirm_through_service(want)
}

/// Make an operator failure impossible to misread. An odd counter is a stop;
/// an even one is running only with a valid release for that value, which a
/// failure message cannot vouch for, so it says so.
fn describe_failure(e: &TransitionError) -> String {
    match e.now {
        Some(c) if core::state_of(c) == State::Stopped => {
            format!("{}\nTHE AGENT IS NOW Stopped (stop counter {c})", e.message)
        }
        Some(c) => format!(
            "{}\nSTOP COUNTER {c} IS EVEN: THE AGENT RUNS ONLY IF A VALID OPERATOR RELEASE NAMES {c}, \
             OTHERWISE IT IS STOPPED",
            e.message
        ),
        None => format!("{}\nTHE AGENT'S STATE IS UNKNOWN: the counter could not be read", e.message),
    }
}

/// Ask the running service what it now answers. The counter is the truth,
/// but this catches a service that is not looking at it.
fn confirm_through_service(want: State) -> Result<(), String> {
    let mut s = match UnixStream::connect(LISTEN) {
        Ok(s) => s,
        Err(_) => {
            println!(
                "service not reachable on {LISTEN}; while it is down the gateway denies every call (failureMode deny)"
            );
            return Ok(());
        }
    };
    s.set_read_timeout(Some(Duration::from_secs(15))).map_err(|e| e.to_string())?;
    s.write_all(b"POST /tactiq-stop/probe HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
        .map_err(|e| format!("probe: {e}"))?;
    let mut out = Vec::new();
    s.read_to_end(&mut out).map_err(|e| format!("probe: {e}"))?;
    let code = String::from_utf8_lossy(out.get(9..12).unwrap_or(b"???")).to_string();
    match (want, code.as_str()) {
        (State::Stopped, "403") => {
            println!("service confirms: calls are refused");
            Ok(())
        }
        (State::Running, "200") => {
            println!("service confirms: calls pass");
            Ok(())
        }
        (State::Stopped, "200") => Err("THE SERVICE STILL ANSWERS 200: tool calls are NOT stopped".into()),
        (_, c) => Err(format!("service answered {c}, not what {want:?} should give")),
    }
}

/// The verifier nonce of this boot, or none. A missing file is no nonce; a
/// malformed one is reported and ignored here, because nothing on the stop
/// path may wait on it: receipts are then written without a nonce, and a
/// verifier that asked for one rejects them as not fresh.
fn boot_nonce() -> Vec<u8> {
    let p = Path::new(NONCE_FILE);
    let raw = match crate::port::read_bounded(p, 129) {
        Ok(Some(b)) => b,
        Ok(None) => return Vec::new(),
        Err(e) => {
            eprintln!("tactiq-stop: nonce ignored: {e}");
            return Vec::new();
        }
    };
    let body = raw.strip_suffix(b"\n").unwrap_or(&raw);
    match std::str::from_utf8(body).map_err(|_| "not ASCII".to_string()).and_then(hex_decode) {
        Ok(n) => match attest_stop::check_nonce(&n) {
            Ok(()) => n,
            Err(e) => {
                eprintln!("tactiq-stop: nonce in {NONCE_FILE} ignored: {e}");
                Vec::new()
            }
        },
        Err(e) => {
            eprintln!("tactiq-stop: nonce in {NONCE_FILE} ignored: {e}");
            Vec::new()
        }
    }
}

/// Write a status receipt, bound to the boot's nonce, under `RECEIPTS`, named
/// by the counter and what caused it. Never overwrites: a second receipt for
/// the same counter and cause gets a suffix.
fn write_receipt(cause: &str) -> Result<PathBuf, String> {
    let nonce = boot_nonce();
    let work = work_dir()?;
    let _lock = admin_lock(&work)?;
    let scratch = Scratch::new(&work)?;
    let owned = Owned::load(&scratch.0)?;
    let tpm = Real { scratch: &scratch.0 };
    let receipt = core::status(&tpm, &owned.ctx(), &nonce)?;
    let rec = core::record_of(&receipt)?;
    let dir = Path::new(RECEIPTS);
    for n in 0..1000u32 {
        let name = if n == 0 {
            format!("{:020}-{cause}.tqsr", rec.stop_epoch)
        } else {
            format!("{:020}-{cause}-{n}.tqsr", rec.stop_epoch)
        };
        let p = dir.join(name);
        match fs::OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(mut f) => {
                f.write_all(&receipt)
                    .and_then(|()| f.sync_all())
                    .map_err(|e| format!("write {}: {e}", p.display()))?;
                return Ok(p);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create {}: {e}", p.display())),
        }
    }
    Err(format!("{RECEIPTS}: no free name for counter {}", rec.stop_epoch))
}

fn note_receipt(cause: &str) {
    match write_receipt(cause) {
        Ok(p) => eprintln!("tactiq-stop: status receipt {}", p.display()),
        Err(e) => eprintln!("tactiq-stop: no status receipt ({cause}): {e}"),
    }
}

/// Trip until the counter says stopped. A press is an order to stop: if the
/// TPM or the lock is busy, try again rather than drop it. While this loops
/// the gateway still asks the service, which denies whenever it cannot read
/// a running state.
fn trip_until_done(why: &str) {
    loop {
        match admin(|tpm| core::trip(tpm), State::Stopped) {
            Ok(()) => {
                eprintln!("tactiq-stop: stopped ({why})");
                return;
            }
            Err(e) => {
                eprintln!("tactiq-stop: trip ({why}) failed, retrying: {e}");
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

/// Watch the physical stop input. Every press trips. A missing or failing
/// input trips too, then this exits with an error so systemd restarts it.
fn cmd_watch_input() -> Result<(), String> {
    let dev = match input::find_device(Path::new("/sys"), input::DEVICE_NAME) {
        Ok(d) => d,
        Err(e) => {
            trip_until_done("stop input missing");
            return Err(e);
        }
    };
    let mut f = match File::open(&dev) {
        Ok(f) => f,
        Err(e) => {
            trip_until_done("stop input cannot be opened");
            return Err(format!("open {}: {e}", dev.display()));
        }
    };
    note_receipt("boot");
    match input::key_held(&f) {
        Ok(true) => {
            trip_until_done("stop input held");
            note_receipt("input");
        }
        Ok(false) => {}
        Err(e) => {
            trip_until_done("stop input state unreadable");
            return Err(format!("{}: {e}", dev.display()));
        }
    }
    eprintln!("tactiq-stop: watching {} ({})", dev.display(), input::DEVICE_NAME);
    let why = input::watch(&mut f, || {
        trip_until_done("stop input pressed");
        note_receipt("input");
    });
    trip_until_done("stop input lost");
    Err(why)
}

/// Install the operator's release from `dir` and lift the stop. The release
/// is checked against this device, the operator key on the dm-verity root and
/// the epoch the counter would move to before anything is written, so media
/// with no release, a stale one or a forged one change nothing and leave the
/// agent stopped. `recover` then checks it again under the lock.
fn cmd_recover_from(dir: &Path) -> Result<(), String> {
    let src_rec = dir.join(MEDIA_RECORD);
    let src_sig = dir.join(MEDIA_SIG);
    let rec = crate::port::read_bounded(&src_rec, crate::release::MAX_RECORD)?
        .ok_or_else(|| format!("no {} on the operator media; nothing was changed", src_rec.display()))?;
    let sig = crate::port::read_bounded(&src_sig, crate::release::MAX_SIG)?
        .ok_or_else(|| format!("no {} on the operator media; nothing was changed", src_sig.display()))?;
    let device_id = read_device_id(Path::new(KEYS_DIR))?;
    let operator_key = load_operator_key()?;
    let work = work_dir()?;
    let at = {
        let _lock = admin_lock(&work)?;
        attest_tpm::verify_stop_counter()?;
        Real { scratch: &work }.read_counter()?
    };
    let target = if core::state_of(at) == State::Running { at } else { at + 1 };
    crate::release::check(&operator_key, &rec, &sig, &device_id, target)
        .map_err(|e| format!("{e} (counter {at}, next running epoch {target}); nothing was changed"))?;
    install(Path::new(RELEASE.sig), &sig)?;
    install(Path::new(RELEASE.record), &rec)?;
    let r = cmd_recover();
    note_receipt("recover");
    r
}

/// Replace `dst` with `data`: a temporary file beside it, synced, then
/// renamed over it, so a power cut leaves the old file or the new one.
fn install(dst: &Path, data: &[u8]) -> Result<(), String> {
    let dir = dst.parent().ok_or("release path has no directory")?;
    let tmp = dst.with_extension("new");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(&tmp)
        .map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(data).and_then(|()| f.sync_all()).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, dst).map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), dst.display()))?;
    File::open(dir).and_then(|d| d.sync_all()).map_err(|e| format!("sync {}: {e}", dir.display()))
}

fn define(args: &[String]) -> Result<(), String> {
    let want = match args {
        [] => State::Stopped,
        [flag, v] if flag == "--initial" && v == "stopped" => State::Stopped,
        [flag, v] if flag == "--initial" && v == "running" => State::Running,
        _ => return Err("define takes --initial stopped|running".into()),
    };
    let work = work_dir()?;
    let _lock = admin_lock(&work)?;
    let nv = attest_tpm::STOP_NV_COUNTER;
    if attest_tpm::nv_defined(nv)? {
        let attrs = attest_tpm::stop_nv_attributes()?;
        attest_tpm::check_stop_attributes(attrs)?;
        if attest_tpm::stop_attributes_written(attrs) {
            return Err(format!("{nv} already defined; use trip or recover to change the state"));
        }
        // An earlier define created the index but its first increment
        // failed: finish it rather than leave an index nothing can read.
        println!("{nv} defined but never written; writing it now");
        attest_tpm::stop_nv_first_write()?;
    } else {
        attest_tpm::stop_nv_define()?;
    }
    attest_tpm::verify_stop_counter()?;
    let tpm = Real { scratch: &work };
    // The TPM chose the first value; its parity is not ours. Set the state
    // the operator asked for, with at most one increment.
    match core::settle(&tpm, want) {
        Ok(Transition::Changed { from, to }) => println!(
            "{nv} defined; started at {from}, moved to {to}: {:?}",
            core::state_of(to)
        ),
        Ok(Transition::AlreadyThere { at }) => {
            println!("{nv} defined at {at}: {:?}", core::state_of(at))
        }
        Err(e) => return Err(describe_failure(&e)),
    }
    if want == State::Running {
        println!("calls pass only with an operator release for that value in {}", RELEASE.record);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! The loop as the gateway sees it: a real Unix stream, the fake TPM.

    use super::*;
    use crate::port::fake::{Fake, FakeRelease, INDEX_NAME};

    fn ask(tpm: &Fake, raw: &[u8]) -> (u16, Vec<u8>) {
        ask_with(tpm, &FakeRelease::signed("device-A", tpm.counter.get()), raw)
    }

    fn ask_with(tpm: &Fake, rel: &FakeRelease, raw: &[u8]) -> (u16, Vec<u8>) {
        let key = crate::release::testkey::key();
        let (mut s, mut c) = UnixStream::pair().unwrap();
        let raw = raw.to_vec();
        let client = std::thread::spawn(move || {
            c.write_all(&raw).unwrap();
            let mut out = Vec::new();
            c.read_to_end(&mut out).unwrap();
            out
        });
        let ctx = Ctx {
            lift: Lift { device_id: "device-A", operator_key: &key, release: rel },
            device_id: "device-A",
            pcr_spec: PCR_SPEC,
            pcr_alg: 0x000B,
            pcr_bitmap: [0x03, 0x01, 0x00],
            policy_digest: [0x11; 32],
            stop_index_name: &INDEX_NAME,
        };
        handle(&mut s, tpm, &ctx);
        drop(s);
        let out = client.join().unwrap();
        let text = String::from_utf8_lossy(&out);
        let code: u16 = text[9..12].parse().unwrap();
        let split = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        (code, out[split..].to_vec())
    }

    const CALL: &[u8] = b"POST /mcp HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";

    #[test]
    fn running_answers_200() {
        assert_eq!(ask(&Fake::at(2), CALL), (200, Vec::new()));
    }

    #[test]
    fn stopped_answers_403_with_a_receipt_for_this_call() {
        let (code, body) = ask(&Fake::at(3), CALL);
        assert_eq!(code, 403);
        let r = attest_stop::Receipt::parse(&body).unwrap();
        let s = attest_envelope::parse_bundle(&r.bundle).unwrap();
        let rec = attest_stop::StopRecord::parse(s[0].body).unwrap();
        assert_eq!(
            rec.kind,
            attest_stop::Kind::Refusal {
                request_digest: attest_stop::request_digest("POST", "/mcp", b"{}")
            }
        );
    }

    #[test]
    fn even_without_a_release_answers_403_with_a_receipt() {
        let (code, body) = ask_with(&Fake::at(2), &FakeRelease::none(), CALL);
        assert_eq!(code, 403);
        assert!(attest_stop::Receipt::parse(&body).is_ok());
    }

    #[test]
    fn unreadable_release_answers_503_which_is_a_deny() {
        let r = FakeRelease::signed("device-A", 2);
        r.fail.set(true);
        assert_eq!(ask_with(&Fake::at(2), &r, CALL).0, 503);
    }

    #[test]
    fn unreadable_state_answers_503_which_is_a_deny() {
        let t = Fake::at(2);
        t.fail_reads_from.set(Some(1));
        assert_eq!(ask(&t, CALL).0, 503);
    }

    #[test]
    fn moved_counter_answers_503_without_a_receipt() {
        let t = Fake::at(3);
        t.move_before_certify.set(true);
        assert_eq!(ask(&t, CALL), (503, b"stop state unavailable".to_vec()));
    }

    #[test]
    fn malformed_or_extra_input_answers_400_which_is_a_deny() {
        assert_eq!(ask(&Fake::at(2), b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").0, 400);
        let two = b"POST /mcp HTTP/1.1\r\nContent-Length: 0\r\n\r\nGET / HTTP/1.1\r\n\r\n";
        assert_eq!(ask(&Fake::at(2), two).0, 400);
    }

    #[test]
    fn a_silent_client_is_dropped_within_the_deadline() {
        let (mut s, _c) = UnixStream::pair().unwrap();
        let t0 = std::time::Instant::now();
        assert!(http::read_request(&mut s).is_err());
        assert!(t0.elapsed() < http::REQUEST_DEADLINE + Duration::from_secs(1));
    }

    #[test]
    fn serve_takes_only_one_socket_handed_to_this_process() {
        assert!(check_activation(Some("42"), Some("1"), 42).is_ok());
        assert!(check_activation(None, None, 42).is_err(), "started by hand: no socket, no bind");
        assert!(check_activation(Some("41"), Some("1"), 42).is_err(), "inherited from another process");
        assert!(check_activation(Some("x"), Some("1"), 42).is_err());
        assert!(check_activation(Some("42"), Some("2"), 42).is_err());
        assert!(check_activation(Some("42"), Some("0"), 42).is_err());
        assert!(check_activation(Some("42"), None, 42).is_err());
    }

    #[test]
    fn serve_takes_the_socket_only_at_the_fixed_path() {
        assert!(check_listen_path(Some(Path::new(LISTEN))).is_ok());
        assert!(check_listen_path(Some(Path::new("/tmp/tactiq-stop-authz.sock"))).is_err());
        assert!(check_listen_path(None).is_err(), "an unnamed socket");
        assert_eq!(GATEWAY_HOST, format!("unix:{LISTEN}"));
    }

    #[test]
    fn nonce_hex_refuses_non_ascii_without_panicking() {
        assert!(hex_decode("é0").is_err());
        assert!(hex_decode("abc").is_err());
        assert_eq!(hex_decode("00ff").unwrap(), vec![0, 255]);
    }

    #[test]
    fn failure_messages_state_the_agent_state() {
        let e = TransitionError { message: "x".into(), now: Some(6) };
        assert!(describe_failure(&e).contains("RUNS ONLY IF A VALID OPERATOR RELEASE NAMES 6"));
        let e = TransitionError { message: "x".into(), now: Some(7) };
        assert!(describe_failure(&e).contains("THE AGENT IS NOW Stopped"));
        let e = TransitionError { message: "x".into(), now: None };
        assert!(describe_failure(&e).contains("UNKNOWN"));
    }
}
