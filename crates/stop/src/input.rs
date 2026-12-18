//! The physical stop input: a button or jumper on the board.
//!
//! The device tree gives the line to the kernel's gpio-keys driver as one key,
//! KEY_STOP, on an input device named `tactiq-stop-input` (on the reference
//! board GPIO1_B3, header pin 7, pulled up, ground on pin 9). The kernel holds
//! the line: no process can request it or drive it through the GPIO character
//! device, and with uinput not built no process can make that input device
//! report a key. A press reaches this service as an input event.
//!
//! What a press does is `trip`: the counter moves to the next odd value and
//! the gateway refuses every call that starts after it. Nothing here lifts a
//! stop; that takes the operator's signed release (release.rs).
//!
//! The rule is that of an emergency stop: losing the stop channel is a stop.
//! If the input device is missing, cannot be opened, or stops delivering
//! events, the watcher trips and exits with an error, and systemd restarts it.

use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// Name of the input device the device tree creates.
pub const DEVICE_NAME: &str = "tactiq-stop-input";

const EV_KEY: u16 = 0x01;
const KEY_STOP: u16 = 128;
/// KEY_MAX from input-event-codes.h; the key state bitmap has this many bits.
const KEY_MAX: usize = 0x2ff;
const KEY_BITS_LEN: usize = KEY_MAX / 8 + 1;

/// Size of `struct input_event` on a 64-bit kernel: a 16-byte timeval, type,
/// code, value. The service is built for the board's aarch64 only.
pub const EVENT_LEN: usize = 24;
const _: () = assert!(std::mem::size_of::<libc::input_event>() == EVENT_LEN);

/// The event node of the device named `name`, found through sysfs
/// (`<sys>/class/input/eventN/device/name`). Exactly one match, or an error:
/// two devices with the stop input's name is not a state to guess in.
pub fn find_device(sys: &Path, name: &str) -> Result<PathBuf, String> {
    let dir = sys.join("class/input");
    let mut found = Vec::new();
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
    for e in entries.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        if !n.starts_with("event") || !n[5..].bytes().all(|b| b.is_ascii_digit()) || n.len() == 5 {
            continue;
        }
        let p = e.path().join("device/name");
        if let Ok(s) = std::fs::read_to_string(&p) {
            if s.strip_suffix('\n').unwrap_or(&s) == name {
                found.push(n);
            }
        }
    }
    match found.as_slice() {
        [one] => Ok(PathBuf::from("/dev/input").join(one)),
        [] => Err(format!("no input device named {name:?} under {}", dir.display())),
        many => Err(format!("{} input devices named {name:?}: {many:?}", many.len())),
    }
}

/// Whether the stop key is held now, from the kernel's key state (EVIOCGKEY).
/// Needed because gpio-keys reports the state only when the device is first
/// opened; if another reader had it open, a key held since boot sends no event.
pub fn key_held(f: &File) -> Result<bool, String> {
    let mut bits = [0u8; KEY_BITS_LEN];
    // EVIOCGKEY(len) = _IOC(_IOC_READ, 'E', 0x18, len)
    let req = (2u64 << 30) | ((KEY_BITS_LEN as u64) << 16) | (0x45 << 8) | 0x18;
    // SAFETY: the kernel writes at most KEY_BITS_LEN bytes into `bits`, the
    // length encoded in the request; `f` is an open input event device.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), req as _, bits.as_mut_ptr()) };
    if r < 0 {
        return Err(format!("EVIOCGKEY: {}", std::io::Error::last_os_error()));
    }
    Ok(bits[KEY_STOP as usize / 8] & (1 << (KEY_STOP % 8)) != 0)
}

/// One event, as the kernel writes it.
#[derive(Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: u16,
    pub code: u16,
    pub value: i32,
}

pub fn parse_event(b: &[u8; EVENT_LEN]) -> Event {
    Event {
        kind: u16::from_ne_bytes([b[16], b[17]]),
        code: u16::from_ne_bytes([b[18], b[19]]),
        value: i32::from_ne_bytes([b[20], b[21], b[22], b[23]]),
    }
}

/// A press or auto-repeat of the stop key. A release (value 0) stops nothing
/// and lifts nothing.
pub fn is_press(e: &Event) -> bool {
    e.kind == EV_KEY && e.code == KEY_STOP && (e.value == 1 || e.value == 2)
}

/// Read events until the source ends or fails, calling `on_press` for each
/// press. Returns why it stopped: an input device never ends by itself, so
/// any return is a lost stop channel.
pub fn watch(src: &mut impl Read, mut on_press: impl FnMut()) -> String {
    let mut buf = [0u8; EVENT_LEN];
    loop {
        match src.read_exact(&mut buf) {
            Ok(()) => {
                if is_press(&parse_event(&buf)) {
                    on_press();
                }
            }
            Err(e) => return format!("reading the stop input: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: u16, code: u16, value: i32) -> [u8; EVENT_LEN] {
        let mut b = [0u8; EVENT_LEN];
        b[16..18].copy_from_slice(&kind.to_ne_bytes());
        b[18..20].copy_from_slice(&code.to_ne_bytes());
        b[20..24].copy_from_slice(&value.to_ne_bytes());
        b
    }

    #[test]
    fn only_a_press_or_repeat_of_the_stop_key_counts() {
        assert!(is_press(&parse_event(&ev(EV_KEY, KEY_STOP, 1))));
        assert!(is_press(&parse_event(&ev(EV_KEY, KEY_STOP, 2))));
        assert!(!is_press(&parse_event(&ev(EV_KEY, KEY_STOP, 0))), "release");
        assert!(!is_press(&parse_event(&ev(EV_KEY, 129, 1))), "another key");
        assert!(!is_press(&parse_event(&ev(0, KEY_STOP, 1))), "EV_SYN");
    }

    #[test]
    fn each_press_trips_and_the_end_of_input_is_reported() {
        let mut s = Vec::new();
        for e in [ev(EV_KEY, KEY_STOP, 1), ev(0, 0, 0), ev(EV_KEY, KEY_STOP, 0), ev(EV_KEY, KEY_STOP, 1)] {
            s.extend_from_slice(&e);
        }
        s.extend_from_slice(&[0u8; 7]); // a torn event at the end
        let mut n = 0;
        let why = watch(&mut s.as_slice(), || n += 1);
        assert_eq!(n, 2);
        assert!(why.contains("reading the stop input"), "{why}");
    }

    fn fake_sys(tag: &str, devs: &[(&str, &str)]) -> PathBuf {
        let d = std::env::temp_dir().join(format!("stop-sys-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (ev, name) in devs {
            let p = d.join("class/input").join(ev).join("device");
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("name"), format!("{name}\n")).unwrap();
        }
        std::fs::create_dir_all(d.join("class/input")).unwrap();
        d
    }

    #[test]
    fn the_device_is_found_by_name_and_only_if_unique() {
        let d = fake_sys("one", &[("event0", "rk805 pwrkey"), ("event3", DEVICE_NAME), ("mouse0", DEVICE_NAME)]);
        assert_eq!(find_device(&d, DEVICE_NAME).unwrap(), PathBuf::from("/dev/input/event3"));
        let none = fake_sys("none", &[("event0", "rk805 pwrkey"), ("event1", "tactiq-stop-input-x")]);
        assert!(find_device(&none, DEVICE_NAME).is_err());
        let two = fake_sys("two", &[("event1", DEVICE_NAME), ("event2", DEVICE_NAME), ("event9", "x")]);
        assert!(find_device(&two, DEVICE_NAME).unwrap_err().contains("2 input devices"));
    }
}
