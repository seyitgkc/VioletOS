//! P5 high-resolution finger reports for the pinned TXD ILI9883C firmware.
//! The loader publishes these two words only after a verified RAM boot.
use super::{Contact, TouchFrame, TouchState, X_MAX, Y_MAX};

const REPORT: usize = 72;
const PREFIX: usize = 3;
const FINGERS: usize = 10;
const MAX_RAW: u32 = 2047;

pub(super) fn ready(pid: u32, version: u32) -> bool {
    pid >> 16 == 0x9883 && version == 0x8428_0400
}

/// Read one full-duplex report. Reject the whole packet before mutating
/// state, so a bad frame cannot manufacture a lift or a new press.
pub(super) fn sample(
    state: &mut TouchState,
    transfer: impl FnOnce(&[u8], &mut [u8]) -> bool,
) -> Option<TouchFrame> {
    let mut tx = [0; PREFIX + REPORT];
    let mut rx = [0; PREFIX + REPORT];
    tx[0] = 0x83;
    if !transfer(&tx, &mut rx) || rx[1] != 0xa3 {
        return None;
    }
    let report = &rx[PREFIX..];
    if report[0] != 0x5b || report.iter().copied().fold(0u8, u8::wrapping_add) != 0 {
        return None;
    }

    // The AP header selects high resolution and raw coordinates. The first
    // four bytes are the report ID and info. Every slot is X_BE, Y_BE, P.
    let mut contacts: [Contact; FINGERS] = [(0, 0, 0, 0, 0); FINGERS];
    let mut count = 0;
    let mut new_press = false;
    let mut primary_lift = None;
    for (i, slot) in report[4..].chunks_exact(5).take(FINGERS).enumerate() {
        let id = i as u8;
        let old = state.slot_xy[i];
        let x = u16::from_be_bytes([slot[0], slot[1]]) as u32;
        let y = u16::from_be_bytes([slot[2], slot[3]]) as u32;
        contacts[count] = if x == 0xffff && y == 0xffff {
            // Ilitek sends snapshots. Emit a lift exactly once, at the last
            // position of the finger that disappeared.
            let Some((x, y)) = old else { continue };
            if state.active_id == Some(id) {
                primary_lift = Some((x as u32, y as u32));
            }
            (id, x as u32, y as u32, 0, 4)
        } else {
            if x > MAX_RAW || y > MAX_RAW {
                return None;
            }
            let (x, y) = TouchState::clamp_xy(x * X_MAX / MAX_RAW, y * Y_MAX / MAX_RAW);
            let event = match old {
                None => 1,
                Some(last) if last == (x as u16, y as u16) => 3,
                Some(_) => 2,
            };
            new_press |= event == 1;
            (id, x, y, slot[4], event)
        };
        count += 1;
    }
    // An old finger can vanish in the same snapshot that a different one
    // appears. Deliver both edges even if no more reports arrive until UP.
    let handoff = primary_lift.filter(|_| new_press);
    if handoff.is_some() {
        state.active_id = None;
        state.last_down = false;
    }
    let mut frame = state.apply_contacts(contacts[..count].iter().copied());
    frame.handoff_up = handoff.or(frame.handoff_up);
    Some(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(slots: &[(usize, u16, u16)]) -> [u8; 75] {
        let mut rx = [0xff; 75];
        rx[1] = 0xa3;
        rx[3] = 0x5b;
        for &(id, x, y) in slots {
            let start = 7 + id * 5;
            rx[start..start + 2].copy_from_slice(&x.to_be_bytes());
            rx[start + 2..start + 4].copy_from_slice(&y.to_be_bytes());
            rx[start + 4] = 42;
        }
        checksum(&mut rx);
        rx
    }

    fn checksum(rx: &mut [u8; 75]) {
        rx[74] = rx[3..74].iter().fold(0u8, |a, b| a.wrapping_sub(*b));
    }

    fn read(s: &mut TouchState, bytes: [u8; 75]) -> Option<TouchFrame> {
        sample(s, |tx, rx| {
            assert_eq!(tx.len(), 75);
            assert_eq!(tx[0], 0x83);
            assert_eq!(&tx[1..], &[0; 74]);
            rx.copy_from_slice(&bytes);
            true
        })
    }

    #[test]
    fn requires_live_loader_handoff_for_this_firmware() {
        assert!(ready(0x9883_1234, 0x8428_0400));
        assert!(!ready(0, 0));
        assert!(!ready(0x9882_1234, 0x8428_0400));
        assert!(!ready(0x9883_1234, 0x8428_0401));
    }

    #[test]
    fn maps_raw_endpoints_and_emits_one_lift_at_the_last_position() {
        let mut s = TouchState::new();
        let first = read(&mut s, wire(&[(9, 0, 0)])).unwrap();
        assert_eq!(
            (first.primary_id, first.x, first.y, first.down),
            (9, 0, 0, true)
        );
        assert_eq!((first.slots[0].ev, first.slots[0].p), (1, 42));
        let drag = read(&mut s, wire(&[(9, 2047, 2047)])).unwrap();
        assert_eq!((drag.x, drag.y, drag.slots[0].ev), (719, 1599, 2));
        let up = read(&mut s, wire(&[])).unwrap();
        assert!(!up.down && !up.any_down);
        assert_eq!((up.x, up.y, up.slots[0].ev), (719, 1599, 4));
        assert_eq!(read(&mut s, wire(&[])).unwrap().count, 0);
    }

    #[test]
    fn corrupt_reports_leave_every_slot_and_the_primary_unchanged() {
        let mut s = TouchState::new();
        let good = wire(&[(0, 1024, 512)]);
        let before = read(&mut s, good).unwrap();
        assert_eq!((before.x, before.y), (360, 400));
        let mut no_ack = wire(&[]);
        no_ack[1] = 0;
        let mut wrong_id = wire(&[]);
        wrong_id[3] = 0x5a;
        checksum(&mut wrong_id);
        let mut bad_tail = wire(&[]);
        bad_tail[72] ^= 1;
        assert!(sample(&mut s, |_, _| false).is_none());
        for bad in [
            no_ack,
            wrong_id,
            bad_tail,
            wire(&[(9, 0xffff, 12)]),
            wire(&[(0, 9, 9), (9, 2048, 1)]),
        ] {
            assert!(read(&mut s, bad).is_none());
        }
        let after = read(&mut s, good).unwrap();
        assert_eq!(
            (after.primary_id, after.count, after.slots[0].ev),
            (0, 1, 3)
        );
    }

    #[test]
    fn stationary_finger_yields_to_a_tap_and_stays_suppressed() {
        let mut s = TouchState::new();
        let first = read(&mut s, wire(&[(8, 240, 700)])).unwrap();
        let tap = read(&mut s, wire(&[(0, 1024, 512), (8, 240, 700)])).unwrap();
        assert_eq!(tap.handoff_up, Some((first.x, first.y)));
        assert_eq!((tap.primary_id, tap.count), (0, 2));
        let lift = read(&mut s, wire(&[(8, 240, 700)])).unwrap();
        assert!(!lift.down && lift.any_down);
        assert!(!read(&mut s, wire(&[(8, 240, 700)])).unwrap().down);
    }

    #[test]
    fn simultaneous_lift_and_new_contact_keep_both_edges() {
        let mut s = TouchState::new();
        read(&mut s, wire(&[(4, 1024, 512)])).unwrap();
        let f = read(&mut s, wire(&[(2, 200, 900)])).unwrap();
        assert_eq!(f.handoff_up, Some((360, 400)));
        assert!(f.down && f.any_down);
        assert_eq!((f.primary_id, f.slots[0].ev, f.slots[1].ev), (2, 1, 4));
    }

    #[test]
    fn tracks_all_ten_ids_while_respecting_the_service_slot_limit() {
        let mut s = TouchState::new();
        let ten: Vec<_> = (0..10).map(|id| (id, 100, 200)).collect();
        let f = read(&mut s, wire(&ten)).unwrap();
        assert_eq!(f.count, super::super::MAX_MT);
        let f = read(&mut s, wire(&ten[9..])).unwrap();
        assert_eq!((f.slots[0].id, f.slots[0].ev), (9, 3));
        assert!(f.any_down);
    }
}
