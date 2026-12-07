#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use sarmal::{stamp, HEADER, STAMP};

// Changes one byte of the header of the reference envelope (never the version byte), stamps the
// result again and expects the stage that must refuse it: the epoch lookup for the epoch number,
// the hand-strand check for flag bit 0, and the seal for everything else.
fuzz_target!(|selector: &[u8]| {
    let position = u16::from_le_bytes([
        selector.first().copied().unwrap_or(0),
        selector.get(1).copied().unwrap_or(0),
    ]);
    let offset = 1 + position as usize % (HEADER - 1);
    let mask = selector
        .get(2)
        .copied()
        .filter(|mask| *mask != 0)
        .unwrap_or(1);

    let mut mutated =
        common::REFERENCE_ENVELOPE[..common::REFERENCE_ENVELOPE.len() - STAMP].to_vec();
    mutated[offset] ^= mask;
    let restamped = stamp(mutated);

    let expected = match offset {
        1 if mask & 1 == 1 => "no-hand-strand",
        2..=9 => "no-epoch-key",
        _ => "seal",
    };
    let error = common::cell()
        .open(&restamped)
        .expect_err("restamped header mutation unexpectedly opened");
    assert_eq!(
        error, expected,
        "header byte {offset} xor {mask:#04x} failed at an unexpected stage"
    );
});
