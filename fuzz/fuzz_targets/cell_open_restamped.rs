#![no_main]

mod common;

use libfuzzer_sys::fuzz_target;
use sarmal::{stamp, HEADER, SEAL, STAMP};

fuzz_target!(|selector: &[u8]| {
    let sealed_end = common::REFERENCE_ENVELOPE.len() - STAMP - SEAL;
    let body_len = sealed_end - HEADER;
    let offset = selector.first().copied().unwrap_or(0) as usize % body_len;
    let mask = selector
        .get(1)
        .copied()
        .filter(|mask| *mask != 0)
        .unwrap_or(1);

    let mut mutated =
        common::REFERENCE_ENVELOPE[..common::REFERENCE_ENVELOPE.len() - STAMP].to_vec();
    mutated[HEADER + offset] ^= mask;
    let restamped = stamp(mutated);

    let error = common::cell()
        .open(&restamped)
        .expect_err("restamped ciphertext mutation unexpectedly opened");
    assert_eq!(
        error, "seal",
        "restamped mutation failed at an unexpected stage"
    );
});
