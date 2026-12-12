//! Exact boundaries. Each test here answers a mutant that cargo-mutants reported as "missed":
//! a small change to src/lib.rs (a `<` into a `<=`, a `-` into a `+`) that no test noticed.
//! The comment on each test names the change it catches.

use sarmal::*;

/// The smallest length the opening code accepts as well-formed (SPEC "Envelope").
const MINIMUM: usize = HEADER + PAD + SEAL + STAMP;

/// `one_time_card`: `| (1 << 63)` changed into `&` or `^`. With `&` the identifier is 0 or 2^63
/// and the cards collide; with `^` the top bit is set only half the time.
#[test]
fn one_time_identifiers_have_the_top_bit_and_differ() {
    let mut cell = Cell::from_secret([1; 32]);
    let ids: Vec<u64> = (0..32).map(|_| cell.one_time_card([5; 32]).epoch).collect();
    for id in &ids {
        assert_eq!(id >> 63, 1, "identifier {id:#018x} lacks the top bit");
        assert_ne!(id << 1, 0, "identifier {id:#018x} has no random bits");
    }
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        unique.len(),
        ids.len(),
        "two one-time cards share an identifier"
    );
    assert_eq!(cell.epochs.len(), ids.len());
}

/// `genome_of`: `len < MINIMUM` changed into `<=`. An envelope of exactly the minimum length is
/// well-formed and goes on to the stamp check; one byte less is refused as `format`.
#[test]
fn genome_of_accepts_exactly_the_minimum_length() {
    let mut cell = Cell::from_secret([1; 32]);
    cell.open_epoch(1, [5; 32], None);
    assert_eq!(MINIMUM, 1250);
    assert_eq!(cell.genome_of(&vec![VERSION; MINIMUM]), Err("stamp"));
    assert_eq!(cell.genome_of(&vec![VERSION; MINIMUM - 1]), Err("format"));
    assert_eq!(cell.open(&vec![VERSION; MINIMUM]), Err("stamp"));
}

/// `open_with`: `len < MINIMUM` changed into `<=`, or a `+` in the sum changed into `-`.
/// Exactly the minimum reaches the seal check; one byte less is refused as `format` before it.
#[test]
fn open_with_accepts_exactly_the_minimum_length() {
    let mut locks = Locks::from_genome(&[0; 32]);
    assert_eq!(open_with(&vec![0u8; MINIMUM], &mut locks), Err("seal"));
    assert_eq!(
        open_with(&vec![0u8; MINIMUM - 1], &mut locks),
        Err("format")
    );
    assert_eq!(open_with(&[], &mut locks), Err("format"));
}

/// `stamp_holds`: `len < STAMP` changed into `<=`. Eight bytes are a stamp over an empty body,
/// and `stamp` can produce one that holds.
#[test]
fn a_stamp_over_nothing_holds() {
    let only_a_stamp = stamp(Vec::new());
    assert_eq!(only_a_stamp.len(), STAMP);
    assert!(stamp_holds(&only_a_stamp));
    assert!(!stamp_holds(&only_a_stamp[..STAMP - 1]));
    assert!(!stamp_holds(&[]));
}

/// `unpad`: `len < 4` changed into `<=` or `==`. Four zero bytes are a length field of 0 with
/// nothing after it: an empty message. Fewer than four bytes are refused, not read.
#[test]
fn unpad_reads_a_bare_length_field() {
    assert_eq!(unpad(vec![0, 0, 0, 0]), Ok(Vec::new()));
    for n in 0..4 {
        assert_eq!(unpad(vec![0; n]), Err("padding"), "{n} bytes");
    }
    assert_eq!(
        unpad(vec![1, 0, 0, 0]),
        Err("padding"),
        "length 1, nothing follows"
    );
}

/// `unpad`: `n > len - 4` with the `-` changed into `+`. A length field that is larger than what
/// follows, by as little as one byte, is refused instead of read past the end.
#[test]
fn unpad_refuses_a_length_larger_than_what_follows() {
    for claimed in [60u32, 61, 64, 67, 68, 69, 1000, u32::MAX] {
        let mut v = claimed.to_le_bytes().to_vec();
        v.resize(PAD, 0x61);
        let result = unpad(v);
        if claimed == 60 {
            assert_eq!(result, Ok(vec![0x61; 60]), "exactly what follows");
        } else {
            assert_eq!(
                result,
                Err("padding"),
                "length field {claimed}, 60 bytes follow"
            );
        }
    }
}

/// Issue #41: the length field is 4 bytes, so a message of 2^32 bytes or more would come back
/// truncated. Locking refuses it. Checked on the length alone: a real 4 GiB message is too much
/// memory for a test.
#[test]
fn the_longest_message_fits_the_length_field_and_no_longer_one_does() {
    assert_eq!(MAX_MESSAGE, (1u64 << 32) - 1);
    assert!(message_fits(0));
    assert!(message_fits(PAD));
    assert!(message_fits(MAX_MESSAGE as usize));
    #[cfg(target_pointer_width = "64")]
    {
        assert!(!message_fits(MAX_MESSAGE as usize + 1));
        assert!(!message_fits(usize::MAX));
    }
    let m = vec![7u8; 61];
    assert_eq!(unpad(pad(&m)), Ok(m), "a short message still round-trips");
}
