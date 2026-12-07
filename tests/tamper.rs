//! Tampering with the header of a valid envelope. The attacker pays for a new stamp each time,
//! so the change reaches the checks behind the stamp. SPEC: the genome is bound to SHA-256 of
//! the header, and the seal covers header and body, so every change must be refused.
//!
//! Run in release mode (`cargo test --release`): every case stamps and builds a RandomX machine.

use sarmal::*;
use x25519_dalek::StaticSecret;

const HAND: [u8; 32] = [6; 32];
const SECRETS: EpochSecrets = EpochSecrets {
    x25519: [2; 32],
    ml_kem_seed: [7; 64],
};

/// A recipient with fixed secrets. Epochs 1 and 2 hold the same secrets and the same context, so
/// that an envelope moved from one to the other differs in the header only.
fn fixed_cell(hand: Option<[u8; 32]>) -> (Cell, Card) {
    let mut cell = Cell::from_secret([1; 32]);
    cell.hand_strand = hand;
    let card = cell.open_epoch(1, [5; 32], Some(SECRETS));
    cell.open_epoch(2, [5; 32], Some(SECRETS));
    (cell, card)
}

fn fixed_lock(message: &[u8], card: &Card) -> Vec<u8> {
    let ephemeral = StaticSecret::from([3; 32]);
    lock_with(message, card, &ephemeral, [4; 16], [8; 32])
        .unwrap()
        .0
}

/// Removes the stamp, applies the change and stamps again.
fn restamp(envelope: &[u8], change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut e = envelope[..envelope.len() - STAMP].to_vec();
    change(&mut e);
    stamp(e)
}

/// The changed envelope passes the stamp and is then refused with `expected`.
fn refused(cell: &Cell, envelope: &[u8], expected: &str, what: &str) {
    assert!(stamp_holds(envelope), "{what}: the new stamp does not hold");
    assert_eq!(cell.open(envelope), Err(expected), "{what}");
}

/// Flag bits 1 to 7 mean nothing today, but they are part of the header: setting any of them
/// changes the genome, and the envelope is refused at the seal.
#[test]
fn unused_flag_bits_are_bound() {
    let (cell, card) = fixed_cell(None);
    let good = fixed_lock(b"flags", &card);
    assert_eq!(cell.open(&good).unwrap(), b"flags");
    for bit in 1..8 {
        let bad = restamp(&good, |e| e[1] ^= 1 << bit);
        refused(&cell, &bad, "seal", &format!("flag bit {bit}"));
    }
}

/// The hand-strand flag cannot be switched on or off by an attacker, whether or not the
/// recipient holds a hand strand.
#[test]
fn the_hand_strand_flag_is_bound() {
    let (plain_cell, plain_card) = fixed_cell(None);
    let (hand_cell, hand_card) = fixed_cell(Some(HAND));
    let without = fixed_lock(b"no hand strand", &plain_card);
    let with = fixed_lock(b"hand strand", &hand_card);
    assert_eq!(without[1], 0);
    assert_eq!(with[1], 1);
    assert_eq!(hand_cell.open(&with).unwrap(), b"hand strand");

    let switched_on = restamp(&without, |e| e[1] |= 1);
    refused(
        &plain_cell,
        &switched_on,
        "no-hand-strand",
        "flag set, no strand held",
    );
    refused(&hand_cell, &switched_on, "seal", "flag set, strand held");

    let switched_off = restamp(&with, |e| e[1] &= !1);
    refused(
        &hand_cell,
        &switched_off,
        "seal",
        "flag cleared, strand held",
    );
    refused(
        &plain_cell,
        &switched_off,
        "seal",
        "flag cleared, no strand held",
    );
}

/// The sender's ephemeral key. X25519 ignores the top bit of the last byte, so flipping it
/// leaves strands 1 and 2 unchanged: only the binding of the header to the genome refuses it.
#[test]
fn the_ephemeral_key_is_bound() {
    let (cell, card) = fixed_cell(None);
    let good = fixed_lock(b"ephemeral", &card);
    for at in [10usize, 25, 41] {
        let bad = restamp(&good, |e| e[at] ^= 1);
        refused(&cell, &bad, "seal", &format!("ephemeral key, byte {at}"));
    }
    let top_bit = restamp(&good, |e| e[41] ^= 0x80);
    refused(
        &cell,
        &top_bit,
        "seal",
        "ephemeral key, the bit X25519 ignores",
    );
    let zero_point = restamp(&good, |e| e[10..42].fill(0));
    refused(
        &cell,
        &zero_point,
        "seal",
        "ephemeral key replaced by the zero point",
    );
}

/// The salt and the epoch number are public header fields with no key behind them; they are
/// bound through the header hash alone.
#[test]
fn the_salt_and_the_epoch_are_bound() {
    let (cell, card) = fixed_cell(None);
    let good = fixed_lock(b"salt and epoch", &card);
    for at in [42usize, 50, 57] {
        let bad = restamp(&good, |e| e[at] ^= 1);
        refused(&cell, &bad, "seal", &format!("salt, byte {at}"));
    }
    // Epoch 2 has the same secrets and context as epoch 1: nothing but the header differs.
    let moved = restamp(&good, |e| e[2..10].copy_from_slice(&2u64.to_le_bytes()));
    refused(
        &cell,
        &moved,
        "seal",
        "moved to an epoch with the same keys",
    );
    let unknown = restamp(&good, |e| e[2..10].copy_from_slice(&3u64.to_le_bytes()));
    refused(&cell, &unknown, "no-epoch-key", "moved to an unknown epoch");
}

/// SPEC "Opening": ML-KEM rejects implicitly. A changed ciphertext is not an error of its own;
/// it yields an unrelated strand 3 and the envelope is refused at the seal.
#[test]
fn a_changed_ml_kem_ciphertext_is_refused_at_the_seal() {
    let (cell, card) = fixed_cell(None);
    let good = fixed_lock(b"ciphertext", &card);
    for at in [58usize, 600, HEADER - 1] {
        let bad = restamp(&good, |e| e[at] ^= 1);
        refused(
            &cell,
            &bad,
            "seal",
            &format!("ML-KEM ciphertext, byte {at}"),
        );
    }
    let zeroed = restamp(&good, |e| e[58..HEADER].fill(0));
    refused(&cell, &zeroed, "seal", "ML-KEM ciphertext of zero bytes");
}

/// Cutting a padding block off the body, adding one, or changing the seal itself.
#[test]
fn a_changed_length_or_seal_is_refused() {
    let (cell, card) = fixed_cell(None);
    let good = fixed_lock(&[0x61; 70], &card); // two padding blocks
    let sealed_end = good.len() - STAMP - SEAL;

    let cut = restamp(&good, |e| {
        e.drain(sealed_end - PAD..sealed_end);
    });
    refused(&cell, &cut, "seal", "one block cut off the body");
    let grown = restamp(&good, |e| {
        e.splice(sealed_end..sealed_end, [0u8; PAD]);
    });
    refused(&cell, &grown, "seal", "one block added to the body");
    let other_seal = restamp(&good, |e| e[sealed_end] ^= 1);
    refused(&cell, &other_seal, "seal", "first byte of the seal");

    // Without a new stamp none of this gets as far as a machine.
    let mut unstamped = good.clone();
    unstamped[1] ^= 2;
    assert_eq!(cell.open(&unstamped), Err("stamp"));
}
