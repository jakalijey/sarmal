//! Properties of Sarmal, each checked on many random inputs.
//!
//! These are not proofs. Each test states a property the construction should have and tries to
//! falsify it with random inputs; a failure prints the input that broke it. Run them in release
//! mode (`cargo test --release`): every lock builds a RandomX machine.

use sarmal::*;
use x25519_dalek::StaticSecret;

/// A small deterministic generator, seeded from the operating system, so that a failure can be
/// reported with the input that caused it.
struct Rng(u64);
impl Rng {
    fn new() -> Rng {
        Rng(u64::from_le_bytes(random32()[..8].try_into().unwrap()) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn key(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }
}

// ---- cheap properties: thousands of cases --------------------------------------------------

/// unpad(pad(m)) == m for every message, and the padded length is a positive multiple of PAD.
#[test]
fn padding_round_trips() {
    let mut r = Rng::new();
    for _ in 0..5_000 {
        let n = r.below(700) as usize;
        let m = r.bytes(n);
        let p = pad(&m);
        assert!(!p.is_empty() && p.len() % PAD == 0, "pad length {} for message of {}", p.len(), m.len());
        assert_eq!(unpad(p).unwrap(), m, "message of {} bytes", m.len());
    }
}

/// Room B is a permutation: decrypting with the same key gives the input back.
#[test]
fn room_b_inverts() {
    let mut r = Rng::new();
    for _ in 0..2_000 {
        let k = r.key();
        let n = PAD * (1 + r.below(8) as usize);
        let v = r.bytes(n);
        assert_eq!(room_b(&k, room_b(&k, v.clone(), false), true), v);
    }
}

/// Room B with a different key does not give the input back.
#[test]
fn room_b_needs_its_key() {
    let mut r = Rng::new();
    for _ in 0..2_000 {
        let (k, other) = (r.key(), r.key());
        let v = r.bytes(PAD * 2);
        assert_ne!(room_b(&other, room_b(&k, v.clone(), false), true), v);
    }
}

/// Any `threshold` of `count` gate shares give the secret back.
#[test]
fn any_threshold_shares_join() {
    let mut r = Rng::new();
    for _ in 0..1_000 {
        let secret = r.key();
        let count = 2 + r.below(7) as u8; // 2..=8
        let threshold = 2 + r.below(count as u64 - 1) as u8; // 2..=count
        let mut shares = split_gates(&secret, count, threshold);
        // a random subset of exactly `threshold` shares
        for i in (1..shares.len()).rev() {
            shares.swap(i, r.below(i as u64 + 1) as usize);
        }
        shares.truncate(threshold as usize);
        assert_eq!(join_gates(&shares), secret, "{threshold} of {count}");
    }
}

/// Fewer than `threshold` shares do not give the secret back.
#[test]
fn fewer_shares_do_not_join() {
    let mut r = Rng::new();
    for _ in 0..1_000 {
        let secret = r.key();
        let shares = split_gates(&secret, 5, 3);
        let a = r.below(5) as usize;
        let b = (a + 1 + r.below(4) as usize) % 5;
        assert_ne!(join_gates(&[shares[a], shares[b]]), secret);
    }
}

/// Introductions combine the same way whatever order the parts come in.
#[test]
fn introductions_ignore_order() {
    let mut r = Rng::new();
    for _ in 0..1_000 {
        let mut parts: Vec<[u8; 32]> = (0..2 + r.below(4)).map(|_| r.key()).collect();
        let a = combine_introductions(&parts);
        parts.reverse();
        assert_eq!(combine_introductions(&parts), a);
    }
}

/// A seal holds for its own data and fails when one byte of the data changes.
#[test]
fn a_seal_catches_one_changed_byte() {
    let mut r = Rng::new();
    for _ in 0..2_000 {
        let k = r.key();
        let n = 1 + r.below(300) as usize;
        let mut data = r.bytes(n);
        let s = seal_of(&k, &data);
        assert!(seal_holds(&k, &data, &s));
        let i = r.below(data.len() as u64) as usize;
        data[i] ^= 1 << r.below(8);
        assert!(!seal_holds(&k, &data, &s), "byte {i} changed and the seal still held");
    }
}

// ---- envelope properties: each case builds RandomX machines ---------------------------------

fn new_recipient() -> (Cell, Card) {
    let mut cell = Cell::new();
    let card = cell.open_epoch(1, random32(), None);
    (cell, card)
}

/// open(lock(m)) == m for messages of many lengths.
#[test]
fn envelopes_round_trip() {
    let mut r = Rng::new();
    let (cell, card) = new_recipient();
    for _ in 0..6 {
        let n = r.below(500) as usize;
        let m = r.bytes(n);
        let env = lock(&m, &card).unwrap();
        assert_eq!(cell.open(&env).unwrap(), m, "message of {} bytes", m.len());
    }
}

/// Changing any one byte of an envelope makes it fail to open.
#[test]
fn one_changed_byte_is_refused() {
    let mut r = Rng::new();
    let (cell, card) = new_recipient();
    let env = lock(b"a message that must not change", &card).unwrap();
    for _ in 0..12 {
        let mut bad = env.clone();
        let i = r.below(bad.len() as u64) as usize;
        bad[i] ^= 1 << r.below(8);
        assert!(cell.open(&bad).is_err(), "byte {i} of {} changed and the envelope still opened", env.len());
    }
}

/// Another recipient cannot open an envelope.
#[test]
fn another_recipient_cannot_open() {
    let (_, card) = new_recipient();
    let mut stranger = Cell::new();
    stranger.open_epoch(1, card.context, None);
    let env = lock(b"not for you", &card).unwrap();
    assert!(stranger.open(&env).is_err());
}

/// After an epoch ends, nobody can open its envelopes, the owner included.
#[test]
fn an_ended_epoch_cannot_open() {
    let (mut cell, card) = new_recipient();
    let env = lock(b"gone with the epoch", &card).unwrap();
    assert!(cell.open(&env).is_ok());
    cell.end_epoch(1);
    assert!(cell.open(&env).is_err());
}

/// A one-time envelope opens once and never again.
#[test]
fn a_one_time_envelope_opens_once() {
    let mut cell = Cell::new();
    let card = cell.one_time_card(random32());
    let env = lock(b"read me once", &card).unwrap();
    assert_eq!(cell.open_and_destroy(&env).unwrap(), b"read me once");
    assert!(cell.open(&env).is_err());
}

/// An envelope locked with a hand strand does not open without it, nor with another one.
#[test]
fn a_hand_strand_is_required() {
    let (base, _) = new_recipient(); // a recipient who then shares a strand
    let strand = random32();
    let mut with = base.with_hand_strand(strand);
    let card = with.open_epoch(1, random32(), None);
    let env = lock(b"shared in person", &card).unwrap();
    assert_eq!(with.open(&env).unwrap(), b"shared in person");
    // Same keys and context, only the strand differs: the failure comes from the strand.
    assert!(with.with_hand_strand(random32()).open(&env).is_err());
    assert!(with.clone_without_hand().open(&env).is_err());
}

/// The same message locked twice gives two different envelopes.
#[test]
fn locking_twice_differs() {
    let (_, card) = new_recipient();
    assert_ne!(lock(b"same", &card).unwrap(), lock(b"same", &card).unwrap());
}

/// lock_with is deterministic: the same inputs give the same envelope and genome.
#[test]
fn lock_with_is_deterministic() {
    let (_, card) = new_recipient();
    let (e, pq) = (random32(), random32());
    let salt: [u8; 16] = random32()[..16].try_into().unwrap();
    let a = lock_with(b"fixed", &card, &StaticSecret::from(e), salt, pq).unwrap();
    let b = lock_with(b"fixed", &card, &StaticSecret::from(e), salt, pq).unwrap();
    assert_eq!(a, b);
}

trait WithoutHand {
    fn clone_without_hand(&self) -> Cell;
}
impl WithoutHand for Cell {
    fn clone_without_hand(&self) -> Cell {
        Cell {
            long_term: self.long_term.clone(),
            epochs: self.epochs.clone(),
            pq: self.pq.clone(),
            contexts: self.contexts.clone(),
            hand_strand: None,
        }
    }
}
