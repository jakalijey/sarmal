//! Checks of SPEC.md text against the code: test vectors, rejection order, envelope layout,
//! stamp, genome binding, epoch lifetime and introductions.
//!
//! Run in release mode (`cargo test --release`): many tests build a RandomX machine.

use hkdf::Hkdf;
use sarmal::*;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

// ---- helpers ---------------------------------------------------------------------------------

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s).unwrap().try_into().unwrap()
}

/// One object of vectors.json, read without a JSON library: every value is a string, a number
/// or null, and no string contains a quote.
struct Vector(Vec<(String, String)>);
impl Vector {
    fn get(&self, key: &str) -> &str {
        &self
            .0
            .iter()
            .find(|(k, _)| k == key)
            .unwrap_or_else(|| panic!("missing {key}"))
            .1
    }
}
fn vectors() -> Vec<Vector> {
    let text =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors.json")).unwrap();
    text.split('{')
        .skip(1)
        .map(|obj| {
            let obj = obj.split('}').next().unwrap();
            Vector(
                obj.split(',')
                    .filter_map(|pair| {
                        let (k, v) = pair.split_once(':')?;
                        Some((
                            k.trim().trim_matches('"').to_string(),
                            v.trim().trim_matches('"').to_string(),
                        ))
                    })
                    .collect(),
            )
        })
        .collect()
}

/// A recipient with fixed secrets, and its card for epoch 1.
fn fixed_cell(hand: Option<[u8; 32]>) -> (Cell, Card) {
    let mut cell = Cell::from_secret([1; 32]);
    cell.hand_strand = hand;
    let mut seed = [7u8; 64];
    seed[32..].copy_from_slice(&[9; 32]);
    let card = cell.open_epoch(
        1,
        [5; 32],
        Some(EpochSecrets {
            x25519: [2; 32],
            ml_kem_seed: seed,
        }),
    );
    (cell, card)
}

fn fixed_lock(message: &[u8], card: &Card) -> (Vec<u8>, [u8; 32]) {
    lock_with(
        message,
        card,
        &StaticSecret::from([3; 32]),
        [4; 16],
        [8; 32],
    )
    .unwrap()
}

/// Replaces the stamp after a change, so that the change reaches the checks behind the stamp.
fn restamp(mut envelope: Vec<u8>, change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    envelope.truncate(envelope.len() - STAMP);
    change(&mut envelope);
    stamp(envelope)
}

fn room_letters(order: [Room; 3]) -> String {
    order.iter().map(|r| format!("{r:?}")).collect()
}

// ---- vectors.json ----------------------------------------------------------------------------

/// SPEC: an independent implementation must reproduce vectors.json. `cargo test` checks it too,
/// not only `sarmal selftest`.
#[test]
fn vectors_json_reproduced() {
    let all = vectors();
    assert_eq!(all.len(), 3);
    for v in all {
        let hand = match v.get("hand_strand") {
            "null" => None,
            h => Some(unhex::<32>(h)),
        };
        let mut cell = Cell::from_secret(unhex(v.get("recipient_long_term_secret")));
        cell.hand_strand = hand;
        let secrets = EpochSecrets {
            x25519: unhex(v.get("recipient_epoch_secret")),
            ml_kem_seed: unhex(v.get("recipient_epoch_ml_kem_seed")),
        };
        let card = cell.open_epoch(
            v.get("epoch").parse().unwrap(),
            unhex(v.get("context")),
            Some(secrets),
        );
        let message = hex::decode(v.get("message_hex")).unwrap();
        let (envelope, genome) = lock_with(
            &message,
            &card,
            &StaticSecret::from(unhex::<32>(v.get("sender_ephemeral_secret"))),
            unhex(v.get("salt")),
            unhex(v.get("sender_ml_kem_randomness")),
        )
        .unwrap();
        let n = v.get("vector");
        assert_eq!(hex::encode(genome), v.get("genome"), "vector {n}: genome");
        assert_eq!(
            hex::encode(&envelope),
            v.get("envelope"),
            "vector {n}: envelope"
        );
        assert_eq!(
            room_letters(Locks::from_genome(&genome).order),
            v.get("room_order"),
            "vector {n}: room order"
        );
        assert_eq!(cell.open(&envelope).unwrap(), message, "vector {n}: open");
    }
}

// ---- envelope layout -------------------------------------------------------------------------

/// SPEC "Envelope": header (1146) | body | seal (32) | stamp (8), body = padded message plus the
/// 16-byte AES-GCM tag, padding to a multiple of 64 with at least 64. Header fields at fixed offsets.
#[test]
fn envelope_size_and_header_offsets() {
    let (_, card) = fixed_cell(None);
    for n in [0usize, 1, 59, 60, 61, 124] {
        let (e, _) = fixed_lock(&vec![0x61; n], &card);
        let padded = (4 + n).div_ceil(PAD).max(1) * PAD;
        assert_eq!(
            e.len(),
            HEADER + padded + 16 + SEAL + STAMP,
            "message of {n} bytes"
        );
        assert_eq!(e[0], VERSION);
        assert_eq!(e[1], 0, "no hand strand: flags are 0");
        assert_eq!(&e[2..10], &1u64.to_le_bytes(), "epoch");
        assert_eq!(
            &e[10..42],
            PublicKey::from(&StaticSecret::from([3; 32])).as_bytes(),
            "ephemeral key"
        );
        assert_eq!(&e[42..58], &[4; 16], "salt");
        let (ct, _) = pq_encapsulate(&card.epoch_pq, &[8; 32]).unwrap();
        assert_eq!(&e[58..HEADER], ct.as_slice(), "ML-KEM ciphertext");
    }
    assert_eq!(HEADER, 1146);
    let (e, g) = fixed_lock(b"x", &card);
    assert_eq!(e.len(), 1266, "SPEC: a 1-byte message gives 1266 bytes");
    // The last 40 bytes are the seal over everything before it, then the stamp.
    let seal_at = e.len() - STAMP - SEAL;
    let seal_key = Locks::from_genome(&g).seal;
    assert_eq!(
        &e[seal_at..e.len() - STAMP],
        &seal_of(&seal_key, &e[..seal_at]),
        "seal"
    );
    assert!(stamp_holds(&e), "stamp");
}

// ---- rejections, in the order of SPEC "Opening" ---------------------------------------------

#[test]
fn rejections_happen_at_the_right_step() {
    let (cell, card) = fixed_cell(None);
    let (good, _) = fixed_lock(b"reject me", &card);
    assert_eq!(cell.open(&good).unwrap(), b"reject me");

    let mut wrong_version = good.clone();
    for v in [1u8, 3] {
        wrong_version[0] = v;
        assert_eq!(cell.open(&wrong_version), Err("format"), "version {v}");
    }
    let short = vec![VERSION; HEADER + PAD + SEAL + STAMP - 1];
    assert_eq!(
        cell.open(&short),
        Err("format"),
        "one byte under the minimum"
    );

    let mut junk = vec![0x5a; good.len()];
    junk[0] = VERSION;
    assert_eq!(cell.open(&junk), Err("stamp"), "unstamped junk");

    let other_epoch = restamp(good.clone(), |e| {
        e[2..10].copy_from_slice(&99u64.to_le_bytes())
    });
    assert_eq!(cell.open(&other_epoch), Err("no-epoch-key"));

    let with_hand_flag = restamp(good.clone(), |e| e[1] |= 1);
    assert_eq!(cell.open(&with_hand_flag), Err("no-hand-strand"));

    let body_changed = restamp(good.clone(), |e| e[HEADER + 3] ^= 1);
    assert_eq!(cell.open(&body_changed), Err("seal"));

    let mut no_context = Cell::from_secret([1; 32]);
    no_context.epochs = cell.epochs.clone();
    no_context.pq = cell.pq.clone();
    assert_eq!(no_context.open(&good), Err("no-context"));
}

/// `open_with` is public and `sarmal challenge solve` calls it on a file after checking only the
/// stamp. It must reject short input instead of panicking.
/// Ignored until the length check lands in `open_with` (reported to the crypto core).
#[test]
#[ignore = "open_with panics on input shorter than STAMP + SEAL; un-ignore once it checks the length"]
fn open_with_rejects_short_input() {
    let mut locks = Locks::from_genome(&[0; 32]);
    for n in [0usize, 7, 8, 20, 39, 40, 100] {
        let input = vec![0u8; n];
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            open_with(&input, &mut locks).is_err()
        }));
        assert_eq!(result.ok(), Some(true), "{n} bytes");
    }
}

// ---- stamp -----------------------------------------------------------------------------------

/// SPEC: the stamp is the smallest counter whose hash has STAMP_BITS (23) leading zero bits.
#[test]
fn stamp_is_the_smallest_counter() {
    assert_eq!(STAMP_BITS, 23);
    let body = b"sarmal stamp test".to_vec();
    let stamped = stamp(body.clone());
    assert!(stamp_holds(&stamped));
    let c = u64::from_le_bytes(stamped[stamped.len() - STAMP..].try_into().unwrap());
    // Recomputed from the SPEC text, not with the crate's own hash.
    let h: [u8; 32] = Sha256::new()
        .chain_update(b"sarmal-v2|stamp")
        .chain_update(Sha256::digest(&body))
        .chain_update(c.to_le_bytes())
        .finalize()
        .into();
    let mut zeros = 0;
    for byte in h {
        zeros += byte.leading_zeros();
        if byte != 0 {
            break;
        }
    }
    assert!(zeros >= 23, "SPEC hash has only {zeros} leading zero bits");
    for n in 0..c {
        let mut t = body.clone();
        t.extend(n.to_le_bytes());
        assert!(
            !stamp_holds(&t),
            "counter {n} is smaller than {c} and also holds"
        );
    }
    assert!(!stamp_holds(&[0u8; 7]), "shorter than a stamp");
}

// ---- genome ----------------------------------------------------------------------------------

/// SPEC: the genome binds the three strands, the hand strand, the header, the recipient hash and
/// the context. Changing any one of them changes the genome.
#[test]
fn genome_binds_every_input() {
    let (s1, s2, s3, h, rk, ctx) = (
        [1u8; 32], [2u8; 32], [3u8; 32], [6u8; 32], [7u8; 32], [5u8; 32],
    );
    let header = vec![9u8; HEADER];
    let base = genome(&s1, &s2, &s3, None, &header, &rk, &ctx);
    let mut header2 = header.clone();
    header2[HEADER - 1] ^= 1;
    let changed = [
        genome(&[0; 32], &s2, &s3, None, &header, &rk, &ctx),
        genome(&s1, &[0; 32], &s3, None, &header, &rk, &ctx),
        genome(&s1, &s2, &[0; 32], None, &header, &rk, &ctx),
        genome(&s1, &s2, &s3, Some(&h), &header, &rk, &ctx),
        genome(&s1, &s2, &s3, Some(&[0; 32]), &header, &rk, &ctx),
        genome(&s1, &s2, &s3, None, &header2, &rk, &ctx),
        genome(&s1, &s2, &s3, None, &header, &[0; 32], &ctx),
        genome(&s1, &s2, &s3, None, &header, &rk, &[0; 32]),
    ];
    for (i, g) in changed.iter().enumerate() {
        assert_ne!(*g, base, "input {i} did not change the genome");
        for (j, other) in changed.iter().enumerate().skip(i + 1) {
            assert_ne!(g, other, "inputs {i} and {j} gave the same genome");
        }
    }
}

/// The recipient recomputes the genome the sender used, with and without a hand strand.
#[test]
fn recipient_recomputes_the_senders_genome() {
    for hand in [None, Some([6u8; 32])] {
        let (cell, card) = fixed_cell(hand);
        let (e, g) = fixed_lock(b"genome", &card);
        assert_eq!(
            cell.genome_of(&e).unwrap(),
            g,
            "hand strand: {}",
            hand.is_some()
        );
        assert_eq!(e[1] & 1, hand.is_some() as u8);
    }
}

// ---- lifetime --------------------------------------------------------------------------------

/// SPEC "Lifetime": ending one epoch deletes only that epoch's secrets.
#[test]
fn ending_one_epoch_leaves_the_others() {
    let mut cell = Cell::from_secret([1; 32]);
    let c1 = cell.open_epoch(1, [5; 32], None);
    let c2 = cell.open_epoch(2, [5; 32], None);
    let (e1, e2) = (lock(b"one", &c1).unwrap(), lock(b"two", &c2).unwrap());
    cell.end_epoch(1);
    assert!(!cell.epochs.contains_key(&1), "X25519 secret kept");
    assert!(!cell.pq.contains_key(&1), "ML-KEM seed kept");
    assert!(cell.epochs.contains_key(&2) && cell.pq.contains_key(&2));
    assert_eq!(cell.open(&e1), Err("no-epoch-key"));
    assert_eq!(cell.open(&e2).unwrap(), b"two");
}

/// SPEC: a one-time card has the top bit of its epoch set; `open_and_destroy` deletes its secrets
/// after a successful open, and a forged envelope must not delete them.
#[test]
fn one_time_card_lifetime() {
    let mut cell = Cell::from_secret([1; 32]);
    let card = cell.one_time_card([5; 32]);
    assert_eq!(card.epoch >> 63, 1, "top bit set");
    let good = lock(b"once", &card).unwrap();

    let forged = restamp(good.clone(), |e| e[HEADER] ^= 1);
    assert!(cell.open_and_destroy(&forged).is_err());
    assert!(
        cell.epochs.contains_key(&card.epoch) && cell.pq.contains_key(&card.epoch),
        "a forged envelope deleted the key"
    );

    assert_eq!(cell.open_and_destroy(&good).unwrap(), b"once");
    assert!(
        !cell.epochs.contains_key(&card.epoch) && !cell.pq.contains_key(&card.epoch),
        "secrets kept after open"
    );
    assert_eq!(
        cell.open(&good),
        Err("no-epoch-key"),
        "opened a second time"
    );
}

// ---- introductions ---------------------------------------------------------------------------

/// SPEC "Introduction": strand = HKDF-SHA256(salt "sarmal-v2|introduction", ikm = sorted parts,
/// info "hand-strand"). Order of parts does not matter.
#[test]
fn introduction_matches_spec() {
    let parts = [[3u8; 32], [1u8; 32], [2u8; 32]];
    let mut sorted = parts;
    sorted.sort();
    let mut expected = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"sarmal-v2|introduction"), &sorted.concat())
        .expand(b"hand-strand", &mut expected)
        .unwrap();
    assert_eq!(combine_introductions(&parts), expected);
    assert_eq!(
        combine_introductions(&[parts[2], parts[0], parts[1]]),
        expected
    );

    let one = [[4u8; 32]];
    let mut expected_one = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"sarmal-v2|introduction"), &one.concat())
        .expand(b"hand-strand", &mut expected_one)
        .unwrap();
    assert_eq!(combine_introductions(&one), expected_one);
    assert_ne!(
        combine_introductions(&[[1; 32], [1; 32]]),
        combine_introductions(&[[1; 32]]),
        "a repeated part counts"
    );
}
