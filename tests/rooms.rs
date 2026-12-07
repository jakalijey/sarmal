//! The three rooms and the keys they use, checked against the text of SPEC.md ("Machine and
//! keys", "Body"). Each room is written again here from the SPEC and compared with the crate.
//!
//! Run in release mode (`cargo test --release`): most tests build RandomX machines.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use hmac::{Hmac, Mac};
use sarmal::randomx::Machine;
use sarmal::*;
use sha2::Sha256;
use x25519_dalek::StaticSecret;

// ---- the SPEC, written again -------------------------------------------------------------------

/// SPEC: `Expand(key, label)` is HKDF-Expand with 32 bytes of output. For one block that is
/// HMAC-SHA256(key, label || 0x01) (RFC 5869).
fn spec_expand(key: &[u8; 32], label: &str) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    m.update(label.as_bytes());
    m.update(&[1]);
    m.finalize().into_bytes().into()
}

fn spec_shake256(parts: &[&[u8]], n: usize) -> Vec<u8> {
    use shake::{ExtendableOutput, Shake256, Update, XofReader};
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut out = vec![0u8; n];
    h.finalize_xof().read(&mut out);
    out
}

fn xor_into(v: &mut [u8], stream: &[u8]) {
    assert!(stream.len() >= v.len());
    for (x, y) in v.iter_mut().zip(stream) {
        *x ^= y;
    }
}

/// SPEC Room B: 4 rounds over L (first n/2 bytes, rounded down) and R. Even round:
/// L ^= SHAKE256("sarmal-v2|room-b" || key_b || r || R); odd round: R ^= the same over L.
fn spec_room_b(key: &[u8; 32], v: &[u8]) -> Vec<u8> {
    let (mut left, mut right) = (v[..v.len() / 2].to_vec(), v[v.len() / 2..].to_vec());
    for r in 0..4u8 {
        if r % 2 == 0 {
            let f = spec_shake256(&[b"sarmal-v2|room-b", key, &[r], &right], left.len());
            xor_into(&mut left, &f);
        } else {
            let f = spec_shake256(&[b"sarmal-v2|room-b", key, &[r], &left], right.len());
            xor_into(&mut right, &f);
        }
    }
    [left, right].concat()
}

/// SPEC Room C: block `i` of the stream is machine.hash("sarmal-v2|room-c" || LE64(i)).
fn spec_stream(machine: &mut Machine, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..n.div_ceil(32) as u64 {
        out.extend(machine.hash(&[b"sarmal-v2|room-c".as_slice(), &i.to_le_bytes()].concat()));
    }
    out.truncate(n);
    out
}

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

// ---- Room B ------------------------------------------------------------------------------------

/// Room B equals the SPEC text on every length, the odd and the tiny ones included, and its
/// inverse gives the input back.
#[test]
fn room_b_matches_spec_on_every_length() {
    let key: [u8; 32] = bytes(32, 7).try_into().unwrap();
    for n in [0usize, 1, 2, 3, 63, 64, 65, 80, 127, 200] {
        let v = bytes(n, 3);
        let locked = room_b(&key, v.clone(), false);
        assert_eq!(locked, spec_room_b(&key, &v), "{n} bytes");
        assert_eq!(locked.len(), n);
        assert_eq!(room_b(&key, locked, true), v, "inverse, {n} bytes");
    }
}

/// With an odd length the right half is the longer one, and with one byte there is no left half:
/// only the odd rounds touch the byte.
#[test]
fn room_b_splits_as_the_spec_says() {
    let key = [9u8; 32];
    let one = room_b(&key, vec![0x55], false);
    let f1 = spec_shake256(&[b"sarmal-v2|room-b", &key, &[1], &[]], 1);
    let f3 = spec_shake256(&[b"sarmal-v2|room-b", &key, &[3], &[]], 1);
    assert_eq!(one, vec![0x55 ^ f1[0] ^ f3[0]]);
    assert!(room_b(&key, Vec::new(), false).is_empty());
}

// ---- Room C ------------------------------------------------------------------------------------

/// The stream is numbered from block 0 with a little-endian 64-bit index and is cut, not padded,
/// when the length is not a multiple of 32.
#[test]
fn room_c_stream_matches_spec() {
    let mut machine = Machine::new(&[0x42; 32]).unwrap();
    let long = spec_stream(&mut machine, 97);
    for n in [0usize, 1, 31, 32, 33, 64, 97] {
        let s = machine_stream(&mut machine, n);
        assert_eq!(s.len(), n);
        assert_eq!(s, long[..n], "{n} bytes: a prefix of the same stream");
    }
    let block1 = machine.hash(&[b"sarmal-v2|room-c".as_slice(), &1u64.to_le_bytes()].concat());
    assert_eq!(long[32..64], block1);
    assert_ne!(long[..32], long[32..64], "blocks 0 and 1 are the same");
}

// ---- keys --------------------------------------------------------------------------------------

/// SPEC "Machine and keys": every label, the 12-byte nonce, and the order index.
#[test]
fn keys_come_out_of_the_machine_as_the_spec_says() {
    let genome: [u8; 32] = bytes(32, 1).try_into().unwrap();
    assert_eq!(derive(&genome, "machine"), spec_expand(&genome, "machine"));

    let mut machine = Machine::new(&spec_expand(&genome, "machine")).unwrap();
    let master = machine.hash(b"sarmal-v2|master");
    let mut k = Locks::from_genome(&genome);
    assert_eq!(k.a, spec_expand(&master, "room-a"), "key_a");
    assert_eq!(
        k.nonce,
        spec_expand(&master, "room-a-nonce")[..12],
        "nonce_a"
    );
    assert_eq!(k.b, spec_expand(&master, "room-b"), "key_b");
    assert_eq!(k.seal, spec_expand(&master, "seal"), "seal key");
    let index = u64::from_le_bytes(spec_expand(&master, "order")[..8].try_into().unwrap()) % 6;
    assert_eq!(k.order, ORDERS[index as usize], "order");
    assert_eq!(
        machine_stream(&mut k.machine, 40),
        spec_stream(&mut machine, 40),
        "the machine of the locks is the one keyed with Expand(genome, \"machine\")"
    );
}

/// SPEC: the index runs over ABC, ACB, BAC, BCA, CAB, CBA.
#[test]
fn the_order_table_is_the_one_in_the_spec() {
    let letters: Vec<String> = ORDERS
        .iter()
        .map(|o| o.iter().map(|r| format!("{r:?}")).collect())
        .collect();
    assert_eq!(letters, ["ABC", "ACB", "BAC", "BCA", "CAB", "CBA"]);
}

// ---- the body, in all six orders ---------------------------------------------------------------

/// SPEC "Body": body = the three rooms applied to the padded message in the order that comes out
/// of the machine. Envelopes are locked with one salt after another until all six orders have
/// appeared; for each, the body is built again here from the SPEC and the envelope is opened.
#[test]
fn all_six_orders_lock_as_the_spec_says_and_open() {
    let mut cell = Cell::from_secret([1; 32]);
    let card = cell.open_epoch(1, [5; 32], None);
    let message = bytes(70, 11); // two padding blocks
    let mut seen = [false; 6];
    let mut tries = 0u8;
    while seen.contains(&false) {
        assert!(tries < 120, "some order never appeared: {seen:?}");
        let (envelope, genome) = lock_with(
            &message,
            &card,
            &StaticSecret::from([3; 32]),
            [tries; 16],
            [8; 32],
        )
        .unwrap();
        tries += 1;
        let mut k = Locks::from_genome(&genome);
        let index = ORDERS.iter().position(|o| *o == k.order).unwrap();
        if seen[index] {
            continue;
        }
        seen[index] = true;

        let mut body = pad(&message);
        for room in k.order {
            body = match room {
                Room::A => Aes256Gcm::new_from_slice(&k.a)
                    .unwrap()
                    .encrypt(&Nonce::from(k.nonce), body.as_slice())
                    .unwrap(),
                Room::B => spec_room_b(&k.b, &body),
                Room::C => {
                    let s = spec_stream(&mut k.machine, body.len());
                    xor_into(&mut body, &s);
                    body
                }
            };
        }
        let sealed_end = envelope.len() - STAMP - SEAL;
        assert_eq!(
            envelope[HEADER..sealed_end],
            body,
            "order {:?}: body",
            k.order
        );
        assert_eq!(
            envelope[sealed_end..envelope.len() - STAMP],
            seal_of(&k.seal, &envelope[..sealed_end]),
            "order {:?}: seal over header and body",
            k.order
        );
        assert_eq!(
            open_with(&envelope, &mut k).unwrap(),
            message,
            "order {:?}: open with the locks",
            k.order
        );
        assert_eq!(
            cell.open(&envelope).unwrap(),
            message,
            "order {:?}: open by the recipient",
            k.order
        );
    }
}
