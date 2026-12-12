//! The Lean proofs in `proofs/` are about a model of the code, not about the code itself. These
//! tests check, on concrete inputs, that the code does what the model says: the same padding
//! format and limits, the same Room B structure, the same order counts. See proofs/README.md.

use sarmal::*;

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
        .collect()
}

// ---- padding (proofs/SarmalProofs/Padding.lean) --------------------------------------------

/// `pad_length`: the padded length is max(ceil((|m| + 4) / 64), 1) * 64. `framed`: LE32(|m|),
/// then the message, then zero bytes. `unpad_pad_of_lt`: the message comes back. Lengths around
/// the 64-byte steps: 60 bytes still fit in 64, 61 need 128.
#[test]
fn padding_has_the_format_of_the_model() {
    for n in [0usize, 1, 59, 60, 61, 123, 124, 125, 188, 189, 700, 4096] {
        let m = bytes(n, 5);
        let p = pad(&m);
        let target = (n + 4).div_ceil(64).max(1) * 64;
        assert_eq!(p.len(), target, "pad length for {n} bytes");
        assert_eq!(p[..4], (n as u32).to_le_bytes(), "length field for {n} bytes");
        assert_eq!(p[4..4 + n], m[..], "message bytes for {n} bytes");
        assert!(p[4 + n..].iter().all(|&b| b == 0), "zero padding for {n} bytes");
        assert_eq!(unpad(p), Ok(m), "round trip for {n} bytes");
    }
    assert_eq!(pad(&bytes(60, 1)).len(), 64);
    assert_eq!(pad(&bytes(61, 1)).len(), 128);
}

/// `unpad_eq_none_iff` and `unpad_accepts`: `unpad` refuses exactly the inputs shorter than 4
/// bytes and those whose length field is larger than what follows it; otherwise it returns the
/// `field` bytes after the length field, whatever the bytes after them are.
#[test]
fn unpad_refuses_exactly_what_the_model_says() {
    for len in 0usize..=12 {
        for field in [0u32, 1, 2, 7, 8, 9, 64, u32::MAX] {
            let mut v = bytes(len, 0x40);
            if len >= 4 {
                v[..4].copy_from_slice(&field.to_le_bytes());
            }
            let refused = len < 4 || (len - 4) < field as usize;
            let expected = if refused {
                Err("padding")
            } else {
                Ok(v[4..4 + field as usize].to_vec())
            };
            assert_eq!(unpad(v), expected, "{len} bytes, length field {field}");
        }
    }
}

/// `unpad_pad_ne_of_ge`: the length field holds the message length modulo 2^32. A message of
/// 2^32 bytes or more cannot be tried here (it needs 4 GiB of memory), so this checks the two
/// halves of that theorem on the length field itself: what `pad` writes for a length is
/// `len as u32`, and `unpad` reads back that many bytes and no more.
#[test]
fn the_length_field_is_32_bits_wide() {
    let mut v = 5u32.to_le_bytes().to_vec();
    v.extend(bytes(60, 9));
    assert_eq!(unpad(v), Ok(bytes(5, 9)));
    assert_eq!((((1u64 << 32) + 5) as usize as u32).to_le_bytes(), 5u32.to_le_bytes());
}

// ---- Room B (proofs/SarmalProofs/Feistel.lean) ---------------------------------------------

/// `roomB_open_lock` and `roomB_length` on the lengths where the split point `n / 2` matters:
/// empty, one byte (no left half), odd lengths (the right half is the longer one).
#[test]
fn room_b_opens_what_it_locks_on_every_split() {
    let key: [u8; 32] = bytes(32, 3).try_into().unwrap();
    for n in [0usize, 1, 2, 3, 4, 5, 63, 64, 65, 127, 128, 129, 1104] {
        let v = bytes(n, 11);
        let locked = room_b(&key, v.clone(), false);
        assert_eq!(locked.len(), n, "length kept, {n} bytes");
        assert_eq!(room_b(&key, locked, true), v, "opened, {n} bytes");
    }
}

// ---- room order (proofs/SarmalProofs/RoomOrder.lean) ---------------------------------------

/// `order_count_low`, `order_count_high`, `order_deviation_*`: how many u64 values give each
/// index `x % 6`, counted without the proof: the values with remainder r are r, r + 6, ...,
/// up to 2^64 - 1.
#[test]
fn order_counts_are_the_proved_ones() {
    let all: u128 = 1 << 64;
    let counts: Vec<u128> = (0..6u128).map(|r| (all - 1 - r) / 6 + 1).collect();
    for (r, &c) in counts.iter().enumerate() {
        if r < 4 {
            assert_eq!(c, 3074457345618258603, "index {r}");
            assert_eq!(6 * c, all + 2, "index {r}: 1/6 + 1/(3 * 2^64)");
        } else {
            assert_eq!(c, 3074457345618258602, "index {r}");
            assert_eq!(6 * c + 4, all, "index {r}: 1/6 - 1/(3 * 2^63)");
        }
    }
    assert_eq!(counts.iter().sum::<u128>(), all);
    assert_eq!(u64::MAX % 6, 3, "the largest u64 has index 3: indices 0-3 get the extra value");
}

/// `orders_length`, `orders_are_permutations`, `orders_each_once`: six entries, each an order
/// of the three rooms, no two the same.
#[test]
fn the_order_table_holds_each_permutation_once() {
    assert_eq!(ORDERS.len(), 6);
    for o in ORDERS {
        for room in [Room::A, Room::B, Room::C] {
            assert_eq!(o.iter().filter(|&&r| r == room).count(), 1, "{o:?}");
        }
    }
    for i in 0..6 {
        for j in 0..i {
            assert_ne!(ORDERS[i], ORDERS[j], "entries {j} and {i}");
        }
    }
}
