# Proofs

Machine-checked proofs, in Lean 4, of three structural properties of Sarmal. They are proofs about
a **model** of the code: Lean definitions written by hand to do what the Rust functions do. Lean
checks the proofs about the model. Nothing checks that the Rust code matches the model; the tests
in [`tests/model.rs`](../tests/model.rs) compare the two on concrete inputs, which is evidence,
not proof.

The proofs say nothing about secrecy or integrity. They do not involve AES-256-GCM, SHAKE256,
RandomX, HMAC, X25519 or ML-KEM, and they do not make Sarmal more secure; they rule out three
kinds of plain bugs in the structure around those primitives.

Line numbers refer to `src/lib.rs` as of this commit.

## Build

```
cd proofs
lake build
lake env lean Check.lean     # prints the axioms each main theorem rests on
```

The Lean version is pinned in `lean-toolchain`. There are no dependencies (no Mathlib). The
[proofs workflow](../.github/workflows/proofs.yml) builds the project on every change to
`proofs/` or `src/lib.rs`, fails if a proof file contains `sorry`, `admit`, `axiom` or
`native_decide`, and fails if a main theorem rests on any axiom other than Lean's standard three
(`propext`, `Classical.choice`, `Quot.sound`).

## 1. Room B opens what it locks — `Sarmal.Feistel.roomB_open_lock`

**Statement.** For every round function `F`, every key and every byte string `v`:
`roomB F key (roomB F key v false) true = v`. Also `roomB_length`: Room B keeps the length of
its input.

**Models** `room_b` (lines 189-198) and `xor` (line 185), as used by `room_lock` and `room_open`
for Room B (lines 250 and 257). The model keeps the code's structure: four rounds, split point
`len / 2` computed once before the loop, even rounds XOR into the left part a function of the
right part, odd rounds the other way, the inverse runs the rounds 3, 2, 1, 0, and `xor` stops at
the shorter of its two inputs.

**Assumed.** Nothing about the round function: `F key round input n` stands for
`shake(&[b"sarmal-v2|room-b", key, &[round], input], n)` and may be any function at all. A byte
is modelled as an 8-bit vector (`BitVec 8`).

**Not proved.** Anything about SHAKE256 or about how well Room B hides its input; that a wrong
key fails to open; that the Rust code matches the model.

## 2. Padding — `Sarmal.Padding.unpad_pad_of_lt` and its limit

**Statement.**

- `unpad_pad`: for **every** message `m`, `unpad (pad m)` succeeds and returns the first
  `|m| mod 2^32` bytes of `m`.
- `unpad_pad_of_lt`: if `|m| < 2^32`, then `unpad (pad m) = m`.
- `unpad_pad_ne_of_ge`: if `|m| ≥ 2^32`, then `unpad (pad m) ≠ m`. `pad_counterexample`: a
  message of exactly 2^32 bytes comes back empty.
- `pad_length`, `pad_length_mod`: the padded length is `max(ceil((|m| + 4) / 64), 1) * 64`, a
  multiple of 64 and at least 64.
- `unpad_eq_none_iff`: `unpad v` refuses (`Err("padding")`) exactly when `v` is shorter than 4
  bytes or its length field is larger than the number of bytes after it. `unpad_accepts`:
  otherwise it returns the `field` bytes after the length field. The bytes after the message
  are not checked (they need not be zero), as SPEC.md already says.

**Models** `pad` (lines 235-240) and `unpad` (lines 241-246): a 4-byte little-endian length
field, the message, zero bytes up to a multiple of `PAD` = 64 (at least 64), and the cast
`message.len() as u32`, which keeps the length modulo 2^32.

**A known defect, found by this proof work: messages of 4 GiB or more are silently truncated
on open.** Nothing in `pad`, `lock_with`, `lock` or `sarmal challenge make` refuses a message of
2^32 bytes or more. For such a message the length field wraps around, and an envelope locked
and then opened returns a shorter message without any error: the seal covers the body, so it
holds. The theorem therefore has the same limit as the code, and `unpad_pad_ne_of_ge` shows the
limit cannot be dropped. Reported as issue #41; the fix (locking refuses such messages) is a
separate pull request. Once it is merged the theorem stays as it is: the limit is then enforced
by `lock_with` instead of latent.

**Assumed.** Nothing; a byte is `BitVec 8`.

**Not proved.** That the Rust code matches the model; anything about the rooms the padded
message then goes through.

## 3. Room order — `Sarmal.RoomOrder.order_count_low`, `order_count_high`, `orders_each_once`

**Statement.**

- `orders_length`, `orders_are_permutations`, `orders_each_once`: `ORDERS` has six entries,
  each an order of the three rooms A, B, C, and every order of the three rooms appears exactly
  once.
- `countBelow_mod6`: among `0, ..., N - 1` the number with remainder `r` modulo 6 is
  `N / 6`, plus one if `r < N mod 6`.
- `order_count_low`: for each index 0, 1, 2, 3 (orders ABC, ACB, BAC, BCA), exactly
  3,074,457,345,618,258,603 of the 2^64 values of a `u64` have that remainder modulo 6.
- `order_count_high`: for indices 4 and 5 (orders CAB, CBA), exactly
  3,074,457,345,618,258,602: one fewer.
- `order_deviation_low`, `order_deviation_high`: `6c = 2^64 + 2` and `6c + 4 = 2^64`. So, if the
  `u64` is uniform, each of the first four orders comes up with probability exactly
  `1/6 + 1/(3 * 2^64)` and each of the last two with `1/6 - 1/(3 * 2^63)`. The six orders are
  **not** exactly equally likely; the difference from 1/6 is below 2^-64.

**Models** `Room` and `ORDERS` (lines 37-38) and the order index in `Locks::from_genome`
(lines 171-172): `ORDERS[(u64::from_le_bytes(derive(&master, "order")[..8]) % 6) as usize]`.

**Assumed.** For the probabilities only: that the 8 bytes of `derive(&master, "order")` are a
uniformly random `u64`. That is an assumption about HKDF-SHA256 and RandomX and is not proved.
The counts themselves need no assumption.

**Not proved.** That the derived `u64` is uniform or independent of anything else; anything
about how the order affects security; that the Rust code matches the model.

## What these proofs do not cover

Confidentiality, integrity or authenticity of an envelope; any property of AES-256-GCM,
SHAKE256, RandomX, HKDF, HMAC, SHA-256, X25519 or ML-KEM; the seal, the stamp, the gates,
introductions, epochs; side channels; and the correspondence between the Lean model and the
Rust code.
