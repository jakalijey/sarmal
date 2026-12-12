# Sarmal v2: construction

Status: experimental, unreviewed. This document describes exactly what the code in `src/lib.rs` does, so that an independent implementation can reproduce `vectors.json`.

## Primitives

X25519 · ML-KEM-768 (FIPS 203) · HKDF-SHA256 · HMAC-SHA256 · SHA-256 · SHAKE256 · AES-256-GCM · RandomX (tevador, light mode, flags from `randomx_get_flags()`, commit 6fe0e39 of 2026-11-04).

ML-KEM comes from the RustCrypto `ml-kem` crate, version 0.3.4. Before use it was run against the 12 Wycheproof ML-KEM test files (C2SP/wycheproof, `testvectors_v1/mlkem_*`): 12 of 12 passed.

`Expand(key, label)` below is HKDF-Expand with `key` as the pseudorandom key, the ASCII `label` as info and 32 bytes of output. `LE32`/`LE64` are little-endian integers. `||` is concatenation.

## Parties and keys

The recipient (a *cell*) holds:

- a long-term X25519 secret;
- for each epoch number: an epoch X25519 secret, a 64-byte ML-KEM seed (`d || z` of FIPS 203) and a 32-byte public *context* (intended to be a block hash of that epoch).

A *card* is the public side: long-term public key, epoch number, epoch X25519 public key, epoch ML-KEM-768 encapsulation key (1184 bytes), context. Two parties may also share a 32-byte *hand strand*.

## Strands and genome

The sender draws an ephemeral X25519 secret `e`, a 16-byte salt and 32 bytes `m` of ML-KEM randomness, all fresh and uniform.

```
s1        = X25519(e, recipient long-term public key)                 strand 1
s2        = X25519(e, recipient epoch public key)                     strand 2
(ct, s3)  = ML-KEM-768.Encaps(epoch encapsulation key; randomness m)  strand 3
header    = version (1 byte, = 2) || flags (1 byte, bit 0 = hand strand used) || LE64(epoch)
            || ephemeral public key (32) || salt (16) || ct (1088)
recipient = SHA-256("sarmal-v2|recipient" || long-term public key || epoch public key || encapsulation key)
genome    = HKDF-SHA256(salt = context,
                        ikm  = s1 || s2 || s3 || hand strand (if any),
                        info = "sarmal-v2|genome" || SHA-256(header) || recipient)
```

Bits 1 to 7 of the flag byte have no meaning; a sender writes them as zero. On opening they are not checked on their own. The whole header is hashed into the genome, so an envelope with any of them set is refused at the seal (`tests/tamper.rs`). **Open point:** whether to refuse them before the machine is built.

Strands 2 and 3 belong to the epoch and die with it. The genome cannot be computed without both a broken X25519 **and** a broken ML-KEM, or the hand strand when one is used.

## Machine and keys

```
machine = RandomX keyed with Expand(genome, "machine")
master  = machine.hash("sarmal-v2|master")
key_a   = Expand(master, "room-a")          nonce_a = first 12 bytes of Expand(master, "room-a-nonce")
key_b   = Expand(master, "room-b")          seal    = Expand(master, "seal")
order   = LE64(first 8 bytes of Expand(master, "order")) mod 6
          indexing ABC, ACB, BAC, BCA, CAB, CBA
```

No key of the envelope can be derived from the genome without running the machine.

## Body

```
padded = LE32(length) || message || zero bytes up to a multiple of 64 (at least 64)
         a message is at most 2^32 - 1 bytes long; locking refuses a longer one (`message-too-long`)
body   = the three rooms applied to `padded` in the order given above
```

On opening, the code reads `LE32(length)` and returns that many bytes; it fails (`padding`) only if the length does not fit in what follows. It does not check that the padding bytes are zero: a change to them is caught by the seal, not by the padding rule. **Open point:** whether the padding bytes should be checked.

**Known defect (issue #41):** messages of 4 GiB or more are silently truncated on open. The length field is the message length modulo 2^32 (`len as u32`), and nothing refuses a longer message, so a message of 2^32 bytes or more is opened as a shorter one without an error; a message of exactly 2^32 bytes comes back empty (proved in `proofs/`, theorem `unpad_pad_ne_of_ge`). Messages shorter than 2^32 bytes are not affected.

- **Room A:** AES-256-GCM with `key_a`, `nonce_a`, no associated data. Output is ciphertext followed by the 16-byte tag.
- **Room B:** a 4-round Feistel network over the whole input of `n` bytes, split into `L` (first `n/2` bytes, rounded down) and `R`. For round `r` = 0..3, written as one byte: if `r` is even, `L ^= SHAKE256("sarmal-v2|room-b" || key_b || r || R)` truncated to `|L|`; if odd, `R ^= SHAKE256("sarmal-v2|room-b" || key_b || r || L)` truncated to `|R|`. The inverse runs the rounds 3..0.
- **Room C:** XOR with a stream whose 32-byte block `i` is `machine.hash("sarmal-v2|room-c" || LE64(i))`.

## Envelope

```
header (1146) | body | seal (32) | stamp (8)

seal  = HMAC-SHA256(seal key, header || body)
stamp = LE64(counter): the smallest counter such that
        SHA-256("sarmal-v2|stamp" || SHA-256(header || body || seal) || stamp)
        has at least 23 leading zero bits
```

An envelope carrying a 1-byte message is 1266 bytes; no sender produces a shorter one, because Room A adds its 16-byte tag to at least 64 padded bytes.

The length check on opening is looser: it accepts 1250 bytes or more (header + 64 + seal + stamp). What happens to an envelope of 1250 to 1265 bytes that carries a valid stamp and seal is not specified here. **Open point:** whether the minimum should be 1266.

## Opening

1. Check length and version (`format`), then the stamp (`stamp`). Junk is rejected here, before any machine is built.
2. Look up the epoch's X25519 secret and ML-KEM seed; without them the envelope cannot be opened (`no-epoch-key`). The epoch's context must be known too (`no-context`), and if flag bit 0 is set the recipient must hold a hand strand (`no-hand-strand`).
3. Recompute s1, s2, s3 (ML-KEM rejects implicitly: a wrong ciphertext yields an unrelated key), the recipient hash and the genome.
4. Build the machine, derive the keys, check the seal in constant time (`seal`).
5. Undo the rooms in reverse order (`room-a` if the AES-GCM tag fails), then remove the padding (`padding`).

The names in brackets are the errors the code returns at each step. Locking fails only with `message-too-long`, when the message is longer than 2^32 − 1 bytes (the most the length field holds), or with `pq-public-key`, when the card's ML-KEM key is not a valid 1184-byte key.

## Lifetime, one-time envelopes

Ending an epoch deletes its X25519 secret and its ML-KEM seed. A one-time card is an epoch used for a single envelope (identifier with the top bit set); `open_and_destroy` deletes its secrets right after a successful open; a failed open deletes nothing.

In this implementation "deletes" means that the two secrets are removed from the cell's tables. Two limits follow from the code as it is today. The ML-KEM seed is a plain byte array and is not overwritten in memory when it is removed. And `with_hand_strand` returns a new cell that holds its own copies of every epoch secret, so ending an epoch on one cell leaves the copies in the others: the caller has to end it on each. **Open point:** wiping the secrets and sharing them between such cells.

## Hand strand, introductions, gates

- **Hand strand:** 32 secret bytes shared outside the protocol. They enter the genome as shown above.
- **Introduction:** each common acquaintance sends both parties the same fresh 32 bytes in envelopes protected by the hand strands they already share. The parts are sorted bytewise, concatenated, and the new strand is `HKDF-SHA256(salt = "sarmal-v2|introduction", ikm = parts, info = "hand-strand")`. It leaks only if all introducers collude.
- **Gates:** Shamir secret sharing over GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1, applied per byte; share `x` runs from 1 to the number of shares.

## Challenge files

A challenge is an envelope published together with its genome, the lowest `bits` bits of which are set to zero (bit 0 of byte 0 first). Opening it means trying every value of the hidden bits, building a machine for each guess and checking the seal. The recipient's keys are discarded right after locking, so the creator cannot open it either.

```
{ "format": "sarmal-challenge-v1", "bits": <1..256>, "genome_hint": "<32 bytes hex>", "envelope": "<hex>" }
```

`sarmal challenge make <bits> <message-file> <out.json>` writes one (the message is read from a file and never printed); `sarmal challenge solve <file> [threads]` searches up to 64 hidden bits. `make` refuses `bits` outside 1 to 256; `solve` also accepts a file with `"bits": 0` and tries the hint as it stands (**open point:** whether it should refuse it). Measured on one laptop with 16 threads: a 10-bit challenge opened after 192 guesses in 43.8 s, about 4.4 guesses per second for the whole machine (each thread needs its own 256 MB).

## Machine-checked proofs

[`proofs/`](proofs/README.md) holds Lean 4 proofs, checked in CI, about a hand-written model of three parts of `src/lib.rs`: Room B opens what it locks for any round function (the proof does not use SHAKE256); `unpad(pad(m)) = m` for every message shorter than 2^32 bytes, and exactly which inputs `unpad` refuses; and the room order table holds each of the six orders once, with indices 0 to 3 each taken by 3,074,457,345,618,258,603 of the 2^64 values of the `u64` and indices 4 and 5 by one fewer, so the orders are not exactly equally likely (the difference from 1/6 is below 2^-64). They say nothing about confidentiality or integrity, nothing about AES-256-GCM, SHAKE256 or RandomX, and they do not prove that the Rust code matches the model; `tests/model.rs` compares the two on concrete inputs.

## What is claimed, what is not

Claimed and measured by `sarmal attack` (numbers from one laptop, 2026-12-06):

| Property | Measurement |
|---|---|
| The machine's stream is not told from noise by simple statistics | 16,384 bytes: one-bit ratio 0.5004, byte chi-square 265, neighbour correlation 0.004 |
| One genome bit changes about half the stream | 49.6% to 50.8% |
| Room B is not a stream | one input bit changes 52.1% of the output bits |
| Two stolen room keys do not reveal the message | 3 of 3 |
| A repeated genome does not reveal the XOR of two messages | 0 of 64 bytes |
| A genome guess cannot be tested without the machine | 1,048,576 cheap guesses failed; through the machine 0.40 s each |
| Breaking one key agreement is not enough | X25519 broken: not opened · ML-KEM broken: not opened · both broken: opened · both broken with a hand strand: not opened |
| Junk is rejected before the machine | 20,000 envelopes in 0.02 s; stamping costs a sender 0.56 s, rejecting a stamped forgery costs the recipient 0.41 s |

### AArch64 check (2026-12-06)

Measured on an Apple M1 running macOS 26.7.1 (build 25G309), with rustc 1.98.1 (`aarch64-apple-darwin`). `cargo build --release` passed; `cargo test --release --locked` passed the 15 tests that existed on that date. `sarmal selftest` passed 18 checks (lock 1.05 s, open 0.45 s; 1,266-byte envelope for a 60-byte message).

| AArch64 attack measurement | Result |
|---|---|
| Stream statistics (16,384 bytes) | one-bit ratio 0.5004; byte chi-square 265; neighbour correlation 0.0039; 1,593 bytes/s |
| One genome bit changes the stream | 50.8%, 50.1%, 49.8%, 50.3%, 49.6% |
| Room B changes for a one-bit message change | 52.1% of output bits; inverse recovered the message |
| Two stolen room keys | no message part read in 3 of 3 combinations |
| Reused genome and salt | 1 of 64 bytes differed |
| Cost to test a genome guess | 0.44 s through the machine; AES guess 0.29 microseconds; 1,488,130 times dearer |
| Search knowing all but 20 genome bits | 1,048,576 cheap guesses failed in 2.3 s; machine search estimated at 63 hours on average |
| Broken key agreements | X25519 alone: not opened; ML-KEM alone: not opened; both: opened; both with a hand strand: not opened |
| Junk-envelope flood | 20,000 unstamped envelopes rejected in 0.01 s; 0 passed the stamp; stamping cost 0.78 s, rejecting a stamped forgery cost 0.44 s |

`sarmal attack`: 9 checks passed, 0 failed.

Not claimed: security proofs of any kind; resistance when both X25519 and ML-KEM fall and no hand strand is used; any protection once a genome or an undeleted epoch secret is stolen; side-channel resistance of this implementation. The statistics above are a coarse filter, not evidence of strength.

ML-KEM rests on lattice problems. In December 2026 Anthropic published machine-checked proofs of new quantum algorithms for lattice problems (github.com/anthropics/formal-math, `lattices/`); the repository states they are not practical for the parameters of ML-KEM. That is the reason ML-KEM is used here alongside X25519 and never alone.
