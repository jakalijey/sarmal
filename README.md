# Sarmal

English · [Türkçe](README.tr.md)

*Sarmal* was designed by **jakalijey**. The name is Turkish for "helix". It is an **experimental** envelope cipher: a message is locked for one recipient, and the key that opens it is twisted together from three (optionally four) strands.

**Status: unreviewed experiment.** Nobody except its authors has attacked it. Do not protect real secrets with it. We publish it so that it can be broken.

## The idea

A cell is a public machine; the secret is its genome.

```
genome  = strand 1 (X25519 with the recipient's long-term key)
        + strand 2 (X25519 with the recipient's epoch key)
        + strand 3 (ML-KEM-768 with the recipient's epoch key; strands 2 and 3 die with the epoch)
        + optionally a hand strand (a secret two people shared without mathematics)
machine = RandomX keyed with the genome; every key of the envelope comes out of the machine
body    = room3(room2(room1(padded message)))     the order of the rooms comes out of the machine
```

- **Two key agreements, side by side:** X25519 (classical) and ML-KEM-768 (post-quantum, FIPS 203). An attacker has to break both.
- **Three rooms, three different primitives:** AES-256-GCM, a wide-block Feistel network over SHAKE256, and a stream produced by the RandomX machine. If one primitive falls, the other two still hold the message.
- **Every key guess is expensive:** to test a guessed genome an attacker has to build a RandomX machine (about 0.4 seconds and 256 MB). There is no cheap shortcut around it.
- **Lifetime:** when an epoch ends its keys are deleted and its envelopes cannot be opened by anyone, the owner included. A one-time envelope dies the moment it is opened.
- **Hand strand:** if two people share a secret in person, the envelope holds even if both key agreements are broken. Strangers can build such a strand through common acquaintances.
- **Gates:** a secret can be split into five shares, any three of which give it back.

The exact construction is in [SPEC.md](SPEC.md). Envelopes are about 1.3 KB; locking takes about one second and opening about 0.4 seconds on a laptop.

## Build and run

Rust (1.87 or newer) and a C/C++ compiler are needed. CI builds with the current stable release only; the lower bound is not checked there. RandomX is compiled from `third_party/RandomX` (BSD-3-Clause, by tevador).
Builds are supported on x86_64 (including MSVC) and AArch64. AArch64 requires a non-MSVC toolchain and ARMv8 Crypto Extensions.

```
cargo build --release
target/release/sarmal selftest     # lock/open tests
target/release/sarmal attack       # the attacks we tried on our own design
target/release/sarmal vectors      # prints the test vectors (same as vectors.json)
target/release/sarmal challenge solve <challenge.json>   # open a published challenge envelope
```

## Try it yourself

- **In the browser:** [open Sarmal in a Codespace](https://codespaces.new/jakalijey/sarmal). The container builds Sarmal on start; then run `cargo test --release`, `target/release/sarmal selftest` or `target/release/sarmal attack`.
- **On GitHub:** the [experiments](../../actions/workflows/experiments.yml) workflow makes a small challenge envelope every week, opens it by search and keeps the files as an artifact. The [attack](../../actions/workflows/attack.yml) workflow runs our attacks every week. Each run's log is public.
- **Your own attack:** a challenge file holds an envelope and its genome with the lowest bits hidden (see SPEC.md, "Challenge files"). Opening one without searching all hidden values is a break; tell us how.

## Proofs

[`proofs/`](proofs/README.md) holds machine-checked Lean 4 proofs about a model of three parts of the code: Room B opens what it locks whatever its round function is; padding gives every message shorter than 2^32 bytes back unchanged (the proof work found that messages of 4 GiB or more are silently truncated on open: a known defect, issue #41); and the six room orders are each in the order table once, picked with probabilities that differ from 1/6 by less than 2^-64. They are not security proofs: they say nothing about secrecy, the primitives, or whether the Rust code matches the model.

## What we know is open

1. **Only the authors have attacked it.** Passing our own attacks means we found no hole, not that there is none.
2. **If both X25519 and ML-KEM fall,** envelopes without a hand strand open. ML-KEM rests on lattice problems, a field where new results keep appearing; that is why it is never used alone here.
3. **Lifetime does not stop someone who copied a key before it was deleted.**
4. **What is new is the structure and the cost, not a new hard problem.** Room C is at most as strong as the hash at the end of RandomX. All keys of an envelope come from one genome: the rooms protect against a broken primitive, not against a stolen genome.

If you break it, or part of it, please tell us how.

## License

Copyright (c) 2026 jakalijey. All rights reserved.

The code is published to be read, tested and attacked. No license is granted to use, copy, modify or distribute it. You are welcome to open issues and pull requests; a pull request is merged only by the owner. `third_party/RandomX` keeps its own BSD-3-Clause license ([third_party/RandomX/LICENSE](third_party/RandomX/LICENSE)).
