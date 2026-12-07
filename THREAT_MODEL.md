# Threat model

This page lists who may attack a Sarmal envelope, what each attacker can do, which part of Sarmal is meant to stop it, and the known limit. It adds no claim beyond [SPEC.md](SPEC.md) and the [README](README.md). Measured numbers are from SPEC.md, "What is claimed, what is not".

| Attacker can | Meant to stop it | Known limit |
|---|---|---|
| Read and store every envelope, to open them later | The genome needs X25519 **and** ML-KEM-768, or the hand strand when one is used | If both key agreements fall and no hand strand is used, stored envelopes open |
| Break X25519 | Strand 3 (ML-KEM-768) still has to be broken. Measured: "X25519 broken: not opened" | None beyond the row below |
| Break ML-KEM-768 | Strands 1 and 2 (X25519) still have to be broken. Measured: "ML-KEM broken: not opened" | None beyond the row below |
| Break both X25519 and ML-KEM-768 | The hand strand, when one is used. Measured: "both broken with a hand strand: not opened" | Without a hand strand the envelope opens. Not claimed |
| Break one symmetric primitive (AES-256-GCM, SHAKE256, or the RandomX stream) | Three rooms with different primitives, in an order taken from the master key. Measured: two stolen room keys did not reveal the message, 3 of 3 | All room keys come from one genome: the rooms protect against a broken primitive, not a stolen genome. Room C is at most as strong as the hash at the end of RandomX |
| Guess the genome, on many machines | Every guess has to build a RandomX machine: about 0.4 s and 256 MB. Measured: 1,048,576 cheap guesses failed; 0.40 s per guess through the machine | This is a cost, not a proof. The genome is 32 bytes; only reduced challenges (SPEC.md, "Challenge files") are meant to be searched |
| Steal a device or copy its secrets | Ending an epoch deletes its X25519 secret and ML-KEM seed; `open_and_destroy` deletes a one-time card's secrets after one open | A key copied before it was deleted still opens its envelopes. A stolen genome opens its envelope. Deleting removes the secret from the cell; the ML-KEM seed is not overwritten in memory, and cells made with `with_hand_strand` hold their own copies, so an epoch has to be ended on each of them (SPEC.md, "Lifetime") |
| Flood a recipient with junk envelopes | The stamp is checked before any machine is built. Measured: 20,000 unstamped envelopes rejected in 0.02 s; a stamped forgery costs the recipient 0.41 s | A sender who pays for the stamp makes the recipient build one machine |
| Learn the shared strand from introducers | An introduced strand mixes one part from each common acquaintance | It leaks if all introducers collude |
| Measure timing, power or cache of this implementation | Nothing | Side-channel resistance is not claimed |

## Why two key agreements

The two key agreements rest on different problems: X25519 on elliptic curves, ML-KEM-768 on lattices. Both fields are moving.

- **Lattices:** in December 2026 Anthropic published machine-checked proofs of new quantum algorithms for lattice problems (github.com/anthropics/formal-math, `lattices/`). The repository states they are not practical for the parameters of ML-KEM.
- **Elliptic curves:** on 7 December 2026 Vitalik Buterin wrote of a *rumoured* faster attack on elliptic curves that, if real, could make some deployments attackable at great cost ([What AI math is like](https://vitalik.eth.limo/general/2026/12/07/what_ai_math_is_like_a_look_into_the_sub-n-log-n_multiplication_algorithm.html)). It is a rumour, not a published result.

Sarmal does not depend on either field holding alone. That is the reason for strands 1 to 3, and for the hand strand.

## Not claimed

Security proofs of any kind; resistance when both X25519 and ML-KEM fall and no hand strand is used; any protection once a genome or an undeleted epoch secret is stolen; side-channel resistance of this implementation. Passing our own attacks means we found no hole, not that there is none.

If you break any row of the table, please tell us how (see [SECURITY.md](SECURITY.md)).
