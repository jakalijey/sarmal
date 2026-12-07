#!/usr/bin/env python3
"""Independent cross-check of Sarmal, written from SPEC.md with the Python standard library only.

It does not call or read the Rust code. It checks

  1. every entry of vectors.json: envelope layout, header fields, the sender's ephemeral public
     key (X25519, RFC 7748), body length from the padding rule, and the stamp;
  2. tools/crosscheck_vectors.json: fixed inputs for `pad` and Room B. The Rust test
     tests/crosscheck.rs checks the same file, so the two implementations must agree.

Not covered, because the standard library has no ML-KEM, RandomX or AES: the genome, the keys
that come out of the machine (so also the value of the seal) and rooms A and C.

Run from anywhere:  python3 tools/crosscheck.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Sizes from SPEC.md, "Strands and genome" and "Envelope".
PQ_CIPHERTEXT = 1088
HEADER = 1 + 1 + 8 + 32 + 16 + PQ_CIPHERTEXT
GCM_TAG = 16
SEAL = 32
STAMP = 8
STAMP_BITS = 23
PAD = 64

failures = 0


def check(name, ok):
    global failures
    if not ok:
        failures += 1
    print(("  ok      " if ok else "  FAILED  ") + name)


# ---- SPEC "Body": padding ---------------------------------------------------------------------

def pad(message):
    v = len(message).to_bytes(4, "little") + message
    blocks = max(1, -(-len(v) // PAD))
    return v + bytes(blocks * PAD - len(v))


def unpad(v):
    n = int.from_bytes(v[:4], "little")
    if len(v) < 4 or n > len(v) - 4:
        raise ValueError("padding")
    return v[4:4 + n]


# ---- SPEC "Body": Room B ----------------------------------------------------------------------

def shake256(data, n):
    return hashlib.shake_256(data).digest(n) if n else b""


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def room_b(key, v, inverse=False):
    half = len(v) // 2
    left, right = v[:half], v[half:]
    for r in (3, 2, 1, 0) if inverse else (0, 1, 2, 3):
        prefix = b"sarmal-v2|room-b" + key + bytes([r])
        if r % 2 == 0:
            left = xor(left, shake256(prefix + right, len(left)))
        else:
            right = xor(right, shake256(prefix + left, len(right)))
    return left + right


# ---- SPEC "Envelope": stamp -------------------------------------------------------------------

def leading_zero_bits(h):
    return len(h) * 8 - int.from_bytes(h, "big").bit_length()


def smallest_stamp(unstamped):
    base = hashlib.sha256(b"sarmal-v2|stamp" + hashlib.sha256(unstamped).digest())
    counter = 0
    while True:
        h = base.copy()
        h.update(counter.to_bytes(8, "little"))
        if leading_zero_bits(h.digest()) >= STAMP_BITS:
            return counter
        counter += 1


# ---- X25519 (RFC 7748), for the ephemeral public key in the header ----------------------------

P = 2**255 - 19


def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


BASEPOINT = (9).to_bytes(32, "little")


# ---- checks -----------------------------------------------------------------------------------

def check_self():
    # RFC 7748, section 5.2, first test vector: guards the X25519 code above.
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    want = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    check("X25519 matches RFC 7748", x25519(k, u).hex() == want)


def check_envelope_vectors():
    vectors = json.loads((ROOT / "vectors.json").read_text(encoding="utf-8"))
    check("vectors.json has entries", len(vectors) > 0)
    for v in vectors:
        n = v["vector"]
        e = bytes.fromhex(v["envelope"])
        message = bytes.fromhex(v["message_hex"])
        body_len = len(pad(message)) + GCM_TAG
        check(f"vector {n}: length is header + padded message + tag + seal + stamp",
              len(e) == HEADER + body_len + SEAL + STAMP)
        check(f"vector {n}: version byte is 2", e[0] == 2)
        check(f"vector {n}: flags are 1 with a hand strand, 0 without",
              e[1] == (1 if v["hand_strand"] else 0))
        check(f"vector {n}: epoch is LE64 at bytes 2..10",
              int.from_bytes(e[2:10], "little") == v["epoch"])
        ephemeral = x25519(bytes.fromhex(v["sender_ephemeral_secret"]), BASEPOINT)
        check(f"vector {n}: ephemeral public key at bytes 10..42", e[10:42] == ephemeral)
        check(f"vector {n}: salt at bytes 42..58", e[42:58] == bytes.fromhex(v["salt"]))
        counter = int.from_bytes(e[-STAMP:], "little")
        check(f"vector {n}: stamp {counter} is the smallest counter with {STAMP_BITS} zero bits",
              smallest_stamp(e[:-STAMP]) == counter)
    same = [v for v in vectors if v["sender_ml_kem_randomness"] == vectors[0]["sender_ml_kem_randomness"]
            and v["recipient_epoch_ml_kem_seed"] == vectors[0]["recipient_epoch_ml_kem_seed"]]
    check("same ML-KEM seed and randomness give the same ciphertext at bytes 58..1146",
          all(v["envelope"][58 * 2:HEADER * 2] == same[0]["envelope"][58 * 2:HEADER * 2] for v in same))


def check_fixed_inputs():
    cases = json.loads((ROOT / "tools" / "crosscheck_vectors.json").read_text(encoding="utf-8"))
    kinds = {"pad": 0, "room_b": 0}
    for c in cases:
        data, want = bytes.fromhex(c["input"]), c["output"]
        kinds[c["kind"]] += 1
        if c["kind"] == "pad":
            out = pad(data)
            check(f"pad, {len(data)} bytes", out.hex() == want and unpad(out) == data
                  and len(out) % PAD == 0 and len(out) >= PAD)
        else:
            key = bytes.fromhex(c["key"])
            out = room_b(key, data)
            check(f"Room B, {len(data)} bytes", out.hex() == want and room_b(key, out, True) == data)
    check("the fixed inputs cover pad and Room B", all(kinds.values()))


def fixed_inputs():
    """The contents of crosscheck_vectors.json as this implementation computes them."""
    key = bytes(range(32))
    cases = []
    for n in (0, 1, 59, 60, 61, 124):
        m = bytes((7 * i + 1) & 0xFF for i in range(n))
        cases.append({"kind": "pad", "input": m.hex(), "output": pad(m).hex()})
    for n in (0, 1, 2, 3, 64, 65, 80):
        m = bytes((5 * i + 3) & 0xFF for i in range(n))
        cases.append({"kind": "room_b", "key": key.hex(), "input": m.hex(), "output": room_b(key, m).hex()})
    return "[\n" + ",\n".join("  " + json.dumps(c) for c in cases) + "\n]\n"


if __name__ == "__main__":
    if sys.argv[1:] == ["print-fixed-inputs"]:
        sys.stdout.write(fixed_inputs())
        sys.exit(0)
    check_self()
    check_envelope_vectors()
    check_fixed_inputs()
    print(f"\n{failures} failed")
    sys.exit(1 if failures else 0)
