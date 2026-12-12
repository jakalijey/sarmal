/-!
# Padding: what `unpad` gives back, and what it refuses

A model of `pad` and `unpad` in `src/lib.rs`:

```text
pub fn pad(message: &[u8]) -> Vec<u8> {
    assert!(message_fits(message.len()), "message longer than MAX_MESSAGE bytes");
    let mut v = (message.len() as u32).to_le_bytes().to_vec();
    v.extend(message);
    v.resize(v.len().div_ceil(PAD).max(1) * PAD, 0);
    v
}
pub fn unpad(v: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    if v.len() < 4 { return Err("padding"); }
    let n = u32::from_le_bytes(v[..4].try_into().unwrap()) as usize;
    if n > v.len() - 4 { return Err("padding"); }
    Ok(v[4..4 + n].to_vec())
}
```

`PAD` is 64. The length field is 4 bytes, little-endian. `message.len() as u32` keeps the length
modulo 2^32 = 4294967296. The code refuses a message of 2^32 bytes or more: `lock_with` returns
`message-too-long` and `pad` asserts `message_fits`. The model leaves that check out and keeps
only the cast, so the theorems below say why the limit is needed: below it the message comes
back, at or above it the cast alone would cut it.
`Err("padding")` is modelled as `none`.
-/

namespace Sarmal.Padding

/-- A Rust `u8`. -/
abbrev Byte := BitVec 8

/-- `x.to_le_bytes()` for a `u32` `x` (callers pass `x < 2^32`). `BitVec.ofNat 8` keeps the low
eight bits, as a byte does. -/
def le32 (x : Nat) : List Byte :=
  [BitVec.ofNat 8 x, BitVec.ofNat 8 (x / 256), BitVec.ofNat 8 (x / 65536),
    BitVec.ofNat 8 (x / 16777216)]

/-- `u32::from_le_bytes(v[..4])`. Only read when `v` has at least 4 bytes. -/
def lengthField : List Byte → Nat
  | b0 :: b1 :: b2 :: b3 :: _ =>
    b0.toNat + 256 * b1.toNat + 65536 * b2.toNat + 16777216 * b3.toNat
  | _ => 0

/-- `Vec::resize(n, 0)`: cut to `n` bytes, or extend with zero bytes up to `n`. -/
def resize (v : List Byte) (n : Nat) : List Byte :=
  if n ≤ v.length then v.take n else v ++ List.replicate (n - v.length) 0

/-- The length `pad` resizes to: `len.div_ceil(64).max(1) * 64`. -/
def padTarget (len : Nat) : Nat := max ((len + 63) / 64) 1 * 64

/-- The length field followed by the message, before resizing. -/
def framed (m : List Byte) : List Byte := le32 (m.length % 4294967296) ++ m

def pad (m : List Byte) : List Byte := resize (framed m) (padTarget (framed m).length)

def unpad (v : List Byte) : Option (List Byte) :=
  if v.length < 4 then none
  else if v.length - 4 < lengthField v then none
  else some ((v.drop 4).take (lengthField v))

-- ---- helpers --------------------------------------------------------------------------------

theorem take_all {α : Type} : ∀ (a : List α) (n : Nat), a.length ≤ n → a.take n = a
  | [], _, _ => by simp
  | _ :: _, 0, h => by simp at h
  | x :: xs, n + 1, h => by
    have h' : xs.length ≤ n := by simp at h; omega
    simp [take_all xs n h']

theorem take_append_le {α : Type} :
    ∀ (a b : List α) (n : Nat), n ≤ a.length → (a ++ b).take n = a.take n
  | _, _, 0, _ => by simp
  | [], _, _ + 1, h => by simp at h
  | x :: xs, b, n + 1, h => by
    have h' : n ≤ xs.length := by simp at h; omega
    simp [take_append_le xs b n h']

theorem drop_app {α : Type} (a b : List α) : (a ++ b).drop a.length = b := by
  induction a with
  | nil => simp
  | cons _ _ ih => simp [ih]

theorem le32_length (x : Nat) : (le32 x).length = 4 := rfl

theorem framed_length (m : List Byte) : (framed m).length = m.length + 4 := by
  unfold framed le32
  simp only [List.length_append, List.length_cons, List.length_nil]
  omega

theorem padTarget_ge (len : Nat) : len ≤ padTarget len := by
  unfold padTarget
  first
  | omega
  | (rw [Nat.max_def]; split <;> omega)

/-- The four bytes written by `to_le_bytes` read back as the same number below 2^32. -/
theorem lengthField_le32 (x : Nat) (rest : List Byte) (h : x < 4294967296) :
    lengthField (le32 x ++ rest) = x := by
  first
  | (simp only [le32, List.cons_append, List.nil_append, lengthField, BitVec.toNat_ofNat,
      Nat.reducePow]
     omega)
  | (simp [le32, lengthField]
     omega)

theorem resize_ge (v : List Byte) (n : Nat) (h : v.length ≤ n) :
    resize v n = v ++ List.replicate (n - v.length) 0 := by
  unfold resize
  split
  · next h2 =>
    have hn : n = v.length := by omega
    subst hn
    rw [take_all _ _ (Nat.le_refl _)]
    simp
  · rfl

/-- `unpad` of a length field `x`, a message `m` with at least `x` bytes, and anything after. -/
theorem unpad_framed (x : Nat) (m z : List Byte) (hx : x ≤ m.length) (h32 : x < 4294967296) :
    unpad (le32 x ++ m ++ z) = some (m.take x) := by
  have hf : lengthField (le32 x ++ m ++ z) = x := by
    rw [List.append_assoc]; exact lengthField_le32 x (m ++ z) h32
  have hl : (le32 x ++ m ++ z).length = 4 + m.length + z.length := by
    simp only [List.length_append, le32_length]
  have hd : (le32 x ++ m ++ z).drop 4 = m ++ z := by
    have := drop_app (le32 x) (m ++ z)
    rw [le32_length] at this
    rw [List.append_assoc]; exact this
  have hc1 : ¬ (4 + m.length + z.length < 4) := by omega
  have hc2 : ¬ (4 + m.length + z.length - 4 < x) := by omega
  unfold unpad
  rw [hf, hl, hd, if_neg hc1, if_neg hc2, take_append_le _ _ _ hx]

-- ---- the theorems -------------------------------------------------------------------------

/-- **Theorem 2, general form.** For every message `m`, `unpad (pad m)` succeeds and gives back
the first `|m| mod 2^32` bytes of `m`. -/
theorem unpad_pad (m : List Byte) : unpad (pad m) = some (m.take (m.length % 4294967296)) := by
  unfold pad
  rw [resize_ge (framed m) _ (padTarget_ge _)]
  unfold framed
  exact unpad_framed _ _ _ (Nat.mod_le _ _) (Nat.mod_lt _ (by decide))

/-- **Theorem 2.** Every message shorter than 2^32 bytes comes back unchanged. -/
theorem unpad_pad_of_lt (m : List Byte) (h : m.length < 4294967296) :
    unpad (pad m) = some m := by
  rw [unpad_pad, Nat.mod_eq_of_lt h, take_all _ _ (Nat.le_refl _)]

/-- **Theorem 2, the limit.** Without the length check, no message of 2^32 bytes or more would
come back unchanged: the cast keeps its length modulo 2^32 and `unpad` returns a shorter
message. The code refuses such messages before padding them. -/
theorem unpad_pad_ne_of_ge (m : List Byte) (h : 4294967296 ≤ m.length) :
    unpad (pad m) ≠ some m := by
  rw [unpad_pad]
  intro heq
  have hlen := congrArg List.length (Option.some.inj heq)
  rw [List.length_take] at hlen
  have hmod : m.length % 4294967296 < 4294967296 := Nat.mod_lt _ (by decide)
  omega

/-- A concrete case: any message of exactly 2^32 bytes (for example 2^32 zero bytes) is padded
with a length field of 0 and comes back empty. -/
theorem pad_counterexample (m : List Byte) (h : m.length = 4294967296) :
    unpad (pad m) = some [] := by
  rw [unpad_pad, h]
  simp

/-- The padded length: `|m| + 4` rounded up to a multiple of 64, at least 64. -/
theorem pad_length (m : List Byte) :
    (pad m).length = max ((m.length + 4 + 63) / 64) 1 * 64 := by
  unfold pad
  rw [resize_ge (framed m) _ (padTarget_ge _)]
  have hp := padTarget_ge (framed m).length
  simp only [List.length_append, List.length_replicate]
  rw [framed_length] at hp ⊢
  unfold padTarget at hp ⊢
  omega

theorem pad_length_mod (m : List Byte) : (pad m).length % 64 = 0 ∧ 64 ≤ (pad m).length := by
  rw [pad_length]
  first
  | omega
  | (rw [Nat.max_def]; split <;> omega)

/-- **What `unpad` refuses, exactly:** inputs shorter than 4 bytes, and inputs whose length field
is larger than the number of bytes after it. Nothing else: in particular the bytes after the
message are not checked (they need not be zero). -/
theorem unpad_eq_none_iff (v : List Byte) :
    unpad v = none ↔ v.length < 4 ∨ v.length - 4 < lengthField v := by
  unfold unpad
  by_cases h1 : v.length < 4
  · rw [if_pos h1]; simp [h1]
  · rw [if_neg h1]
    by_cases h2 : v.length - 4 < lengthField v
    · rw [if_pos h2]; simp [h2]
    · rw [if_neg h2]
      first
      | simp [h1, h2]
      | exact ⟨fun h => nomatch h, fun h => by omega⟩

/-- **What `unpad` returns when it accepts:** the `lengthField v` bytes after the length field. -/
theorem unpad_accepts (v : List Byte) (h1 : 4 ≤ v.length) (h2 : lengthField v ≤ v.length - 4) :
    unpad v = some ((v.drop 4).take (lengthField v)) := by
  have hc1 : ¬ v.length < 4 := by omega
  have hc2 : ¬ v.length - 4 < lengthField v := by omega
  unfold unpad
  rw [if_neg hc1, if_neg hc2]

end Sarmal.Padding
