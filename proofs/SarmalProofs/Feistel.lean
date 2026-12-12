/-!
# Room B: the Feistel network opens what it locks

A model of `room_b` in `src/lib.rs`. A byte is `BitVec 8` (a Rust `u8`), a buffer is a list of
bytes. The round function `F` is an arbitrary parameter: nothing here depends on SHAKE256.

Rust (`room_b`):

```text
let half = v.len() / 2;
for i in 0..4u8 {
    let round = if inverse { 3 - i } else { i };
    let (left, right) = v.split_at_mut(half);
    if round % 2 == 0 { let f = shake(.., key, &[round], right), left.len()); xor(left, &f); }
    else              { let f = shake(.., key, &[round], left),  right.len()); xor(right, &f); }
}
```

`xor(v, a)` XORs `v` with `a` byte by byte and stops at the shorter of the two
(`v.iter_mut().zip(a)`), which `xorInto` models exactly.
-/

namespace Sarmal.Feistel

/-- A Rust `u8`. -/
abbrev Byte := BitVec 8

/-- `xor` in `src/lib.rs`: XOR `a` into `v`; bytes of `v` past the end of `a` stay as they are.
The result always has the length of `v`. -/
def xorInto : List Byte → List Byte → List Byte
  | [], _ => []
  | x :: xs, [] => x :: xs
  | x :: xs, y :: ys => (x ^^^ y) :: xorInto xs ys

theorem byte_cancel (x y : Byte) : x ^^^ y ^^^ y = x := by
  first
  | rw [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]
  | simp [BitVec.xor_assoc]

theorem xorInto_length (v a : List Byte) : (xorInto v a).length = v.length := by
  induction v generalizing a with
  | nil => simp [xorInto]
  | cons x xs ih =>
    cases a with
    | nil => simp [xorInto]
    | cons y ys => simp [xorInto, ih]

/-- XORing the same bytes in twice gives the buffer back. -/
theorem xorInto_twice (v a : List Byte) : xorInto (xorInto v a) a = v := by
  induction v generalizing a with
  | nil => simp [xorInto]
  | cons x xs ih =>
    cases a with
    | nil => simp [xorInto]
    | cons y ys => simp only [xorInto, byte_cancel, ih]

theorem take_app {α : Type} (a b : List α) : (a ++ b).take a.length = a := by
  induction a with
  | nil => simp
  | cons x xs ih => simp [ih]

theorem drop_app {α : Type} (a b : List α) : (a ++ b).drop a.length = b := by
  induction a with
  | nil => simp
  | cons x xs ih => simp [ih]

variable {K : Type} (F : K → Nat → List Byte → Nat → List Byte) (key : K)

/-- One round, with the buffer split at `half` as `split_at_mut(half)` does. `F key r input n`
stands for `shake(&[b"sarmal-v2|room-b", key, &[r], input], n)`: any function at all. -/
def roundB (half r : Nat) (v : List Byte) : List Byte :=
  if r % 2 = 0 then
    xorInto (v.take half) (F key r (v.drop half) (v.take half).length) ++ v.drop half
  else
    v.take half ++ xorInto (v.drop half) (F key r (v.take half) (v.drop half).length)

/-- The round numbers in the order the loop runs them: `if inverse { 3 - i } else { i }` for
`i` in `0..4`. -/
def roundsOf (inverse : Bool) : List Nat :=
  (List.range 4).map (fun i => if inverse then 3 - i else i)

theorem roundsOf_false : roundsOf false = [0, 1, 2, 3] := by first | decide | rfl
theorem roundsOf_true : roundsOf true = [3, 2, 1, 0] := by first | decide | rfl

/-- `room_b(key, v, inverse)`: four rounds, split point `v.len() / 2` fixed before the loop. -/
def roomB (v : List Byte) (inverse : Bool) : List Byte :=
  (roundsOf inverse).foldl (fun w r => roundB F key (v.length / 2) r w) v

theorem roundB_length (half r : Nat) (v : List Byte) :
    (roundB F key half r v).length = v.length := by
  unfold roundB
  split <;> simp only [List.length_append, xorInto_length, List.length_take, List.length_drop] <;>
    omega

theorem roundB_app (half r : Nat) (a b : List Byte) (ha : a.length = half) :
    roundB F key half r (a ++ b) =
      if r % 2 = 0 then xorInto a (F key r b half) ++ b
      else a ++ xorInto b (F key r a b.length) := by
  subst ha
  simp only [roundB, take_app, drop_app]

theorem roundB_twice_app (r : Nat) (a b : List Byte) :
    roundB F key a.length r (roundB F key a.length r (a ++ b)) = a ++ b := by
  by_cases hr : r % 2 = 0
  · rw [roundB_app F key a.length r a b rfl, if_pos hr,
      roundB_app F key a.length r (xorInto a (F key r b a.length)) b (xorInto_length _ _),
      if_pos hr, xorInto_twice]
  · rw [roundB_app F key a.length r a b rfl, if_neg hr,
      roundB_app F key a.length r a (xorInto b (F key r a b.length)) rfl, if_neg hr,
      xorInto_length, xorInto_twice]

/-- Every round undoes itself, whatever `F` is, as long as the split point lies inside the
buffer (`v.len() / 2` always does). -/
theorem roundB_twice (half r : Nat) (v : List Byte) (h : half ≤ v.length) :
    roundB F key half r (roundB F key half r v) = v := by
  have ha : (v.take half).length = half := by rw [List.length_take]; omega
  have hw := roundB_twice_app F key r (v.take half) (v.drop half)
  rw [ha, List.take_append_drop] at hw
  exact hw

/-- Room B keeps the length of its input. -/
theorem roomB_length (v : List Byte) (inverse : Bool) :
    (roomB F key v inverse).length = v.length := by
  cases inverse <;>
    simp [roomB, roundsOf_false, roundsOf_true, roundB_length]

/-- **Theorem 1.** For every round function `F`, every key and every input `v`: opening
(`inverse = true`) what was locked (`inverse = false`) gives `v` back. -/
theorem roomB_open_lock (v : List Byte) : roomB F key (roomB F key v false) true = v := by
  have hh : v.length / 2 ≤ v.length := Nat.div_le_self _ _
  first
  | simp [roomB, roundsOf_false, roundsOf_true, roundB_length, roundB_twice, hh]
  | (show List.foldl (fun w r => roundB F key ((roomB F key v false).length / 2) r w)
        (roomB F key v false) (roundsOf true) = v
     rw [roomB_length, roundsOf_true]
     simp only [roomB, roundsOf_false, List.foldl_cons, List.foldl_nil]
     rw [roundB_twice F key _ 3, roundB_twice F key _ 2, roundB_twice F key _ 1,
       roundB_twice F key _ 0]
     all_goals simp [roundB_length, hh])

end Sarmal.Feistel
