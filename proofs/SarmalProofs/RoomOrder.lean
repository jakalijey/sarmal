/-!
# Room order: the table, and how often each entry is picked

A model of the room order in `src/lib.rs`:

```text
pub enum Room { A, B, C }
pub const ORDERS: [[Room; 3]; 6] = [[A, B, C], [A, C, B], [B, A, C], [B, C, A], [C, A, B], [C, B, A]];
...
let order = u64::from_le_bytes(derive(&master, "order")[..8].try_into().unwrap());
... order: ORDERS[(order % 6) as usize] ...
```

A `u64` is a number `x` with `x < 2^64`; the index is `x % 6`. Because 2^64 is not a multiple of
6 (2^64 = 6 * 3074457345618258602 + 4), the six indices are NOT picked exactly equally often by a
uniform `u64`: indices 0 to 3 have one more `u64` than indices 4 and 5. The theorems below give
the exact counts.
-/

namespace Sarmal.RoomOrder

inductive Room
  | A
  | B
  | C
  deriving DecidableEq, Repr

open Room

/-- `ORDERS` in `src/lib.rs`, entry by entry. -/
def ORDERS : List (List Room) :=
  [[A, B, C], [A, C, B], [B, A, C], [B, C, A], [C, A, B], [C, B, A]]

/-- How many `x < N` satisfy `p x`. -/
def countBelow (p : Nat → Bool) : Nat → Nat
  | 0 => 0
  | n + 1 => countBelow p n + if p n then 1 else 0

/-- Among `0, 1, ..., N - 1`, the number with remainder `r` modulo 6 is `N / 6`, plus one when
`r < N % 6`. -/
theorem countBelow_mod6 (r N : Nat) (hr : r < 6) :
    countBelow (fun x => x % 6 == r) N = N / 6 + (if r < N % 6 then 1 else 0) := by
  induction N with
  | zero => simp [countBelow]
  | succ n ih =>
    simp only [countBelow]
    rw [ih]
    by_cases h1 : r < n % 6 <;> by_cases h2 : n % 6 = r <;> by_cases h3 : r < (n + 1) % 6 <;>
      (try simp [h1, h2, h3]) <;> omega

theorem two_pow_64_div : (2 : Nat) ^ 64 / 6 = 3074457345618258602 := by first | decide | rfl
theorem two_pow_64_mod : (2 : Nat) ^ 64 % 6 = 4 := by first | decide | rfl

/-- **Theorem 3a.** Each of the indices 0, 1, 2, 3 (orders ABC, ACB, BAC, BCA) is the remainder
modulo 6 of exactly 3074457345618258603 of the 2^64 values of a `u64`. -/
theorem order_count_low (r : Nat) (hr : r < 4) :
    countBelow (fun x => x % 6 == r) (2 ^ 64) = 3074457345618258603 := by
  rw [countBelow_mod6 r _ (by omega), two_pow_64_div, two_pow_64_mod, if_pos hr]

/-- **Theorem 3a.** Each of the indices 4 and 5 (orders CAB, CBA) is the remainder modulo 6 of
exactly 3074457345618258602 of the 2^64 values of a `u64`: one fewer. -/
theorem order_count_high (r : Nat) (hr1 : 4 ≤ r) (hr2 : r < 6) :
    countBelow (fun x => x % 6 == r) (2 ^ 64) = 3074457345618258602 := by
  have hn : ¬ r < 4 := by omega
  rw [countBelow_mod6 r _ hr2, two_pow_64_div, two_pow_64_mod, if_neg hn]

/-- **Theorem 3b, the deviation from 1/6 for indices 0 to 3.** With `c` the count,
`c / 2^64 - 1/6 = (6c - 2^64) / (6 * 2^64)`, and `6c = 2^64 + 2`: each of these four orders is
picked with probability exactly `1/6 + 1/(3 * 2^64)` when the `u64` is uniform. -/
theorem order_deviation_low (r : Nat) (hr : r < 4) :
    6 * countBelow (fun x => x % 6 == r) (2 ^ 64) = 2 ^ 64 + 2 := by
  rw [order_count_low r hr]
  first | decide | rfl

/-- **Theorem 3b, the deviation from 1/6 for indices 4 and 5.** `6c + 4 = 2^64`: each of these
two orders is picked with probability exactly `1/6 - 1/(3 * 2^63)` when the `u64` is uniform. -/
theorem order_deviation_high (r : Nat) (hr1 : 4 ≤ r) (hr2 : r < 6) :
    6 * countBelow (fun x => x % 6 == r) (2 ^ 64) + 4 = 2 ^ 64 := by
  rw [order_count_high r hr1 hr2]
  first | decide | rfl

/-- The six counts add up to all 2^64 values. -/
theorem order_counts_total :
    4 * 3074457345618258603 + 2 * 3074457345618258602 = (2 : Nat) ^ 64 := by
  first | decide | rfl

/-- **Theorem 3c.** `ORDERS` has six entries... -/
theorem orders_length : ORDERS.length = 6 := rfl

/-- ...each entry is an order of the three rooms (three entries, each room present)... -/
theorem orders_are_permutations :
    ∀ o ∈ ORDERS, o.length = 3 ∧ A ∈ o ∧ B ∈ o ∧ C ∈ o := by
  first
  | decide
  | simp [ORDERS]

/-- ...and every order of three different rooms appears exactly once. -/
theorem orders_each_once :
    ∀ x y z : Room, x ≠ y → y ≠ z → x ≠ z → ORDERS.count [x, y, z] = 1 := by
  intro x y z
  cases x <;> cases y <;> cases z <;>
    first
    | decide
    | simp [ORDERS]

end Sarmal.RoomOrder
