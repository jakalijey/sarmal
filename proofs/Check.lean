import SarmalProofs

/-! Prints the axioms each main theorem rests on. CI reads this output and fails if any theorem
depends on anything beyond the three standard axioms of Lean (`propext`, `Classical.choice`,
`Quot.sound`). An unfinished proof would show up here as `sorryAx`. -/

#print axioms Sarmal.Feistel.roomB_open_lock
#print axioms Sarmal.Feistel.roomB_length
#print axioms Sarmal.Padding.unpad_pad
#print axioms Sarmal.Padding.unpad_pad_of_lt
#print axioms Sarmal.Padding.unpad_pad_ne_of_ge
#print axioms Sarmal.Padding.pad_length
#print axioms Sarmal.Padding.pad_length_mod
#print axioms Sarmal.Padding.unpad_eq_none_iff
#print axioms Sarmal.Padding.unpad_accepts
#print axioms Sarmal.Padding.pad_counterexample
#print axioms Sarmal.RoomOrder.countBelow_mod6
#print axioms Sarmal.RoomOrder.order_count_low
#print axioms Sarmal.RoomOrder.order_count_high
#print axioms Sarmal.RoomOrder.order_deviation_low
#print axioms Sarmal.RoomOrder.order_deviation_high
#print axioms Sarmal.RoomOrder.order_counts_total
#print axioms Sarmal.RoomOrder.orders_length
#print axioms Sarmal.RoomOrder.orders_are_permutations
#print axioms Sarmal.RoomOrder.orders_each_once
