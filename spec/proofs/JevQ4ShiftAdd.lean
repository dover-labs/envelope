/- SPDX-License-Identifier: Apache-2.0 -/

namespace JevQ4

inductive Q4Weight where
  | n8 | n7 | n6 | n5 | n4 | n3 | n2 | n1
  | z0 | p1 | p2 | p3 | p4 | p5 | p6 | p7
  deriving DecidableEq, Repr

def Q4Weight.toInt : Q4Weight → Int
  | .n8 => -8 | .n7 => -7 | .n6 => -6 | .n5 => -5
  | .n4 => -4 | .n3 => -3 | .n2 => -2 | .n1 => -1
  | .z0 =>  0 | .p1 =>  1 | .p2 =>  2 | .p3 =>  3
  | .p4 =>  4 | .p5 =>  5 | .p6 =>  6 | .p7 =>  7

def shl1 (x : Int) : Int := x + x
def shl2 (x : Int) : Int := shl1 (shl1 x)
def shl3 (x : Int) : Int := shl1 (shl2 x)

def shiftAddMul (x : Int) : Q4Weight → Int
  | .z0 => 0
  | .p1 => x
  | .n1 => -x
  | .p2 => shl1 x
  | .n2 => -(shl1 x)
  | .p3 => shl1 x + x
  | .n3 => -(shl1 x + x)
  | .p4 => shl2 x
  | .n4 => -(shl2 x)
  | .p5 => shl2 x + x
  | .n5 => -(shl2 x + x)
  | .p6 => shl2 x + shl1 x
  | .n6 => -(shl2 x + shl1 x)
  | .p7 => shl3 x - x
  | .n7 => -(shl3 x - x)
  | .n8 => -(shl3 x)

theorem shiftAddMul_eq_mul (x : Int) (w : Q4Weight) :
    shiftAddMul x w = x * w.toInt := by
  cases w <;> simp [shiftAddMul, Q4Weight.toInt, shl1, shl2, shl3] <;> omega

inductive CalibrationBand where
  | tierA | tierB | tierC
  deriving DecidableEq, Repr

def bandFromMargin (margin tierA tierB : Nat) : CalibrationBand :=
  if margin ≥ tierA then .tierA
  else if margin ≥ tierB then .tierB
  else .tierC

theorem bandFromMargin_sound (m a b : Nat) :
    (bandFromMargin m a b = .tierA → m ≥ a) ∧
    (bandFromMargin m a b = .tierB → b ≤ m ∧ m < a) ∧
    (bandFromMargin m a b = .tierC → m < b) := by
  unfold bandFromMargin
  refine ⟨?_, ?_, ?_⟩
  · split <;> intro h
    · assumption
    · split at h <;> cases h
  · split <;> intro h
    · cases h
    · split at h
      · omega
      · cases h
  · split <;> intro h
    · cases h
    · split at h
      · cases h
      · omega

end JevQ4
