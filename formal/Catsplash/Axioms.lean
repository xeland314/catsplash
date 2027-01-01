import Lean
import Catsplash.Counterexamples
/-! Fails the build if a main result depends on `sorry` or any extra axiom. -/
open Lean Elab Command in
elab "#assert_axioms " ids:ident* : command => do
  for id in ids do
    let n ← liftCoreM <| realizeGlobalConstNoOverload id
    let bad := (← collectAxioms n).filter (· ∉ [``propext, ``Quot.sound, ``Classical.choice])
    unless bad.isEmpty do throwErrorAt id "{n} depends on {bad}"

open Catsplash in
#assert_axioms accepts_iff unauthenticated_blocked Inv.start reap_expired overQuota_refused auth_access
  forwarding_off reconcile_heals init_steps_drop Counterexamples.authenticated_passes Counterexamples.failed_delete
  Counterexamples.old_catsctl_auth_new_ip Counterexamples.race_leaks Counterexamples.old_init_window
