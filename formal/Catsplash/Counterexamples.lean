import Catsplash.Safety
/-!
# Runs that fail open

In each one a client that is *not* authenticated still gets packets out. The
`old_` ones are the behavior of v0.2.1, already fixed. The others are still
possible, and last until the next reconciliation (`reconcile_heals`).
-/
namespace Catsplash.Counterexamples

/-- Catsplash just started, with an empty database. -/
def fresh : World := start true true true (fun _ => {}) [] ⟨fun _ => none, [], false⟩

/-- A packet to the Internet from client 1. -/
def pkt (i : Ip) : Packet := ⟨.ap, .wan, 1, i, 8888, false⟩

/-- Sanity check: the model is not safe just because it blocks everyone. -/
theorem authenticated_passes : (auth {} 1 5 0 fresh).passes (pkt 5) := ⟨by decide, by decide⟩

def leaks (w : World) (p : Packet) : Prop :=
  Egress p ∧ w.passes p ∧ ¬ w.Authenticated p.srcMac p.srcIp

/-- If `iptables -D` fails, a kicked client keeps its rule for now. In v0.2.1 it
kept it for good, because the error was ignored. -/
theorem failed_delete :
    leaks (evict { blockUp := false } 1 (auth {} 1 5 0 fresh)) (pkt 5) := by
  refine ⟨by simp [Egress, pkt], ⟨by decide, by decide⟩, ?_⟩
  rintro ⟨c, h1, h2, _⟩
  have : some c = some ⟨false, 5, 0, 0, 0, 0⟩ := h1.symm.trans (by decide)
  cases this; cases h2

/-- In v0.2.1 `catsctl auth` was just `grant`: with a new IP it kept the rule of the
old one, and a kick only removed the new one. No command fails here. -/
theorem old_catsctl_auth_new_ip :
    leaks (evict {} 1 (grant {} 1 6 0 (auth {} 1 5 0 fresh))) (pkt 5) := by
  refine ⟨by simp [Egress, pkt], ⟨by decide, by decide⟩, ?_⟩
  rintro ⟨c, h1, h2, _⟩
  have : some c = some ⟨false, 6, 0, 0, 0, 0⟩ := h1.symm.trans (by decide)
  cases this; cases h2

/-- A kick that runs between the database and firewall steps of an authentication.
In v0.2.1 any handler could do this; now only `catsctl`, a separate process. -/
def race : World :=
  let w := { fresh with db := fresh.db.set 1 (some { auth := true, ip := 5 }) } -- auth: database
  let w := evict {} 1 w                                                          -- kick, complete
  { w with chain := allow {} 1 5 w.chain }                                       -- auth: firewall

theorem race_leaks : leaks race (pkt 5) := by
  refine ⟨by simp [Egress, pkt], ⟨by decide, by decide⟩, ?_⟩
  rintro ⟨c, h1, h2, _⟩
  have : some c = some ⟨false, 5, 0, 0, 0, 0⟩ := h1.symm.trans (by decide)
  cases this; cases h2

/-- After a crash, forwarding is still on. In v0.2.1 `Init` deleted the DROP rule
before inserting the new one: in between, or if that failed, anyone got out.
`init_steps_drop` rules this out now. -/
theorem old_init_window :
    leaks { fresh with chain := del true .drop fresh.chain } (pkt 5) := by
  refine ⟨by simp [Egress, pkt], ⟨by decide, by decide⟩, ?_⟩
  rintro ⟨c, h1, _⟩
  have : some c = none := h1.symm.trans (by decide)
  cases this

end Catsplash.Counterexamples
