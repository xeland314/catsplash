import Catsplash.Session
/-!
# Safety

Operations are atomic up to `Reachable`: in Go, `DB.SessionMu` serializes them.
`Interleaved` drops that assumption, since `catsctl` is a separate process.
-/
namespace Catsplash

/-- The DROP rule is in place, and each reachable upload rule is unique and
belongs to an authenticated client with that IP. -/
structure Inv (w : World) : Prop where
  drop : .drop ∈ w.chain
  uniq : ∀ m i, cnt (.up m i) w.chain ≤ 1
  owned : ∀ m i, 0 < cnt (.up m i) w.chain → w.Authenticated m i

/-- **Fail-secure.** In a state satisfying the invariant, only the packets of an
authenticated client, with its registered MAC and IP, leave the network. -/
theorem Inv.secure {w : World} (h : Inv w) {p : Packet} (he : Egress p) (hp : w.passes p) :
    w.Authenticated p.srcMac p.srcIp :=
  h.owned _ _ (cnt_pos.2 ((accepts_iff h.drop he).1 hp.2))

/-! ## Every operation keeps the invariant -/

/-- Blocking a client and then rewriting only its row is safe. -/
theorem Inv.block_set {w : World} (h : Inv w) {f : Faults} (hf : f.DeleteOk) {m : Mac} {c : Client}
    (hc : w.db m = some c) {db : Db} (hdb : ∀ x, x ≠ m → db x = w.db x) :
    Inv { w with chain := block f m c.ip w.chain, db := db } := by
  refine ⟨drop_block _ _ _ h.drop, fun m' i' => ?_, fun m' i' hp => ?_⟩
  · have := h.uniq m' i'
    simp only [cnt_block]; split <;> omega
  · simp only [cnt_block, (show f.blockUp = true from hf), true_and] at hp
    have hu := h.uniq m' i'
    split at hp
    · omega
    · rename_i hne
      obtain ⟨c', h1, h2, h3⟩ := h.owned m' i' hp
      by_cases hm : m' = m
      · subst hm
        rw [hc] at h1; cases h1
        exact absurd ⟨rfl, h3.symm⟩ hne
      · exact ⟨c', by simpa [hdb m' hm] using h1, h2, h3⟩

/-- Adding the rule of an authenticated client is safe. -/
theorem Inv.allow_auth {w : World} (h : Inv w) (f : Faults) {m : Mac} {i : Ip}
    (ha : w.Authenticated m i) : Inv { w with chain := allow f m i w.chain } := by
  refine ⟨drop_allow _ _ _ h.drop, fun m' i' => ?_, fun m' i' hp => ?_⟩
  · by_cases he : m' = m ∧ i' = i
    · obtain ⟨rfl, rfl⟩ := he
      exact cnt_allow_self f _ _ _ (h.uniq _ _)
    · simpa only [cnt_allow_other f m i w.chain he] using h.uniq m' i'
  · by_cases he : m' = m ∧ i' = i
    · obtain ⟨rfl, rfl⟩ := he; exact ha
    · simp only [cnt_allow_other f m i w.chain he] at hp
      exact h.owned m' i' hp

/-- Rewriting a row is safe if its reachable rules match the new one. -/
theorem Inv.set_row {w : World} (h : Inv w) {m : Mac} {v : Client}
    (hv : ∀ i, 0 < cnt (.up m i) w.chain → v.auth = true ∧ v.ip = i) :
    Inv { w with db := w.db.set m (some v) } := by
  refine ⟨h.drop, h.uniq, fun m' i' hp => ?_⟩
  by_cases hm : m' = m
  · subst hm; exact ⟨v, ite_eq_left rfl, hv i' hp⟩
  · obtain ⟨c, h1, h2⟩ := h.owned m' i' hp
    exact ⟨c, by simpa [Db.set, hm] using h1, h2⟩

/-- After blocking its registered IP, a client has no reachable rule at all. -/
theorem Inv.block_free {w : World} (h : Inv w) {f : Faults} (hf : f.DeleteOk) {m : Mac} {c : Client}
    (hc : w.db m = some c) (j : Ip) : cnt (.up m j) (block f m c.ip w.chain) = 0 := by
  have hu := h.uniq m j
  rw [cnt_block]
  split
  · omega
  · rename_i hne
    refine Nat.eq_zero_of_not_pos fun hp => ?_
    obtain ⟨c', h1, _, h3⟩ := h.owned m j hp
    rw [hc] at h1; cases h1
    exact hne ⟨hf, rfl, h3.symm⟩

/-- Trying to block a client without changing its row is always safe. -/
theorem Inv.block_keep {w : World} (h : Inv w) (f : Faults) (m i) :
    Inv { w with chain := block f m i w.chain } := by
  have hle : ∀ m' i', cnt (.up m' i') (block f m i w.chain) ≤ cnt (.up m' i') w.chain :=
    fun _ _ => by rw [cnt_block]; split <;> omega
  exact ⟨drop_block _ _ _ h.drop, fun _ _ => Nat.le_trans (hle _ _) (h.uniq _ _),
    fun _ _ hp => h.owned _ _ (Nat.lt_of_lt_of_le hp (hle _ _))⟩

/-- Granting access is safe if the client has no reachable rule for another IP. -/
theorem Inv.grant {w : World} (h : Inv w) (f : Faults) {m : Mac} {i : Ip} (now : Int)
    (hfree : ∀ j, 0 < cnt (.up m j) w.chain → j = i) : Inv (grant f m i now w) := by
  unfold Catsplash.grant
  cases f.dbUpsert
  · exact h
  cases f.dbAuth
  · refine h.set_row fun j hj => ⟨?_, (hfree j hj).symm⟩
    obtain ⟨c, h1, h2, _⟩ := h.owned m j hj
    simp [h1, h2]
  · have ha := Inv.allow_auth (i := i)
      (h.set_row (v := { (w.db m).getD { auth := false, ip := i } with
        ip := i, lastSeen := now, auth := true, connectedAt := now })
        fun j hj => ⟨rfl, (hfree j hj).symm⟩) f
      ⟨_, ite_eq_left rfl, rfl, rfl⟩
    simp only [Bool.not_true, Bool.false_eq_true, ite_false]
    split
    · exact ha
    · split
      · rename_i hb
        refine ha.block_set (f := f) (by simpa [Faults.DeleteOk] using (Bool.and_eq_true _ _ ▸ hb).1)
          (ite_eq_left rfl) fun x hx => ?_
        simp [Db.set, hx]
      · exact ha.block_keep f m i

theorem Inv.free_of_not_auth {w : World} (h : Inv w) {m : Mac}
    (hn : ∀ i, ¬ w.Authenticated m i) (i : Ip) : cnt (.up m i) w.chain = 0 :=
  Nat.eq_zero_of_not_pos fun hp => hn i (h.owned m i hp)

/-- Authenticating is safe whatever fails. -/
theorem Inv.auth {w : World} (h : Inv w) (f : Faults) (m i now) : Inv (auth f m i now w) := by
  unfold Catsplash.auth
  cases hc : w.db m with
  | none =>
    refine h.grant f now fun j hj => ?_
    obtain ⟨_, h1, _⟩ := h.owned m j hj
    simp [hc] at h1
  | some c =>
    simp only
    split
    · exact h
    split
    · exact h.block_keep f m c.ip
    rename_i hb
    cases ha : c.auth with
    | false =>
      simp only [Bool.false_eq_true, ite_false]
      split
      · exact h
      · refine h.grant f now fun j hj => ?_
        obtain ⟨_, h1, h2, _⟩ := h.owned m j hj
        rw [hc] at h1; cases h1; simp [ha] at h2
    | true =>
      have hf : f.DeleteOk := by simpa [ha, Faults.DeleteOk] using hb
      simp only [ite_true]
      split
      · exact h.block_keep f m c.ip
      · refine (h.block_keep f m c.ip).grant f now fun j hj => ?_
        simp [h.block_free hf hc j] at hj

/-- `catsctl auth` is safe whatever fails. -/
theorem Inv.cliAuth {w : World} (h : Inv w) (f : Faults) (m i now) :
    Inv (cliAuth f m i now w) := by
  unfold Catsplash.cliAuth
  cases hc : w.db m with
  | none =>
    refine h.grant f now fun j hj => ?_
    obtain ⟨_, h1, _⟩ := h.owned m j hj
    simp [hc] at h1
  | some c =>
    simp only
    split
    · rename_i hi
      refine h.grant f now fun j hj => ?_
      obtain ⟨_, h1, _, h3⟩ := h.owned m j hj
      rw [hc] at h1; cases h1; exact h3.symm.trans hi
    · split
      · rename_i hf
        refine (h.block_keep f m c.ip).grant f now fun j hj => ?_
        simp [h.block_free hf hc j] at hj
      · exact h.block_keep f m c.ip

theorem Inv.evict {w : World} (h : Inv w) {f : Faults} (hf : f.DeleteOk) (m) :
    Inv (evict f m w) := by
  unfold Catsplash.evict
  split
  · exact h
  · rename_i c hc
    refine h.block_set hf hc fun x hx => ?_
    cases f.dbDeauth <;> simp [Db.set, hx]

theorem Inv.erase {w : World} (h : Inv w) {f : Faults} (hf : f.DeleteOk) (m) :
    Inv (erase f m w) := by
  unfold Catsplash.erase
  split
  · exact h
  · rename_i c hc
    refine h.block_set hf hc fun x hx => ?_
    cases f.dbDelete <;> simp [Db.set, hx]

/-- Changing the bandwidth is safe whatever fails. -/
theorem Inv.band {w : World} (h : Inv w) (f : Faults) (m) :
    Inv (band f m w) := by
  unfold Catsplash.band
  split
  · exact h
  · rename_i c hc
    split
    · rename_i ha
      exact (h.block_keep f m c.ip).allow_auth f ⟨c, hc, ha, rfl⟩
    · exact h

theorem Inv.reapOne {w : World} (h : Inv w) {f : Faults} (hf : f.DeleteOk) (k now m) :
    Inv (reapOne k now f m w) := by
  unfold Catsplash.reapOne
  split
  · exact h
  · split
    · exact h.evict hf m
    · exact h

theorem active_filter (P : Rule → Bool) (hP : P .drop = true) (c : List Rule) :
    active (c.filter P) = (active c).filter P := by
  induction c with
  | nil => rfl
  | cons a c ih =>
    by_cases hd : a = .drop
    · subst hd; simp [active, hP]
    · cases ha : P a <;> simp [active, ha, hd, ih]

/-- After reconciling, a reachable rule always has an authenticated owner. -/
theorem reconcile_owned {w : World} {m i} (hp : 0 < cnt (.up m i) (reconcile w).chain) :
    w.Authenticated m i := by
  have h := cnt_pos.1 hp
  unfold Catsplash.reconcile at h
  simp only at h
  rw [active_filter _ rfl, List.mem_filter] at h
  have h2 := h.2
  simp only at h2
  split at h2
  · rename_i c hc
    simp at h2
    exact ⟨c, hc, h2.1, h2.2⟩
  · simp at h2

theorem Inv.reconcile {w : World} (h : Inv w) : Inv (reconcile w) := by
  refine ⟨by simpa [Catsplash.reconcile] using h.drop, fun m i => ?_, fun _ _ => reconcile_owned⟩
  refine Nat.le_trans ?_ (h.uniq m i)
  unfold Catsplash.reconcile cnt
  simp only
  rw [active_filter _ rfl]
  exact List.filter_sublist.count_le _

/-- **Recovery.** Starting restores the invariant from *any* state: leftover
rules from a crash, a database that disagrees with them, or both. -/
theorem Inv.start (w : World) (b d fwd) (f : Mac → Faults) (ms : List Mac) :
    Inv (start b d fwd f ms w) := by
  have h0 : Inv { w with chain := init b d w.chain, fwd := fwd } :=
    ⟨drop_init .., fun _ _ => by simp [cnt_init], fun _ _ hp => by simp [cnt_init] at hp⟩
  unfold Catsplash.start
  generalize ({ w with chain := init b d w.chain, fwd := fwd } : World) = w' at h0
  induction ms generalizing w' with
  | nil => exact h0
  | cons m ms ih =>
    refine ih _ ?_
    show Inv (restoreOne (f m) m w')
    unfold restoreOne
    split
    · exact h0
    · rename_i c hc
      split
      · rename_i ha; exact h0.allow_auth (f m) ⟨c, hc, ha, rfl⟩
      · exact h0

/-! ## All reachable states -/

/-- States of a running Catsplash. `start` begins from an arbitrary state, so a
crash at any point followed by a restart is covered. -/
inductive Reachable : World → Prop
  | start (w b d fwd f ms) : Reachable (start b d fwd f ms w)
  | auth {w} (f m i now) : Reachable w → Reachable (auth f m i now w)
  | cliAuth {w} (f m i now) : Reachable w → Reachable (cliAuth f m i now w)
  /-- kick, or exhausted quota -/
  | evict {w f} (m) : Reachable w → f.DeleteOk → Reachable (evict f m w)
  | erase {w f} (m) : Reachable w → f.DeleteOk → Reachable (erase f m w)
  | band {w} (f m) : Reachable w → Reachable (band f m w)
  | reconcile {w} : Reachable w → Reachable (reconcile w)
  | reapOne {w f} (k now m) : Reachable w → f.DeleteOk → Reachable (reapOne k now f m w)
  /-- traffic accounting, `extend` and `limit`: state and IP do not change -/
  | touch {w : World} {m c c'} : Reachable w → w.db m = some c → c'.auth = c.auth → c'.ip = c.ip →
      Reachable { w with db := w.db.set m (some c') }

theorem Reachable.inv {w : World} (h : Reachable w) : Inv w := by
  induction h with
  | start w b d fwd f ms => exact Inv.start w b d fwd f ms
  | auth f m i now _ ih => exact ih.auth f m i now
  | cliAuth f m i now _ ih => exact ih.cliAuth f m i now
  | evict m _ hf ih => exact ih.evict hf m
  | erase m _ hf ih => exact ih.erase hf m
  | band f m _ ih => exact ih.band f m
  | reconcile _ ih => exact ih.reconcile
  | reapOne k now m _ hf ih => exact ih.reapOne hf k now m
  | @touch w m c c' _ hc ha hi ih =>
    refine ⟨ih.drop, ih.uniq, fun m' i' hp => ?_⟩
    obtain ⟨d, h1, h2, h3⟩ := ih.owned m' i' hp
    by_cases hm : m' = m
    · subst hm
      rw [hc] at h1; cases h1
      exact ⟨c', by simp [Db.set], ha.trans h2, hi.trans h3⟩
    · exact ⟨d, by simpa [Db.set, hm] using h1, h2, h3⟩

/-- **Main theorem.** In every reachable state, a client that is unknown,
pending, kicked or erased gets no packet out, including on open connections. -/
theorem unauthenticated_blocked {w : World} (h : Reachable w) {p : Packet} (he : Egress p)
    (hn : ¬ w.Authenticated p.srcMac p.srcIp) : ¬ w.passes p :=
  fun hp => hn (h.inv.secure he hp)

/-! ## Access is never lost for good -/

theorem grant_access (m i now) (w : World) :
    .up m i ∈ active (grant {} m i now w).chain := by
  simp [grant, Faults.allowed, allow, active]

/-- **Recovery by the client.** From any state, accepting the terms again gives
access if nothing fails this time. In particular, a client that the database
shows as authenticated but has no rule is not stuck. -/
theorem auth_access (m i now) {w : World} (hq : ∀ c, w.db m = some c → c.overQuota = false) :
    .up m i ∈ active (auth {} m i now w).chain := by
  unfold auth
  cases hc : w.db m with
  | none => exact grant_access ..
  | some c =>
    simp only [hq c hc]
    split
    · rename_i h
      simp at h
      exact h.2
    · simpa using grant_access ..

/-! ## Expiry and quota -/

theorem reapOne_db_ne {k now f m w x} (h : x ≠ m) : (reapOne k now f m w).db x = w.db x := by
  unfold reapOne
  split
  · rfl
  · split
    · unfold evict
      split
      · rfl
      · cases f.dbDeauth <;> simp [Db.set, h]
    · rfl

theorem reapOne_cnt_le (k now f m w m' i') :
    cnt (.up m' i') (reapOne k now f m w).chain ≤ cnt (.up m' i') w.chain := by
  unfold reapOne
  split
  · exact Nat.le_refl _
  · split
    · unfold evict
      split
      · exact Nat.le_refl _
      · simp only [cnt_block]; split <;> omega
    · exact Nat.le_refl _

theorem reap_cnt_le (k now f ms w m' i') :
    cnt (.up m' i') (reap k now f ms w).chain ≤ cnt (.up m' i') w.chain := by
  induction ms generalizing w with
  | nil => exact Nat.le_refl _
  | cons m ms ih => exact Nat.le_trans (ih _) (reapOne_cnt_le ..)

theorem reapOne_fwd (k now f m w) : (reapOne k now f m w).fwd = w.fwd := by
  unfold reapOne evict; repeat' split
  all_goals rfl

/-- **Expiry.** After a reaper pass, whoever still gets packets out had a session
that was authenticated and not expired, even if the database update failed. -/
theorem reap_expired {w : World} (h : Inv w) (k : Config) (now : Int) {f : Mac → Faults}
    (hf : ∀ m, (f m).DeleteOk) {ms : List Mac} {p : Packet} (he : Egress p)
    (hm : p.srcMac ∈ ms) (hp : (reap k now f ms w).passes p) :
    ∃ c, w.db p.srcMac = some c ∧ c.auth = true ∧ c.ip = p.srcIp ∧ c.expired k now = false := by
  have hinv : Inv (reap k now f ms w) := by
    clear hm hp
    induction ms generalizing w with
    | nil => exact h
    | cons m ms ih => exact ih (h.reapOne (hf m) k now m)
  have hc : 0 < cnt (.up p.srcMac p.srcIp) (reap k now f ms w).chain :=
    cnt_pos.2 ((accepts_iff hinv.drop he).1 hp.2)
  clear hp hinv
  induction ms generalizing w with
  | nil => simp at hm
  | cons m ms ih =>
    by_cases hmm : p.srcMac = m
    · have h1 : 0 < cnt (.up p.srcMac p.srcIp) (reapOne k now (f m) m w).chain :=
        Nat.lt_of_lt_of_le hc (reap_cnt_le k now f ms _ _ _)
      obtain ⟨c, c1, c2, c3⟩ := h.owned _ _ (Nat.lt_of_lt_of_le h1 (reapOne_cnt_le ..))
      refine ⟨c, c1, c2, c3, ?_⟩
      cases hx : c.expired k now with
      | false => rfl
      | true =>
        have hu := h.uniq p.srcMac p.srcIp
        subst hmm
        simp [reapOne, evict, c1, c2, hx, cnt_block, show (f p.srcMac).blockUp = true from hf p.srcMac, c3] at h1
        omega
    · have := ih (h.reapOne (hf m) k now m) (by simpa [hmm] using hm) hc
      simpa [reapOne_db_ne hmm] using this

/-- **Quota.** A pending client over its quota cannot authenticate again. -/
theorem overQuota_refused (f m i now) {w : World} {c : Client} (hc : w.db m = some c)
    (ha : c.auth = false) (hq : c.overQuota = true) : auth f m i now w = w := by
  simp [auth, hc, ha, hq]

/-- **Shutdown.** With forwarding off, removing the DROP rule is harmless. -/
theorem forwarding_off {w : World} (h : w.fwd = false) (p : Packet) : ¬ w.passes p := by
  simp [World.passes, h]

/-! ## When deletions fail or operations interleave -/

/-- Any interleaving of single steps, with any fault: arbitrary database writes
(a handler, the reaper or `catsctl`, at any point) and rule changes that are
partial or for the wrong client. Nothing removes the DROP rule. -/
inductive Interleaved : World → Prop
  | start (w b d fwd f ms) : Interleaved (start b d fwd f ms w)
  | db {w : World} (db : Db) : Interleaved w → Interleaved { w with db := db }
  | block {w : World} (f m i) : Interleaved w → Interleaved { w with chain := block f m i w.chain }
  | allow {w : World} (f m i) : Interleaved w → Interleaved { w with chain := allow f m i w.chain }
  | reconcile {w} : Interleaved w → Interleaved (reconcile w)

theorem Interleaved.drop {w : World} (h : Interleaved w) : .drop ∈ w.chain := by
  induction h with
  | start w b d fwd f ms => exact (Inv.start w b d fwd f ms).drop
  | db _ _ ih => exact ih
  | block f m i _ ih => exact drop_block f m i ih
  | allow f m i _ ih => exact drop_allow f m i ih
  | reconcile _ ih => simpa [Catsplash.reconcile] using ih

/-- **Self-healing.** Whatever happened before, a complete reconciliation leaves
only authenticated clients with access. -/
theorem reconcile_heals {w : World} (h : Interleaved w) {p : Packet} (he : Egress p)
    (hp : (reconcile w).passes p) : w.Authenticated p.srcMac p.srcIp :=
  reconcile_owned (cnt_pos.2 ((accepts_iff h.reconcile.drop he).1 hp.2))

end Catsplash
