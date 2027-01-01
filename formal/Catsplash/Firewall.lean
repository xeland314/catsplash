/-!
# The FORWARD chain

Model of the rules that `firewall/` installs, evaluated like iptables does:
first match wins, and the default policy is ACCEPT (the kernel default, which
Catsplash does not change).
-/
namespace Catsplash

abbrev Mac := Nat
abbrev Ip := Nat

inductive Iface | ap | wan | other
  deriving DecidableEq, Repr

structure Packet where
  inI : Iface
  outI : Iface
  srcMac : Mac
  srcIp : Ip
  dstIp : Ip
  /-- conntrack state is ESTABLISHED or RELATED -/
  established : Bool
  deriving Repr

inductive Rule
  /-- `-i ap -s ip -m mac --mac-source mac -j ACCEPT` -/
  | up (mac : Mac) (ip : Ip)
  /-- `-o ap -d ip -j ACCEPT` -/
  | down (ip : Ip)
  /-- `-o ap -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT` -/
  | est
  /-- `-i ap -j DROP` -/
  | drop
  deriving DecidableEq, Repr

def Rule.hits : Rule → Packet → Bool
  | .up m i, p => p.inI == .ap && p.srcMac == m && p.srcIp == i
  | .down i, p => p.outI == .ap && p.dstIp == i
  | .est, p => p.outI == .ap && p.established
  | .drop, p => p.inI == .ap

/-- Does the chain accept the packet? -/
def accepts : List Rule → Packet → Bool
  | [], _ => true
  | r :: c, p => if r.hits p then r != .drop else accepts c p

/-- A packet that leaves the Wi-Fi network through the gateway. -/
def Egress (p : Packet) : Prop := p.inI = .ap ∧ p.outI ≠ .ap

/-- Rules above the first DROP: the only ones a client packet can reach. -/
def active : List Rule → List Rule
  | [] => []
  | r :: c => if r = .drop then [] else r :: active c

/-- **Precedence.** With the DROP rule present, a client packet leaves the
network iff its exact MAC and IP have an ACCEPT rule above it. Conntrack state
is irrelevant, so open connections get no special treatment. -/
theorem accepts_iff {c : List Rule} {p : Packet} (hd : .drop ∈ c) (he : Egress p) :
    accepts c p = true ↔ .up p.srcMac p.srcIp ∈ active c := by
  obtain ⟨hi, ho⟩ := he
  induction c with
  | nil => simp at hd
  | cons r c ih =>
    cases r with
    | drop => simp [accepts, active, Rule.hits, hi]
    | est =>
      have := ih (by simpa using hd)
      simp [accepts, active, Rule.hits, ho, this]
    | down i =>
      have := ih (by simpa using hd)
      simp [accepts, active, Rule.hits, ho, this]
    | up m i =>
      have := ih (by simpa using hd)
      by_cases h : p.srcMac = m ∧ p.srcIp = i
      · simp [accepts, active, Rule.hits, hi, h.1, h.2]
      · simp only [accepts, active, Rule.hits, hi]
        by_cases h1 : p.srcMac = m
        · have h2 : p.srcIp ≠ i := fun e => h ⟨h1, e⟩
          simp [h1, h2] at this ⊢
          exact this
        · simp [h1, this]

/-! ## Commands. `ok = false` is a command that failed and changed nothing. -/

/-- `iptables -D`: removes the first copy. -/
def del (ok : Bool) (r : Rule) (c : List Rule) : List Rule := if ok then c.erase r else c

/-- `iptables -I FORWARD 1`. -/
def ins (ok : Bool) (r : Rule) (c : List Rule) : List Rule := if ok then r :: c else c

/-- Number of reachable copies of a rule. -/
def cnt (r : Rule) (c : List Rule) : Nat := (active c).count r

theorem active_erase {r : Rule} (hr : r ≠ .drop) (c : List Rule) :
    active (c.erase r) = (active c).erase r := by
  induction c with
  | nil => rfl
  | cons a c ih =>
    by_cases ha : a = r
    · subst ha; simp [active, hr]
    · by_cases hd : a = .drop
      · subst hd; simp [active, ha]
      · simp [active, ha, hd, ih]

theorem cnt_pos {r : Rule} {c : List Rule} : 0 < cnt r c ↔ r ∈ active c :=
  List.count_pos_iff

theorem cnt_del {r : Rule} (hr : r ≠ .drop) (ok : Bool) (x : Rule) (c : List Rule) :
    cnt x (del ok r c) = if ok ∧ x = r then cnt x c - 1 else cnt x c := by
  cases ok
  · simp [del]
  · by_cases h : x = r
    · subst h; simp [del, cnt, active_erase hr, List.count_erase_self]
    · simp [del, cnt, active_erase hr, List.count_erase_of_ne h, h]

theorem cnt_cons {r : Rule} (hr : r ≠ .drop) (x : Rule) (c : List Rule) :
    cnt x (r :: c) = if x = r then cnt x c + 1 else cnt x c := by
  by_cases h : x = r
  · subst h; simp [cnt, active, hr]
  · simp [cnt, active, hr, h, Ne.symm h]

theorem drop_del {r : Rule} (hr : r ≠ .drop) (ok : Bool) {c : List Rule} (h : .drop ∈ c) :
    .drop ∈ del ok r c := by
  cases ok
  · exact h
  · exact (List.mem_erase_of_ne hr.symm).2 h

/-! ## `firewall/allow.go`, `firewall/block.go`, `firewall/rules.go` -/

/-- Outcome of every command and query in an operation (`true` = succeeded). -/
structure Faults where
  /-- `-D` of the upload rule, in `BlockClient` -/
  blockUp : Bool := true
  /-- `-D` of the upload rule, at the start of `AllowClient` -/
  allowDelUp : Bool := true
  delDown : Bool := true
  insUp : Bool := true
  insDown : Bool := true
  insNat : Bool := true
  /-- `-D` of the upload rule when `AllowClient` rolls back -/
  rollback : Bool := true
  dbUpsert : Bool := true
  dbAuth : Bool := true
  dbDeauth : Bool := true
  dbDelete : Bool := true

/-- The deletion that safety depends on. Anything else may fail. -/
def Faults.DeleteOk (f : Faults) : Prop := f.blockUp = true

def block (f : Faults) (m : Mac) (i : Ip) (c : List Rule) : List Rule :=
  del f.delDown (.down i) (del f.blockUp (.up m i) c)

def allow (f : Faults) (m : Mac) (i : Ip) (c : List Rule) : List Rule :=
  if !f.allowDelUp then c else
  let c := del f.delDown (.down i) (del f.allowDelUp (.up m i) c)
  if !f.insUp then c else
  let c := .up m i :: c
  if !f.insDown then del f.rollback (.up m i) c else
  let c := .down i :: c
  if !f.insNat then del f.delDown (.down i) (del f.rollback (.up m i) c) else c

/-- `AllowClient` returned no error, or only `ErrQoS`. -/
def Faults.allowed (f : Faults) : Bool := f.allowDelUp && f.insUp && f.insDown && f.insNat

/-- Rules after a successful `Init`, from whatever the kernel had. `Init` aborts
the process if it cannot insert the DROP rule. -/
def init (delEst insEst : Bool) (c : List Rule) : List Rule :=
  ins insEst .est (del delEst .est (.drop :: c))

/-- **No open window.** If a crash left a DROP rule, there is one at every step of
`Init`, so restarting never opens the network. -/
theorem init_steps_drop (b d : Bool) {c : List Rule} (h : .drop ∈ c) :
    ∀ x ∈ [c, .drop :: c, del b .est (.drop :: c), init b d c], .drop ∈ x := by
  cases b <;> cases d <;> simp [h, init, ins, del]

theorem drop_block (f : Faults) (m i) {c} (h : .drop ∈ c) : .drop ∈ block f m i c :=
  drop_del (by simp) _ (drop_del (by simp) _ h)

theorem drop_allow (f : Faults) (m i) {c} (h : .drop ∈ c) : .drop ∈ allow f m i c := by
  unfold allow
  split
  · exact h
  have h0 := drop_del (r := .down i) (by simp) f.delDown
    (drop_del (r := .up m i) (by simp) f.allowDelUp h)
  have h1 := List.mem_cons_of_mem (Rule.up m i) h0
  have h2 := List.mem_cons_of_mem (Rule.down i) h1
  simp only
  split
  · exact h0
  split
  · exact drop_del (by simp) _ h1
  split
  · exact drop_del (by simp) _ (drop_del (by simp) _ h2)
  · exact h2

theorem cnt_block (f : Faults) (m i) (c) (m' i') :
    cnt (.up m' i') (block f m i c) =
      if f.blockUp ∧ m' = m ∧ i' = i then cnt (.up m' i') c - 1 else cnt (.up m' i') c := by
  simp [block, cnt_del]

/-- `AllowClient` does not touch the upload rules of other clients. -/
theorem cnt_allow_other (f : Faults) (m i) (c) {m' i'} (h : ¬(m' = m ∧ i' = i)) :
    cnt (.up m' i') (allow f m i c) = cnt (.up m' i') c := by
  unfold allow
  cases f.allowDelUp <;> cases f.insUp <;> cases f.insDown <;> cases f.insNat <;>
    simp [cnt_del, cnt_cons, h]

/-- `AllowClient` never leaves two copies of a rule, whatever step fails. -/
theorem cnt_allow_self (f : Faults) (m i) (c)
    (h : cnt (.up m i) c ≤ 1) : cnt (.up m i) (allow f m i c) ≤ 1 := by
  unfold allow
  cases f.allowDelUp <;> cases f.insUp <;> cases f.insDown <;> cases f.insNat <;>
    cases f.rollback <;> simp [cnt_del, cnt_cons] <;> omega

/-- After `Init` no client rule is reachable, even if a crash left rules behind. -/
theorem cnt_init (b d) (c) (m i) : cnt (.up m i) (init b d c) = 0 := by
  cases b <;> cases d <;> simp [init, ins, del, cnt, active]

theorem drop_init (b d) (c) : .drop ∈ init b d c := by
  cases b <;> cases d <;> simp [init, ins, del]

end Catsplash
