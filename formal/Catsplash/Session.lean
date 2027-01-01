import Catsplash.Firewall
/-!
# Sessions

The `clients` table plus the FORWARD chain, and the operations that change them.
-/
namespace Catsplash

structure Client where
  /-- `state = 'authenticated'` -/
  auth : Bool
  ip : Ip
  connectedAt : Int := 0
  lastSeen : Int := 0
  used : Nat := 0
  /-- 0 = unlimited -/
  quota : Nat := 0
  deriving DecidableEq, Repr

/-- `overQuota` in `server/handler_auth.go`. -/
def Client.overQuota (c : Client) : Bool := c.quota > 0 && c.used ≥ c.quota

structure Config where
  sessionTimeout : Int
  idleTimeout : Int

/-- The check in `Reaper.RunOnce`. -/
def Client.expired (k : Config) (now : Int) (c : Client) : Bool :=
  (k.sessionTimeout > 0 && now - c.connectedAt ≥ k.sessionTimeout) ||
  (k.idleTimeout > 0 && now - c.lastSeen ≥ k.idleTimeout)

abbrev Db := Mac → Option Client

def Db.set (db : Db) (m : Mac) (v : Option Client) : Db := fun x => if x = m then v else db x

structure World where
  db : Db
  chain : List Rule
  /-- `net.ipv4.ip_forward` -/
  fwd : Bool

/-- The kernel forwards this packet. -/
def World.passes (w : World) (p : Packet) : Prop := w.fwd = true ∧ accepts w.chain p = true

def World.Authenticated (w : World) (m : Mac) (i : Ip) : Prop :=
  ∃ c, w.db m = some c ∧ c.auth = true ∧ c.ip = i

/-! ## Operations -/

/-- `UpsertClient`, `Authenticate` and `AllowClient`. If the rules cannot be added,
the session is undone, but only once it is certain that no rule remains. -/
def grant (f : Faults) (m : Mac) (i : Ip) (now : Int) (w : World) : World :=
  if !f.dbUpsert then w else
  let c := { (w.db m).getD { auth := false, ip := i } with ip := i, lastSeen := now }
  if !f.dbAuth then { w with db := w.db.set m (some c) } else
  let w' := { w with
    db := w.db.set m (some { c with auth := true, connectedAt := now })
    chain := allow f m i w.chain }
  if f.allowed then w' else
  let w' := { w' with chain := block f m i w'.chain }
  if f.blockUp && f.dbDeauth then
    { w' with db := w'.db.set m (some { c with auth := false, connectedAt := now }) }
  else w'

/-- `handleAuth`, once the nonce, the consent and the MAC have been checked. -/
def auth (f : Faults) (m : Mac) (i : Ip) (now : Int) (w : World) : World :=
  match w.db m with
  | none => grant f m i now w
  | some c =>
    if c.auth && c.ip == i && (active w.chain).contains (.up m i) then w else
    if c.auth && !f.blockUp then { w with chain := block f m c.ip w.chain } else
    let w' := if c.auth then { w with chain := block f m c.ip w.chain } else w
    if c.overQuota then w' else grant f m i now w'

/-- `catsctl auth`: removes the rule of the previous IP, and stops if it cannot. -/
def cliAuth (f : Faults) (m : Mac) (i : Ip) (now : Int) (w : World) : World :=
  match w.db m with
  | none => grant f m i now w
  | some c =>
    if c.ip = i then grant f m i now w else
    let w' := { w with chain := block f m c.ip w.chain }
    if f.blockUp then grant f m i now w' else w'

/-- `BlockClient` and `Deauthenticate`: kick, expiry and exhausted quota. -/
def evict (f : Faults) (m : Mac) (w : World) : World :=
  match w.db m with
  | none => w
  | some c =>
    { w with
      chain := block f m c.ip w.chain
      db := if f.dbDeauth then w.db.set m (some { c with auth := false }) else w.db }

/-- `handleDataDeletion`. -/
def erase (f : Faults) (m : Mac) (w : World) : World :=
  match w.db m with
  | none => w
  | some c =>
    { w with
      chain := block f m c.ip w.chain
      db := if f.dbDelete then w.db.set m none else w.db }

/-- `catsctl band` on an authenticated client: block, then allow again. -/
def band (f : Faults) (m : Mac) (w : World) : World :=
  match w.db m with
  | none => w
  | some c => if c.auth then { w with chain := allow f m c.ip (block f m c.ip w.chain) } else w

/-- One client of a reaper pass. -/
def reapOne (k : Config) (now : Int) (f : Faults) (m : Mac) (w : World) : World :=
  match w.db m with
  | none => w
  | some c => if c.auth && c.expired k now then evict f m w else w

/-- A reaper pass over the listed clients, each with its own faults. -/
def reap (k : Config) (now : Int) (f : Mac → Faults) (ms : List Mac) (w : World) : World :=
  ms.foldl (fun w m => reapOne k now (f m) m w) w

/-- `AllowClient` for one client restored at startup. -/
def restoreOne (f : Faults) (m : Mac) (w : World) : World :=
  match w.db m with
  | none => w
  | some c => if c.auth then { w with chain := allow f m c.ip w.chain } else w

/-- Process start: `Init`, then restore the listed clients. -/
def start (b d fwd : Bool) (f : Mac → Faults) (ms : List Mac) (w : World) : World :=
  ms.foldl (fun w m => restoreOne (f m) m w) { w with chain := init b d w.chain, fwd := fwd }

/-- `Firewall.Reconcile`, when every deletion succeeds: removes the upload rules
without a matching authenticated client. -/
def reconcile (w : World) : World :=
  { w with chain := w.chain.filter fun
      | .up m i => match w.db m with
        | some c => c.auth && c.ip == i
        | none => false
      | _ => true }

end Catsplash
