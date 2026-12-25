# Isolation

A snapshot judged suspect or infected is evidence, and the snapshots before it
are what a recovery will be taken from. Ordinary retention would take both: a
snapshot set keeps its backups for its lock (thirty days by default) and then lets
its keep rules decide. An incident can outlast that. So the moment a verdict is not
clean, the control plane isolates it, and keeps it isolated for as long as the
incident needs:

- **Holds the snapshot** the verdict was on, and the **48 snapshots recorded
  before it** (`IsolateBefore`), for the asset's isolation hold (`isolation_hold`,
  14 days by default). It uses ARK's compliance lock, which only grows: a lock
  already longer is left as it is. A locked backup cannot be forgotten, by
  retention or by anyone with the cluster token, until it ends.
- **Records the isolation** in the ledger (`isolation`): the snapshot, its verdict,
  the hold's end, the snapshots held, and any the catalog no longer had.
- **Renews the hold while the incident is open.** Every tick, if any snapshot of an
  open incident has less than half a hold left, the control plane extends all of
  them to a whole hold from now and records it (`isolation` with `renewal`). A
  lock only grows, so renewing is extending. An incident nobody has dealt with
  stays held for as long as it is open.
- **Catches up.** Every tick, a verdict that is not clean and has no isolation (the
  control plane stopped between the two) is isolated.

The hold is short on purpose. A three-year lock on 49 snapshots for every false
alarm is what an incident cost before: the same 49 snapshots held 14 days past the
decision, not 1,095 (arithmetic, not a measurement; what that saves in storage
depends on how much the snapshots differ).

## How an incident ends

- **Recovery.** At the cutover the incident closes as `recovered`. The snapshots it
  held are extended to the asset's **evidence lock** (`evidence_lock`, one year by
  default), once, and recorded (`isolation` with `evidence`). They are what the
  attack looked like, and a recovery's old tree is kept beside it for the same reason.
  A crash between the close and the lock is finished by the next tick.
- **Dismissal.** Operators say the incident was a false alarm
  ([operate.md](operate.md#a-false-alarm)). The incident closes as `dismissed`, and
  nothing renews its hold: it lapses by itself, at the end of the current period
  (a hold at most; a snapshot's own lock, thirty days from when it was made, still
  applies). Until then the snapshots stay protected; dismissing does not unlock
  anything.

If the control plane is down for longer than half a hold, an open incident's hold
can run out. The snapshots' own lock (thirty days by default) still applies, and the
control plane renews as soon as it is back. Keep the hold well above the longest
outage you would accept.

An isolated snapshot is still restorable, and still evidence the analyzer and the
investigator read. Recovery does not take one as its base unless a person says so.

Locks are times on ARK's leader, so they are set from the real clock, not the
schedule's.

## How it was checked

- An infected verdict (a canary encrypted on the host): its snapshot and the two
  before it held for the isolation hold, recorded, and refused when forgotten; the
  next tick isolates nothing again.
- A hold of six seconds in a real cluster: with plenty left, no renewal; with less
  than half left, one renewal that extends every snapshot; once the incident is
  dismissed, no more, and every snapshot can be forgotten when it ends. A real
  attack's hold is renewed, and after the cutover its snapshots get the evidence
  lock, once. Each of these fails when its step is taken out of the code.
- A suspect verdict recorded with no isolation after it: isolated at the next tick.
- Retention, in a real cluster with a one-minute lock and `keep_last` 1: the first
  snapshot, not isolated, is forgotten once its minute is up; the isolated two and
  the newest stay. That test waits the minute, and `go test -short` skips it.
