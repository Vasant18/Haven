# Isolation

A snapshot judged suspect or infected is evidence, and the snapshots before it
are what a recovery will be taken from. Ordinary retention would take both: a
snapshot set keeps its backups for its lock (thirty days by default) and then lets
its keep rules decide. An incident can outlast that. So the moment a verdict is not
clean, the control plane isolates it:

- **Locks the snapshot** the verdict was on, and the **48 snapshots recorded
  before it** (`IsolateBefore`), for the asset's ledger lock (three years by
  default). It uses ARK's compliance lock, which only grows: a lock already longer
  is left as it is. A locked backup cannot be forgotten, by retention or by anyone
  with the cluster token, until it ends.
- **Records the isolation** in the ledger (`isolation`): the snapshot, its verdict,
  the lock's end, the snapshots locked, and any the catalog no longer had.
- **Catches up.** Every tick, a verdict that is not clean and has no isolation (the
  control plane stopped between the two) is isolated.

An isolated snapshot is still restorable, and still evidence the analyzer and the
investigator read. Recovery does not take one as its base unless a person says so.

Locks are times on ARK's leader, so they are set from the real clock, not the
schedule's.

## How it was checked

- An infected verdict (a canary encrypted on the host): its snapshot and the two
  before it locked for the ledger's lock, recorded, and refused when forgotten; the
  next tick isolates nothing again.
- A suspect verdict recorded with no isolation after it: isolated at the next tick.
- Retention, in a real cluster with a one-minute lock and `keep_last` 1: the first
  snapshot, not isolated, is forgotten once its minute is up; the isolated two and
  the newest stay. That test waits the minute, and `go test -short` skips it.
