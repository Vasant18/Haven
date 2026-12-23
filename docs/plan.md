# The clean point and the hybrid plan

A recovery needs two answers before it restores a byte: from where, and with what
of the work done since. Haven answers both from the ledger's verdicts and the
analyzer's measurements, in code, and says why for every file. Nothing here is a
model's guess, and nothing is restored: the plan is recorded, and recovery acts on
it only when a person approves it.

## The incident

An incident is the latest run of verdicts that are not clean, each less than a day
(`Quiet`) after the one before it. An attacker who pauses for some hours is still
the same attack; one a week later is a new incident, and the older one is not
taken for its clean point either, because the clean point must be judged clean.

- **The onset** is the incident's first verdict not clean, unless the burn fired.
  The burn adds up what a day of snapshots did, so what it counted may have begun
  before any one snapshot looked wrong. Then the onset moves back to the first
  snapshot in the day before the alarm that added to it.
- **The clean point** is the newest snapshot judged clean at least the asset's
  margin before the onset: two snapshots by default, and a time if the policy sets
  one. If none is, there is no plan, and a person picks the base.

The control plane opens the incident in the ledger (`incident`) as soon as a
verdict is not clean, right after it isolates the snapshot, and records it again
only when its onset or clean point moves. Like isolation, it is caught up at the
next tick if the control plane stopped before it.

## The plan

The plan starts from the clean point's tree and goes forward through the
snapshots after it, judging each version of each file against what the evidence
vouches for so far. A chunk is vouched for if the clean point held it, if a version
already taken holds it, or if it is the one chunk the analyzer measured in that
version (the first new one) and measured as not random, not zeros, with nothing
wrong seen. A version is taken only if every chunk of it is vouched for:

- **Nothing flagged.** A version the analyzer saw something wrong in (partly
  encrypted, zeroed, lost its format, turned random) is not taken, and neither is
  a ransom note. A version from the margin is held to all of this too: the margin
  is there because an attack can begin before it is seen.
- **Only what was measured.** The analyzer samples the first new chunk of a file
  that changed. A version with more new chunks than that is not vouched for past
  the first, and one that was not measured at all is vouched for only by chunks
  held before: a move, a copy, a file put back as it was.
- **Not built on damage.** Once a version of a file is left out, a later one is
  taken only if every chunk of it was held before. Text added to ciphertext, a log
  line written to a log the attack encrypted, measures as not random; a file
  written anew over it measures the same, and one chunk's sample cannot tell the
  two apart, so neither is taken.
- **Nothing destroyed.** A truncation, a file emptied, another file's contents
  written over it, or an older version of itself put back adds no chunk anyone must
  vouch for, and destroys what was there. So a file that was there takes a version
  made only of chunks held before just when it is the base's contents or the
  version last taken; a file that was not there takes one (a move, a copy). No
  version of half the size the file most held, or less, is taken, so it cannot be
  cut down a step at a time either.
- **Deletions** before the onset stand. One at or after it stands only as half of
  a move: the same contents written elsewhere in the same snapshot, and taken.
  Every other deletion from then on is undone, and the file restored.
- **Canaries** are put back as they were planted.

Some versions the evidence cannot vouch for and that may well be honest wait for
review instead: a new file of a known kind that is random as its kind is (a photo
imported, an archive downloaded), and anything that runs or starts things: by its
name (scripts, binaries, installers, service and launch files), its place (`.ssh`,
shell profiles, cron, launch agents, systemd, startup folders, git hooks), its
executable bit, or the signature of its first chunk, old or new, whichever chunk
changed (ELF, PE, Mach-O, `#!`, OLE), whatever it measures as. The plan keeps two trees: the one it restores,
and the one with the files waiting for review taken too, which is what is restored
if a person says so. For each file waiting, the newest version that could be
honest is the one offered, which is often the last one before the attack ruined
the file.

Every file the plan does something to gets an item: `later`, `base`, `restored`,
`deleted`, `left-out` or `review`, with the snapshot it came from and why. The
cost is counted against the newest snapshot: files the tree holds, files taken in a
version after the base (each lost to a restore of the plain clean point), files
that differ from the newest and their bytes, files restored, files waiting.

`Server.Plan` reads the snapshots from the clean point on from ARK, with the
measurements kept as evidence, and records the plan (`plan`) with three pieces of
evidence: the plan file by file (`plan.json`) and the two trees as manifests
(`tree.json`, `review-tree.json`). It restores nothing.

## What it costs, and what it keeps

From `haven-sim -seeds 3` ([evaluation.md](evaluation.md)), a plan made after each
attack had run for thirty hours, honest work going on throughout:

| Profile | Plans holding the attack's work | Damage undone | with review | Honest work kept | with review |
|---|---|---|---|---|---|
| office | 0 of 36 | 100 % | 100 % | 47 to 75 % | 60 to 82 % |
| developer | 0 of 36 | 100 % | 100 % | 87 to 99 % | 73 to 97 % |
| media | 0 of 36 | 98 to 100 % | 100 % | 2 to 4 % | 95 to 98 % |
| server | 0 of 36 | 100 % | 100 % | 33 to 50 % | 44 to 59 % |

The clean point was two snapshots before the attack began in every run but one
cell (developer's trickle, one before). Restoring the plain clean point would keep
none of the honest work done since; what the plan does not keep, and why, is read
out in the evaluation.

## How it was checked

- The incident: alarms grouped across clean hours and split after a day of quiet;
  no clean point too close to the onset; an earlier incident's alarm never the
  clean point; the margin in snapshots and in time; the burn moving the onset to
  where the counting began.
- The plan, on a handmade history: honest edits, a move and a deletion before the
  onset kept; a file encrypted, a file deleted by the attack, a ransom note, an
  unmeasured change and a canary each handled as above; a change of two chunks,
  only one measured, left out, and one of one chunk taken; mail delivered to an
  encrypted mailbox, and a configuration written over an encrypted one, left out;
  a move of honest contents kept, and a move of encrypted ones put back; a file
  truncated, emptied, written over with another's contents, cut to a little plain
  text, cut down a step at a time, put back to an older version of itself, or
  deleted and written again from another file, each kept at its base or its last
  version taken, and one put back as it was taken; a script, a binary changed past its first chunk, a
  key added to `authorized_keys`, a file turned into a script, a binary without
  its executable bit known by its first chunk, and a new photo
  waiting for review, the photo's newest honest version offered.
- In the control plane: an infected verdict opens an incident, later alarms in it
  add no record, and one left unrecorded by a crash is recorded at the next tick;
  a plan recorded with its trees as evidence keeps the honest files and leaves the
  encrypted ones at the clean point.
- In the simulator, for every attack on every workload: the plan holds none of the
  attack's chunks, with review or without, and what it undoes and keeps is counted.
- Planted bugs: each of the rules above turned off in turn, and a test failed for
  each.
