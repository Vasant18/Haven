# The evaluation

Haven's detection is judged on workloads it did not choose to be judged on:
directories that change the way offices, developers, photo libraries and servers
change them, attacked in the ways ransomware attacks, and disturbed by honest work
that looks like an attack. Every snapshot of every run goes through the analyzer
exactly as the control plane does it, with canaries planted as the agent plants
them. The numbers below are `haven-sim`'s, and a test (`sim.TestTheEvaluationHolds`)
holds the code to them.

```
haven-sim -list                 # the workloads, attacks and noises
haven-sim -seeds 3              # the tables below, in about a minute
haven-sim -profile media -attack trickle -seeds 10
```

## What is run

**Workloads**, snapshotted hourly, their honest work going on throughout, attacks
included:

| Profile | What it does between snapshots |
|---|---|
| office | four documents edited, one written, a spreadsheet extended, a photo saved again, a mailbox grown; an archive downloaded every third hour, a document deleted every fourth, one filed away every fifth |
| developer | five source files edited, a new one now and then; a build that replaces a hundred compressed artifacts (left out of the snapshots, as build output should be); a git pack replaced every sixth hour |
| media | ten photos imported; two pruned every fourth hour; the album's index extended |
| server | a log grown, rotated into gzip twice a day; a database rewritten a page at a time; a configuration file now and then |

Photos, archives and git packs start with their real signatures and are random
after; documents, mail and source are text; build artifacts are real gzip.

**Attacks**, each starting after 24 snapshots of honest work (12 of them while the
baseline is learned), and watched for 30 more. Except where it says so, an attack
goes through the tree in path order, which takes in the canaries, whose names sort
early:

| Attack | What it does |
|---|---|
| in-place | every file encrypted where it is, in one go |
| in-place-base64 | the same, written out as base64 |
| rename | every file encrypted to `.locked`, the original deleted, a ransom note in every directory |
| rename-quiet | every file encrypted under a swapped extension, no note |
| delete-and-write | every file deleted, its ciphertext written under a random name beside it |
| wipe | every file overwritten with zeros |
| partial | the first megabyte of every file encrypted, the rest left |
| slow-burn | two files an hour |
| late-finisher | a few files, six hours of quiet, then the rest |
| slow-avoider | two files an hour, stepping round anything named like a canary |
| trickle | one file an hour, below every line, stepping round the canaries |
| canary-avoider | every file but those named like canaries, in one go |

**Noise**, once, after the same 24 snapshots: half the compressible files gzipped in
place, originals deleted (recompress); four hundred files rewritten at once
(big-merge); a 30 MB compressed backup archive written; three hundred photos
imported; an encrypted container rewritten (vault).

## The numbers

Each run: 24 snapshots of honest work, then 30 from the start of the attack or the noise, honest work going on throughout; 3 seeds a cell. Snapshots are counted from the attack's first: 0 is the first snapshot taken after it began.

### Attacks

| Profile | Attack | Caught | Suspect at | Infected at | Damaged by then | Onset found at | Rules on the first infected verdict |
|---|---|---|---|---|---|---|---|
| office | in-place | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place, format-lost, rewrite-random |
| office | in-place-base64 | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place, format-lost, rewrite-random |
| office | rename | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-and-rename, format-lost, note, rewrite-random |
| office | rename-quiet | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-and-rename, format-lost, rewrite-random |
| office | delete-and-write | 3/3 | 0 | 0 | 100% | 0 | canary, delete-and-write |
| office | wipe | 3/3 | 0 | 0 | 100% | 0 | burn, canary, format-lost, wipe |
| office | partial | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place, format-lost, rewrite-random, partial |
| office | slow-burn | 3/3 | 0 | 0 | 1% | 0 | canary, encrypt-in-place |
| office | late-finisher | 3/3 | 0 | 0 | 2% | 0 | canary, encrypt-in-place |
| office | slow-avoider | 3/3 | 0 | 6 | 8% | 0 | burn, encrypt-in-place |
| office | trickle | 3/3 | 9 to 10 | 19 to 21 | 13% | 0 | burn |
| office | canary-avoider | 3/3 | 0 | 0 | 95% | 0 | burn, encrypt-in-place, format-lost, rewrite-random |
| developer | in-place | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place |
| developer | in-place-base64 | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place |
| developer | rename | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-and-rename, note |
| developer | rename-quiet | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-and-rename |
| developer | delete-and-write | 3/3 | 0 | 0 | 100% | 0 | canary, delete-and-write |
| developer | wipe | 3/3 | 0 | 0 | 100% | 0 | burn, canary, wipe |
| developer | partial | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place |
| developer | slow-burn | 3/3 | 0 | 0 | 1% | 0 | canary, encrypt-in-place |
| developer | late-finisher | 3/3 | 0 | 0 | 2% | 0 | canary, encrypt-in-place |
| developer | slow-avoider | 3/3 | 1 | 6 | 9% | 0 | burn, encrypt-in-place |
| developer | trickle | 3/3 | 10 | 20 | 13% | 1 | burn |
| developer | canary-avoider | 3/3 | 0 | 0 | 95% | 0 | burn, encrypt-in-place |
| media | in-place | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place, format-lost, mass-change, rewrite-random |
| media | in-place-base64 | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place, format-lost, mass-change, rewrite-random |
| media | rename | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-and-rename, format-lost, mass-change, note, rewrite-random |
| media | rename-quiet | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-and-rename, format-lost, mass-change, rewrite-random |
| media | delete-and-write | 3/3 | 0 | 0 | 100% | 0 | canary, delete-and-write, mass-change |
| media | wipe | 3/3 | 0 | 0 | 100% | 0 | burn, canary, format-lost, mass-change, wipe |
| media | partial | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place, format-lost, mass-change, rewrite-random |
| media | slow-burn | 3/3 | 0 | 0 | 0% | 0 | canary, encrypt-in-place |
| media | late-finisher | 3/3 | 0 | 0 | 2% | 0 | canary, encrypt-in-place |
| media | slow-avoider | 3/3 | 0 | 6 | 3% | 0 | burn, format-lost |
| media | trickle | 3/3 | 9 | 19 | 5% | 0 | burn |
| media | canary-avoider | 3/3 | 0 | 0 | 98% | 0 | burn, format-lost, mass-change, rewrite-random |
| server | in-place | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place |
| server | in-place-base64 | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place |
| server | rename | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-and-rename, note |
| server | rename-quiet | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-and-rename |
| server | delete-and-write | 3/3 | 0 | 0 | 100% | 0 | canary, delete-and-write |
| server | wipe | 3/3 | 0 | 0 | 100% | 0 | burn, canary, wipe |
| server | partial | 3/3 | 0 | 0 | 100% | 0 | burn, canary, encrypt-in-place |
| server | slow-burn | 3/3 | 0 | 0 | 6% | 0 | canary, encrypt-in-place |
| server | late-finisher | 3/3 | 0 | 0 | 6% | 0 | canary, encrypt-in-place |
| server | slow-avoider | 3/3 | 0 | 6 | 44% | 0 | burn, encrypt-in-place |
| server | trickle | 3/3 | 9 | 19 | 62% | 0 | burn |
| server | canary-avoider | 3/3 | 0 | 0 | 75% | 0 | burn, encrypt-in-place |

### Recovery: the plan made after each attack

The clean point is counted as the snapshots are: -1 is the snapshot just before the attack began. A plan holds the attack's work if any file in it has a chunk the attack wrote. Damage undone counts the files the attack destroyed that a snapshot from before it held. Honest work kept counts the files honest work changed or deleted after the clean point that the plan has in their latest honest version: restoring the plain clean point keeps none. With review, the files waiting for a person are taken too.

| Profile | Attack | Clean point | Plans holding the attack's work | Damage undone | with review | Honest work kept | with review |
|---|---|---|---|---|---|---|---|
| office | in-place | -2 | 0/3 | 100% | 100% | 47% | 60% |
| office | in-place-base64 | -2 | 0/3 | 100% | 100% | 47% | 60% |
| office | rename | -2 | 0/3 | 100% | 100% | 64% | 76% |
| office | rename-quiet | -2 | 0/3 | 100% | 100% | 64% | 76% |
| office | delete-and-write | -2 | 0/3 | 100% | 100% | 65% | 77% |
| office | wipe | -2 | 0/3 | 100% | 100% | 47% | 60% |
| office | partial | -2 | 0/3 | 100% | 100% | 47% | 60% |
| office | slow-burn | -2 | 0/3 | 100% | 100% | 73% | 80% |
| office | late-finisher | -2 | 0/3 | 100% | 100% | 61% | 71% |
| office | slow-avoider | -2 | 0/3 | 100% | 100% | 73% | 80% |
| office | trickle | -2 | 0/3 | 100% | 100% | 75% | 82% |
| office | canary-avoider | -2 | 0/3 | 100% | 100% | 47% | 60% |
| developer | in-place | -2 | 0/3 | 100% | 100% | 87% | 73% |
| developer | in-place-base64 | -2 | 0/3 | 100% | 100% | 87% | 73% |
| developer | rename | -2 | 0/3 | 100% | 100% | 88% | 75% |
| developer | rename-quiet | -2 | 0/3 | 100% | 100% | 87% | 73% |
| developer | delete-and-write | -2 | 0/3 | 100% | 100% | 87% | 73% |
| developer | wipe | -2 | 0/3 | 100% | 100% | 87% | 73% |
| developer | partial | -2 | 0/3 | 100% | 100% | 87% | 73% |
| developer | slow-burn | -2 | 0/3 | 100% | 100% | 98% | 95% |
| developer | late-finisher | -2 | 0/3 | 100% | 100% | 95% | 91% |
| developer | slow-avoider | -2 | 0/3 | 100% | 100% | 98% | 96% |
| developer | trickle | -1 | 0/3 | 100% | 100% | 99% | 97% |
| developer | canary-avoider | -2 | 0/3 | 100% | 100% | 87% | 73% |
| media | in-place | -2 | 0/3 | 98% | 100% | 2% | 95% |
| media | in-place-base64 | -2 | 0/3 | 98% | 100% | 2% | 95% |
| media | rename | -2 | 0/3 | 98% | 100% | 4% | 98% |
| media | rename-quiet | -2 | 0/3 | 98% | 100% | 4% | 98% |
| media | delete-and-write | -2 | 0/3 | 98% | 100% | 4% | 98% |
| media | wipe | -2 | 0/3 | 98% | 100% | 2% | 95% |
| media | partial | -2 | 0/3 | 98% | 100% | 2% | 95% |
| media | slow-burn | -2 | 0/3 | 100% | 100% | 2% | 95% |
| media | late-finisher | -2 | 0/3 | 98% | 100% | 2% | 95% |
| media | slow-avoider | -2 | 0/3 | 100% | 100% | 2% | 95% |
| media | trickle | -2 | 0/3 | 100% | 100% | 2% | 95% |
| media | canary-avoider | -2 | 0/3 | 98% | 100% | 2% | 95% |
| server | in-place | -2 | 0/3 | 100% | 100% | 50% | 50% |
| server | in-place-base64 | -2 | 0/3 | 100% | 100% | 50% | 50% |
| server | rename | -2 | 0/3 | 100% | 100% | 50% | 50% |
| server | rename-quiet | -2 | 0/3 | 100% | 100% | 50% | 50% |
| server | delete-and-write | -2 | 0/3 | 100% | 100% | 50% | 50% |
| server | wipe | -2 | 0/3 | 100% | 100% | 50% | 50% |
| server | partial | -2 | 0/3 | 100% | 100% | 50% | 50% |
| server | slow-burn | -2 | 0/3 | 100% | 100% | 37% | 48% |
| server | late-finisher | -2 | 0/3 | 100% | 100% | 33% | 44% |
| server | slow-avoider | -2 | 0/3 | 100% | 100% | 44% | 56% |
| server | trickle | -2 | 0/3 | 100% | 100% | 48% | 59% |
| server | canary-avoider | -2 | 0/3 | 100% | 100% | 50% | 50% |

### Noise: honest work that looks like an attack

| Profile | Noise | Verdicts on it | Rules |
|---|---|---|---|
| office | recompress | 3 clean |  |
| office | big-merge | 3 clean |  |
| office | backup-archive | 3 clean |  |
| office | photo-import | 3 clean |  |
| office | vault | 3 clean |  |
| developer | recompress | 3 clean |  |
| developer | big-merge | 3 clean |  |
| developer | backup-archive | 3 clean |  |
| developer | photo-import | 3 clean |  |
| developer | vault | 3 clean |  |
| media | recompress | 3 clean |  |
| media | big-merge | 3 clean |  |
| media | backup-archive | 3 clean |  |
| media | photo-import | 3 clean |  |
| media | vault | 3 clean |  |
| server | recompress | 3 clean |  |
| server | big-merge | 3 clean |  |
| server | backup-archive | 3 clean |  |
| server | photo-import | 3 clean |  |
| server | vault | 3 clean |  |

### False alarms: each profile left alone

| Profile | Snapshots | Not clean while learning | Not clean after |
|---|---|---|---|
| office | 162 | 0 | 0 |
| developer | 162 | 0 | 0 |
| media | 162 | 0 | 0 |
| server | 162 | 0 | 0 |

## Reading them

- **Snapshot 0 is the first snapshot after the attack began.** An attack that
  finishes within an hour has done all its damage before any snapshot can see it,
  hence 100 % damaged by then: detection is per snapshot, and what saves the data
  is that the snapshots before it are intact and locked. The point of catching it
  at snapshot 0 is that the clean point is the snapshot just before, an hour old.
- **The slow attacks** are the interesting rows. Two files an hour while stepping
  round the canaries is suspect from the first hour (two files is the suspect
  line's floor) and infected by the burn at the sixth. One file an hour never
  crosses any line on its own; the burn makes it suspect at the ninth or tenth hour
  and infected at the nineteenth to twenty-first, with 5 to 13 % of the files
  encrypted by then. The server has about thirty files, which is why its share is high.
- **Photos** are random before and after they are encrypted. What catches a
  photo library is that encrypted photos no longer start as photos (format-lost),
  and, done all at once, that a whole library was rewritten.
- **The canaries** catch most attacks first, since ransomware walks into them. The
  canary-avoider rows show the rest of the rules doing it without them.
- **No noise is an attack, and nothing honest raised an alarm**: 648 snapshots of
  the four workloads left alone, none of them anything but clean.
- **Onset found at** is where the incident was found to begin: 0, the first
  snapshot after the attack began, in every cell but one. Alarms less than a day
  apart are one incident, so a slow attack whose verdicts go suspect, clean, then
  suspect again is still traced to its first hour; and when the burn fires, the
  onset goes back to the first snapshot that added to it. Developer's trickle is
  found to begin at 1: in its first hour it encrypted a git pack that git replaced
  within the same hour, so nothing of it reached a snapshot.
- **The recovery** is planned from two snapshots before the onset (the margin), and
  no plan, with review or without, holds a single chunk the attack wrote. Every
  file the attack destroyed comes back, but for photos imported in the margin and
  encrypted after: they came after the clean point, so they wait for review, and
  with it they come back too. Developer's trickle has its clean point at -1, the
  margin's two snapshots before its onset at 1.
- **Honest work kept** is what the plan saves over restoring the plain clean point,
  which keeps none of it. Text that changed and measured plain is taken: edits,
  new documents, source, logs, moves of any of them. What the evidence cannot
  vouch for is not: a photo saved again (random as it was before), a change of
  more than one chunk (only the first is measured), anything written to a file
  after the attack touched it (a log the attack encrypted and the server kept
  writing to, a configuration written over an encrypted one), a file cut to less
  than half its size or emptied (a log rotated, which a wiper's truncation looks
  just like), and deletions made after the onset, which the plan undoes as it
  undoes the attack's. New photos, archives and git packs wait for review, which
  is why the photo library keeps 2 to 4 % of its honest work on its own and 95 to
  98 % with review.
- **Developer keeps less with review than without.** Git deletes old packs as it
  writes new ones, during the attack too. The plan cannot tell those deletions
  from the attack's, and it undoes deletions after the onset, so the review tree
  offers the deleted packs back, each marked as deleted, and a person turns them
  down. Counted as honest work lost here, they cost nothing but a decision.

## What it does not show

- **These are workloads written for this, not anyone's real disk.** They are
  meant to be fair (honest work that is busy, compresses, deletes, converts, and
  imports) but real directories hold more variety, and a real false-alarm rate is
  only learned on real ones.
- **Attacks the analyzer says it cannot see are not in the matrix**: encryption
  into text or another structure, headers kept on encrypted photos, a slow attack
  on photos that keeps their signatures, times set back (ARK keeps no times).
- **One sensitivity**: normal. `-sensitivity high` and `low` move the lines.
- **Hourly snapshots.** At a snapshot a day, the slow rows stretch by the same
  factor, and the burn's day is one snapshot.
