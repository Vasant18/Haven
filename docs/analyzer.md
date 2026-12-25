# The analyzer

Every snapshot is judged against the one recorded before it, from what ARK holds
and nothing the host says. The judgement is a score with the rules that made it,
and a verdict: clean, suspect or infected. What was measured is kept with it, so
the verdict can be read, challenged and replayed.

## What it reads

- **The two manifests.** Their difference is files added, modified, deleted and
  moved (a file added with exactly the chunks of one deleted). No contents need
  reading for that.
- **A sample of each changed file.** For a modified file, the first chunk of its new
  contents that is not among the old chunks, and the old chunk at the same place:
  the start of what changed, before and after. For an added file, its first chunk.
  Of each, the first 64 KiB is measured: its entropy, and whether it is random
  against its own alphabet (the same test the agent uses, so ciphertext written as
  base64 or hex counts as random), and whether it is all zeros.
- **Compressed is not encrypted.** Compressed data looks just as random. A sample
  that decodes as gzip, zlib or bzip2 counts as not random, but only if three
  things hold:
  - it is one stream from its first byte to its last;
  - the stream takes all of the sample;
  - it decodes to something that is itself not random.

  Each closes a way to dress ciphertext up. A gzip header in front of ciphertext
  fails to decode. A small stream of zeros with ciphertext after it, a second gzip
  member, or a stream that inflates to megabytes of zeros before its ciphertext,
  leaves bytes it does not take. Ciphertext in deflate's stored blocks or literals,
  which any program can write, decodes to something random. That is judged over
  every kilobyte of the output, each window a quarter of one from the last, and
  over the whole with its runs of one byte cut out, so that neither zeros nor text
  in the same stream can thin out a block of ciphertext. A gzip header with an
  Extra field, or a name or comment longer than 256 bytes, could carry the
  ciphertext itself, and such a file is not called compressed (BGZF files, which use
  the Extra field, count as random for this reason). A real archive of data that was random to begin with (a gzip
  of photos) counts as random. Zip is not read, since a second entry could hide
  anything.
- **Small alphabets.** Ciphertext can be written out in a handful of characters,
  as binary digits for instance. A sample of fewer than 16 distinct values is
  random only if it is long (4 KiB or more), even over its values, and even over
  pairs of them, so that "abab…" is not.
- **A cache** of what each chunk measured as. The old side of a change was the new
  side of the snapshot before, so it is not read again.
- **Bounds.** At most 1,000 changed files are measured per snapshot. Past that, a
  sample chosen by the hash of each path, and the counts are scaled up, and the
  verdict says so. At most 1 GiB is read; files left unmeasured are counted and the
  verdict says so too.

## What it counts

| Count | A file counts when |
|---|---|
| became random | modified, its changed part random now and not before |
| renamed random | deleted, and added again under an extra or swapped extension (`q1.xlsx` → `q1.xlsx.locked`, `q1.crypt`), random where it was not |
| rewrote random | modified (or replaced under a new name), random before and after, with other contents: a photo saved again, or a photo encrypted |
| format lost | random before, and starting as a known kind of file (a JPEG, PNG, PDF, zip, gzip, 7z, SQLite database, git pack, audio, video…), and now starting as no kind of its family. The families are what programs convert between: images, audio, video, archives and compressors. A JPEG made a WebP was converted; one that now starts as a zip, or as nothing, was not |
| unreplaced | deleted, and not replaced: not moved, and not added again under a new or extra extension as a plausible stand-in (a real compressed copy, or one at least half its size; a token file is not) |
| new random | added, random, in a directory that lost files nothing replaced |
| zeroed | modified to nothing, or to zeros where it was not |
| partial | a file of several chunks, some kept and the changed part random where it was not: encryption of only the start, or of every so many blocks |
| notes | the same small file added in three or more directories, whose text names a way to pay or reach the attacker (bitcoin, monero, `.onion`, tor browser, ransom, decrypt) and enough else (encrypted, your files, private key, payment, unique id…). One in fewer places is not counted, as a person's own text can use the words, but with two of the first kind and four in all it is kept in the evidence, for a plan to leave out |
| canaries | a canary, where it was planted, changed, moved or gone |

A file that was random and still is (a photo saved again, an archive replaced)
counts towards rewrite-random, whose lines are high: a few re-saved photos are
nothing, a whole library rewritten at once is how encrypting photos looks, since
each photo was random before. What tells an encrypted photo from one saved again,
one at a time, is its signature: a JPEG saved again starts as a JPEG, encrypted it
does not. That is format-lost, with lines as low as encrypt-in-place's. A text turned into another text, a file moved, a file
replaced by its compressed copy, and a random file downloaded where nothing was lost
count for nothing.

## The rules

| Rule | Counts | Suspect line | Infected line |
|---|---|---|---|
| canary | canaries | any | any (100 points) |
| note | notes | any | any (80 points) |
| report | the agent's report against ARK | a mismatch (30 points) | never alone |
| encrypt-in-place | became random | 2 | 5 |
| encrypt-and-rename | renamed random | 2 | 4 |
| delete-and-write | the fewer of unreplaced and new random | 10 | 25 |
| wipe | zeroed | 3 | 10 |
| partial | partial | 2 | 4 |
| format-lost | format lost | 2 | 5 |
| rewrite-random | rewrote random | 20 | 50 |
| burn | became random, renamed random, format lost, partial and zeroed, over the last day | 10 | 20 |
| mass-change | files rewritten or deleted (files added destroy nothing) | 200 (40 points) | never alone |

The lines in the table are **floors**. Once an asset has a baseline, a rule's lines
are its usual count times a factor, never below the floor:

| Sensitivity | suspect line | infected line | floors |
|---|---|---|---|
| low | 2 × usual | 5 × usual | doubled |
| normal | 1.5 × usual | 3 × usual | as above |
| high | 1.2 × usual | 2 × usual | × 0.6 |

A count is worth nothing below its suspect line, 30 to 69 points between the
lines, and 70 to 100 past the infected line. The score is the sum, at most 100.
**Infected** is 70 or more, **suspect** 30 or more, **clean** below that. So one
rule past its infected line is an attack, and two or three near their lines add up
to one.

The burn's lines are set by what usually turns random in a day: 2 × that + 5, and
4 × that + 10, never below 10 and 20. Mass change is set by the most that ever
rewritten or deleted, times 5, never below 200, and is only ever worth a look.

## The baseline

- **What teaches.** A clean verdict teaches the asset's baseline; a suspect or
  infected one does not. "Usual" is the most a count reached over the last 48
  snapshots that taught.
- **Learning.** A new asset has no history. For its first 12 teaching snapshots
  the lines are the floors, and only the rules that need no baseline (canary,
  note, report) can call a snapshot infected; anything else stops at suspect. A
  learning snapshot whose findings all need a baseline still teaches, which is how a
  busy asset learns that it is busy. The first snapshot of all has nothing to be
  compared with, is clean, and teaches nothing.
- **Poisoning.** An attacker who stays just below the lines makes clean snapshots,
  and clean snapshots teach. Two things stop that from raising the lines:
  - once a verdict is infected, or the burn fires, the snapshots of the day before
    it teach nothing, even though each looked clean when it was judged;
  - the burn's own baseline is learned only from snapshots more than a day old, so
    the day being judged cannot teach its own line.

  And a snapshot near a line is suspect, so it does not teach either: a line rises
  only as fast as clean snapshots below half of it allow.
- **Dismissed alarms.** Operators who dismiss an incident as a false alarm
  ([operate.md](operate.md#a-false-alarm)) turn its snapshots, for everything judged
  after, into clean ones with nothing that fired. By default they teach the baseline
  what was measured in them, so the same change is not an alarm again; `-teach=false`
  leaves the baseline alone. What a canary, a ransom note or a report that disagreed
  with ARK found is never taught, and the burn rule still counts what a day held,
  dismissed or not. The recorded verdict is not changed. A baseline raised by a dismissal
  raises the lines for that rule until it ages out of the last 48 snapshots that taught,
  so dismiss only what you have looked at.
- **Each asset its own.** A build server that deletes a hundred outputs and writes a
  hundred compressed ones every time learns that; the same on a laptop is an
  attack.

## The agent's report

The report is compared with ARK only when it counts against the same pair of
snapshots: the agent says which snapshot it compared with (its last committed
one). When it does, its counts of added, modified, deleted and moved files must be
ARK's, and if ARK shows five or more files turned random, the report must not show
fewer than a quarter as many. A mismatch is a finding (`report`, 30 points: suspect
on its own), and the text says what each side said. An agent that lies does not
change the verdict on what ARK holds; it adds to it.

## What a verdict says

```json
{"snapshot":"…","previous":"…","at":"…","rules":"haven-rules/1","score":100,"verdict":"infected",
 "teaches":false,
 "findings":[{"rule":"encrypt-in-place","points":100,"count":20,"line":5,
   "says":"20 files rewritten with contents that are random and were not",
   "files":["docs/report-00.txt","…"]}],
 "stats":{"files":108,"changed":20,"modified":20,"measured":20,"became_random":20,…}}
```

Up to 20 files are named per finding. The evidence (`measurements.json`) has each
measured file with its entropy before and after, the notes found with a plain
excerpt (cleaned of control characters, cut at 300 characters: the note is the
attacker's), and the canaries touched.

## What it cannot see

- **Times.** ARK's manifests keep no modification times, so the analyzer cannot
  tell timestamps set back or set alike. The design's timestamps rule is not
  there. The agent sees times, but its word is a hint.
- **Encryption that does not look random.** Ciphertext written out as words,
  interleaved with filler in pieces shorter than a kilobyte, or put in another
  format with structure,
  compressed or not; or an attacker who encrypts very slowly into contents like the
  old: below every line. Compression adds no way round that a raw file does not
  already have. The clean point is chosen from before the first doubt, with a margin, for
  this reason.
- **An asset infected before it was registered.** Its first snapshot is clean by
  definition.
- **The first day of a new asset**, for attacks the baseline-free rules do not
  see: suspect at most.
- **Encryption that keeps a file's header**, or puts another of its family's in
  front, slowly: a photo encrypted so is as random as before and still starts as a
  photo. Done all at once it is a rewrite of random files, and caught.

## How it was checked

- Each rule against attacks it must catch and honest work it must spare, in a
  home directory of 108 files with documents, source, photos and multi-chunk files,
  after thirteen snapshots of honest work (edits, new documents, photos saved again,
  archives downloaded, a file deleted, a file moved):
  - in place, raw and as base64: infected; photos saved again: clean;
  - forty documents gzipped in place, originals deleted: clean; ciphertext
    wrapped in stored gzip blocks under the same names: infected. Below that, in
    `measure`: a gzip header on ciphertext, zeros then ciphertext (after the
    stream, in a second member, in the same stream beside megabytes of zeros),
    ciphertext in the header's Extra field, in blocks between zeros or text and
    off the windows' grid, in short pieces between zeros, and as binary digits
    gzipped: none called compressed;
  - under an extra or a swapped extension: infected; renamed as they are, or
    converted to another text format: clean;
  - deleted and written as random files in the same directories: infected;
    deleted in one place and downloaded in another: no finding;
  - zero-filled and emptied: infected; one log emptied on rotation: clean;
  - large files with their first megabyte encrypted: infected, measured as
    partial; large files appended to: clean;
  - a ransom note in five directories: infected, with an excerpt; a licence and a
    README about restoring from backups in four: clean;
  - a canary changed, moved or gone: infected, even while learning.
- While learning, thirty files encrypted is suspect, not infected.
- One file an hour, never past a line on its own: clean for nine hours, suspect
  from the tenth, infected by the burn at the twenty-first, and none of those hours
  teaches the baseline.
- Five rounds of three files: every round suspect or worse, never teaching, the
  line never moving; infected by the burn by the end.
- A mass change of 400 files rewritten: suspect; 400 files added: clean.
- 80 random files rewritten at once with other random contents: infected; 15:
  clean. 60 random files renamed and encrypted: infected, the same way.
- Six photos that no longer start as JPEGs, or that now start as zips: infected by
  format-lost; ten saved again, or converted to WebP: clean. Two photos an hour: infected by the burn within twelve hours.
- Photos replaced by copies their size, with new photos beside them: no
  delete-and-write. Token files left where documents were, with the ciphertext
  under random names beside them: infected by delete-and-write.
- A report that does not match ARK: suspect; one on another pair of snapshots: not
  compared.
- A build server's own hundred-file rewrite: clean there, infected on a laptop.
- Four files encrypted: infected at high sensitivity, suspect at normal and low.
- 2,500 files encrypted: sampled to 1,000 and scaled; the count within 12 % of the
  truth.
- A read budget that runs out: what was not measured is said.
- The cache: a changed file's old side is not read again.
- In the control plane: every snapshot judged in order against the one before;
  the measurements kept as evidence; a canary encrypted on the host makes the next
  snapshot infected; a snapshot left unjudged at a restart is judged once.
- `scripts/schedule.sh` ends with a canary encrypted on a real host and the next
  scheduled snapshot judged infected.
- Planted bugs: each rule, line and guard above, removed in turn, makes a test fail.
