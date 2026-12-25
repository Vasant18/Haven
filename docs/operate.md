# Operating Haven

What to look at every day, what to do on the bad day, how to practise it, and what
to back up. Commands assume `HAVEN_SERVER` and `HAVEN_OPERATOR_TOKEN` are set (see
`examples/haven.env`).

## Every day

```
$ haven assets
ASSET  HOST        PATH        VERDICT  SCORE  NEWEST               INCIDENT  RECOVERY
docs   fileserver  /data/docs  clean    0      2026-12-25 06:54:31  closed    cut-over
```

| Column | Reading it |
|---|---|
| VERDICT | The newest snapshot, judged from what ARK holds: `clean`, `suspect` (30 to 69 points) or `infected` (70 or more) |
| SCORE | 0 to 100, the sum of the rules that fired. `haven timeline ASSET` shows which |
| NEWEST | When the newest snapshot that changed anything was taken. A snapshot with no change adds no record, so an idle asset's newest time stands still |
| INCIDENT | `open` from the first verdict that is not clean until a recovery is cut over, then `closed` |
| RECOVERY | The latest recovery's step: `approved`, `verified`, `cut-over` |

The same view is on the web page at the control plane's address, signed in with an
operator's token.

**Have something look for you.** Haven has no alert hook yet, so run
`examples/check.sh` from cron or your monitoring agent. It prints a line per asset
and exits 0 when everything is clean, 1 for a suspect verdict or an open incident,
2 for an infected one or when the control plane cannot be read.

```
*/10 * * * *  . /etc/haven/haven.env && /opt/haven/check.sh || mail -s "Haven needs a look" it@example.com
```

Also watch that snapshots keep arriving: the agent prints a line per snapshot, such
as `asset docs: snapshot e7677617…, 7 files (7 read, 7 sent)`, and `(0 read, 0 sent)`
for one with no change.

## Health and logs

- `GET /v1/health` on the control plane answers `ok` (the Docker image uses it).
- Both programs log to standard error: `journalctl -u haven-server -u haven-agent`
  under systemd.
- There is no metrics endpoint yet.

## When a verdict is not clean

A `suspect` or `infected` verdict isolates the snapshot and the 48 before it, locked
for the ledger lock (three years by default), so retention cannot take what a
recovery needs.

1. **Read what happened.** `haven timeline ASSET` shows the verdict and the rules
   behind it; `haven report ASSET` is the incident report: the first alarm, the
   onset, the clean point and why.
2. **Decide whether the host is still the attacker's.** Haven restores the
   files; it does not clean the machine. If it may still be compromised, rebuild it
   and recover onto the rebuilt host.
3. **Make a plan.** It restores nothing:

   ```
   $ haven plan docs
   plan 17, made 2026-12-25 06:49:24, from the clean point a55a12e1ba01…
     10 files restored; 3 taken from after the clean point; 0 put back; 0 waiting for review
   ```

   It lists every file and why: `base` (as the clean point had it), `later` (a newer
   version whose chunks the evidence vouches for), `left-out` (a ransom note, say),
   `restored` (the attack deleted it) and `review` (new photos, archives and programs,
   which wait for a person). Read it.
4. **Approve it.** Plans end with the command and the code to approve with.
   `approvals` different operators must each approve. `haven approve docs 17 CODE`
   approves the tree without the files waiting for review; add `-review` to take
   them too. `haven refuse docs 17 CODE` ends a plan you do not want, and you
   make another.
5. **Follow it.** `haven recovery docs` shows the steps: the agent writes a clean
   room beside the folder, reads it back, runs the scanner if one is set; the control
   plane judges the clean room; then the agent swaps it in and keeps the replaced tree
   next to it, named `.NAME.haven-old-ID`, as evidence. The next snapshot is judged
   against the restored tree.
6. **Afterwards.** Keep the old tree until the investigation is done. Then
   delete it by hand. The locked snapshots stay in ARK until their locks end.

A plan can be decided on only while it is the latest, nothing has been snapshotted
since it was made, its incident is open, and nobody has refused it. If a snapshot
arrives first, make a new plan.

### A false alarm

An incident ends in one of two ways: a recovery (above), or a **dismissal**, by
operators who have looked and say it was a false alarm, say an editor that wrote
every photo in the library again, or a software install.

1. **Look first.** `haven timeline ASSET` and `haven report ASSET` say what fired and on
   which files. A changed canary or a ransom note is the strongest sign there is: dismiss
   it only if you know what touched it (a backup tool, a clean-up script). If you are
   not sure, make a plan and read what it would change.
2. **See where it stands.** `haven dismiss ASSET` prints the incident, how many
   snapshots it would cover, when their hold ends, who has said so already, and the
   code to dismiss it with:

   ```
   $ haven dismiss photos
   incident open on photos
     418 files rewritten at once, as random as they were
     snapshots not judged clean: 1, held until 2027-01-08 unless renewed
     dismiss with: haven dismiss photos 4kqzn2mt -reason "why"   (0 of 1 approvals)
   ```
3. **Dismiss it.** `haven dismiss photos 4kqzn2mt -reason "the editor re-exported the
   library"`. The asset's `approvals` different operators must each do this, with
   their own tokens, and each needs the code: it names this incident, the newest
   snapshot, the newest verdict and the newest plan. A snapshot, a verdict or a plan
   made since changes it, and approvals already given then stop counting, as they do
   for a plan. Each approval is a record in the ledger, with who, why and when; the
   last one adds a record that closes the incident (`haven assets` shows `dismissed`).
4. **Say whether the change is normal.** By default the baseline learns from the
   dismissed snapshots: the same change is judged against the count it showed, so it
   is not an alarm next time. `-teach=false` leaves the baseline alone, which is right
   for a one-off. Either way the dismissed alarm no longer counts as an incident, and
   a real attack after it opens a new one. A change that has grown since is judged
   against what was taught: in the evaluation, a photo library that rewrote 418 files,
   and again 666 a day later, was suspect the second time, not infected; dismiss that
   one as well and the larger count is the new normal. What a canary, a ransom note or
   a report that disagreed with ARK found is never taught.

A dismissal is refused while a recovery of the incident is under way, after its
cutover, when it is already dismissed, without a reason (at most 500 characters), with
a wrong or stale code, from a host's token or a reader's, and twice by the same
person. It lets go of nothing at once: the snapshots stay held until the hold ends, and
no more renewal happens.

**What it costs.** Isolation holds the snapshot and the 48 before it, 49 in all.
An isolation hold of 14 days keeps them 14 days past the alarm; a dismissal soon
after lets that end, where a three-year lock would have held them 1,095 days (arithmetic,
not a measurement; the snapshots share their chunks, so the storage held is the
data that differs between them, not 49 copies). A snapshot less than 16 days old is
locked by the asset's `lock` (30 days) for longer than the hold anyway, so the hold
only adds time to older ones. While an incident is open the hold is
renewed, so one nobody looks at stays held. A recovery keeps its snapshots one year as
evidence (`evidence_lock`).

If a canary caused the alarm, it is still not as planted, and every snapshot would fire
again. Put it back as it was planted, from a snapshot judged clean before the alarm; a
canary that is deleted fires as well. Haven does not plant it again (see the
[roadmap](roadmap.md)).

After a dismissal, if the same thing keeps happening, `exclude` what causes it, or
raise `sensitivity` to `low`.

## A restore drill

Do this when you set Haven up and every few months. It uses a throwaway asset, so
nothing real is touched.

1. Copy a small, real-looking folder to the file server, say `/srv/drill`. Use
   something you do not mind losing.
2. Register it, with a one-minute schedule so the drill is quick:

   ```
   $ cat drill.json
   {"name": "drill", "host": "files", "path": "/srv/drill", "policy": {"every": "1m", "canaries": 4}}
   $ haven-server asset put -dir /var/lib/haven drill.json
   ```
3. Let it take a few snapshots, changing something between them
   (`sh examples/work.sh /srv/drill` does) so each records.
4. Attack it: `sh examples/attack.sh /srv/drill`. Within a snapshot, `haven assets`
   shows `infected`.
5. Plan, read the plan, approve, and follow the recovery as above. Check that the
   encrypted files are back as they were, the honest file written during the attack
   is kept, and the ransom note is gone.
6. Look at `haven-server ledger -dir /var/lib/haven -verify drill`: it reads every record
   and every piece of evidence and checks the chain.

The Docker demo in the README is this drill with everything in containers. Its agent
container is the protected host and holds only its own token, as a real agent does:
`sh examples/demo-isolation.sh` shows it cannot read the operator's token or approve.

## Backing up the control plane

The control plane's directory (`/var/lib/haven`) is small and **is not in ARK**:

- `ledger.key` signs every ledger record. **Lose it and no new record can be signed.**
  The ledgers already in ARK stay readable with `ledger.pub`.
- `canary.key` makes the canaries; `hosts.json` and `operators.json` hold token
  hashes; `assets/` holds your asset definitions.

Back it up when you change it and on a schedule, to somewhere the file server cannot
write:

```
sudo tar -C /var/lib -czf /backup/haven-$(date +%F).tar.gz haven
```

Treat the archive as a secret: it holds the signing key. Restoring is putting the
directory back, with the same owner and mode, and starting `haven-server`; every
token still works, as only hashes were stored.

## Common problems

| You see | What it means | What to do |
|---|---|---|
| `haven: HAVEN_OPERATOR_TOKEN is an operator's token` | The variable is unset | `source` your `haven.env` |
| `401` from the API | A token that is no operator's, or a host's token used as a person's | `operator add NAME` again for a new token |
| A ledger note `chunks missing`, then the snapshot taken again | ARK collected chunks between the task and the commit, or the agent could not reach an ARK node | Usually fine, it is retried. If it repeats, check the agent can reach every node on 7600 |
| No new snapshot for an asset | Nothing changed (none is recorded), the agent is down, or a recovery is under way | `systemctl status haven-agent`, `haven recovery ASSET` |
| An agent that was killed holding a task | Its task is handed out again after two minutes of silence | Nothing to do |
| An ARK node is down | ARK keeps accepting writes while two of three acknowledge and repairs itself afterwards | Fix the node; see ARK's operate guide |
| Verdicts say `while learning` | The asset's first 12 teaching snapshots. Relative rules are held back; a canary or a ransom note still counts | Expected on a new asset |
| A recovery stops before `verified` | The agent cannot write the clean room beside the asset's directory | Give the agent's user write access to the parent directory, then look at `haven recovery ASSET` |

## Rotating tokens and upgrading

- **Rotate a token** by adding the same name again (`host add`, `operator add`,
  `reader add`). The old one stops working at once; give the new one to its
  owner.
- **Upgrade** by replacing the binaries and restarting the control plane, then
  the agents. A recovery in progress resumes. Read the [CHANGELOG](../CHANGELOG.md)
  first.
