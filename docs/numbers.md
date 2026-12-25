# Numbers

Everything here was measured on one machine: an Apple M2 with 8 cores and 16 GB,
macOS, Go 1.27.4. ARK ran on the same machine, three nodes on loopback (or inside
the test process, for the benchmarks), so network time is close to nothing and
disk time is a laptop SSD's.

## Detection and recovery

From `haven-sim -seeds 3` ([evaluation.md](evaluation.md)): four workloads,
twelve attacks, five kinds of honest work that looks like an attack, three seeds
each.

| | |
|---|---|
| Attack runs caught | 144 of 144 |
| Infected at, for the ten attacks that work at speed | the first snapshot after they began |
| Infected at, two files an hour stepping round the canaries | the sixth snapshot |
| Infected at, one file an hour below every line | the nineteenth to twenty-first, 5 to 13 % of the files encrypted by then |
| Noise runs called infected | 0 of 60 |
| Quiet snapshots not judged clean | 0 of 648 |
| Plans holding any chunk an attack wrote | 0 of 144 |
| Damage undone | 100 %, but for photos imported in the margin (98 % on the photo library, 100 % with review) |
| Honest work kept, which restoring the clean point alone would lose | office 47 to 75 %, developer 87 to 99 %, server 33 to 50 %, photo library 2 to 4 % (95 to 98 % with review) |

## Speed

`go test -run '^$' -bench . ./...`:

| What | Time |
|---|---|
| A 64 KiB sample measured for randomness | 0.09 ms (730 MB/s) |
| A gzip sample inflated to 512 KiB and judged kilobyte by kilobyte, the most a sample costs | 4.8 ms |
| A snapshot of 2,000 files judged, 200 changed, half encrypted, every sample read cold | 7.5 ms |
| A plan over 10,000 files and 30 snapshots after the clean point, a fifth of the files changed in each | 0.14 s |
| A clean room of 64 MiB in 256 files written, synced and read back | 1.4 s (49 MB/s) |
| A ledger record appended in memory | 0.15 ms |
| A ledger record appended to ARK, with a piece of evidence | 44 ms |

End to end, with the real binaries:

| Script | Time | What it shows |
|---|---|---|
| `scripts/schedule.sh` | about 2.2 minutes | the schedule, the ledger, a restore, a restart, a canary encrypted |
| `scripts/recovery.sh` | about 3 minutes | an attack, an investigator's account, a plan approved, the recovery cut over and the next snapshot clean |
| `scripts/dismiss.sh` | about 3.3 minutes | a false alarm isolated, refused from a reader, a host, a wrong code and no reason, dismissed, the next snapshot clean, a real attack after it a new incident |
| `scripts/kill.sh` | about 5.3 minutes | the agent killed in an upload and in a clean room, the control plane killed in a recovery; 113 MB written again, verified and cut over 3 s after the restart |

Most of each script's time is the minute between scheduled snapshots, the
shortest an asset's policy allows.

## Hardening

- **Fuzzed**, each with a property it must keep, not only "does not crash":
  the ledger's record and manifest parsers; the measures that read an attacker's
  bytes; `Printable`, which must leave nothing a terminal would act on; the
  report's text and code spans, which must make no markup; a recovery's paths,
  which must be siblings of the target; the MCP server, which must answer every
  line with JSON-RPC holding nothing a terminal would act on; and the plan, which
  must restore no chunk but the clean point's and those the analyzer measured as
  plain. That last one found a ransom note's chunk inside another file being
  taken, now fixed. Each ran for 20 to 60 seconds, a million executions and
  more, with nothing else found.
- **Killed**: `scripts/kill.sh` above, and in the tests a cutover crashed between
  its renames and finished by the next try, a clean room cut short and written
  again, a control plane restarted after an approval, a snapshot and a recovery
  step left undone by a crash and caught up at the next tick. An agent that is
  killed holding a task falls silent, and its task is handed out again two minutes
  on; an agent at a task says so every 20 seconds, so a second one cannot take it.
- **Credentials**: every endpoint tried with every credential there is (none, a
  made-up one, the host's, another host's, ARK's put-only and cluster tokens, a
  reader's, an operator's), each taken only where it is meant to be.
- **Planted bugs**: each part's checks were tested by turning them off one at a
  time and seeing a test fail. The few that no test caught are named in the part's
  notes, with why.

## Running them

```
go test -run '^$' -bench . ./...                       # the benchmarks
go test ./plan -run '^$' -fuzz '^FuzzHybrid$' -fuzztime 60s   # one fuzzer; see RUNNING.md for all
scripts/kill.sh                                         # needs the ports in RUNNING.md
```
