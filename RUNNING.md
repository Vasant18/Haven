# Running Haven's tests and scripts

Everything runs offline, on one machine, with Go 1.27. Nothing needs a network
beyond loopback. The tests use ARK as a library; the scripts install ARK's two programs at the
version `go.mod` names (the first run needs the network, or ARK in the module cache).

## Ports

| What | Ports | Lives |
|---|---|---|
| `go test ./...` | random free loopback ports (Go's `httptest`), an ARK cluster inside the test process | for each test only |
| `scripts/schedule.sh` | `127.0.0.1:17800` the control plane; `17811` to `17813` three ARK nodes | until the script ends |
| `scripts/recovery.sh` | the same ports, so not at the same time as `schedule.sh` | until the script ends |
| `scripts/dismiss.sh` | the same ports, so not at the same time as the others | until the script ends |
| `scripts/kill.sh` | the same ports again, so on its own | until the script ends |
| `docker compose up` (the demo), and `examples/demo-isolation.sh` against it | `127.0.0.1:18060` the control plane; `18061` to `18063` three ARK nodes | until `docker compose down -v` |
| `haven-server run` by hand | `127.0.0.1:17800` unless `-listen` says otherwise | until stopped |

Haven's scripts keep to 17800 to 17899 and its Docker demo to 18060 to 18069. In the demo each
ARK node's two private keys are in a volume of its own (`node1-keys`, `node2-keys`,
`node3-keys`), mounted into that node only; the nodes and the step that adds them share
a `pub` volume of public keys. Before a script, check its ports are free:

```
for p in 17800 17811 17812 17813; do lsof -nP -iTCP:$p -sTCP:LISTEN; done
```

Every script stops what it started and deletes its temporary directory when it
ends, pass or fail.

## Tests

```
go test ./...          # about a minute: the evaluation's matrix is most of it
go test -short ./...   # without the matrix
go test -race -short ./...    # about a minute and a half; before committing
go test -run '^$' -bench . ./...   # the benchmarks, in docs/numbers.md
```

The fuzzers, one at a time (Go runs one per package):

```
go test ./ledger -run '^$' -fuzz '^FuzzParse$' -fuzztime 30s
go test ./ledger -run '^$' -fuzz '^FuzzParseManifest$' -fuzztime 30s
go test ./measure -run '^$' -fuzz '^FuzzMeasures$' -fuzztime 30s
go test ./api -run '^$' -fuzz '^FuzzPrintable$' -fuzztime 30s
go test ./report -run '^$' -fuzz '^FuzzText$' -fuzztime 30s
go test ./restore -run '^$' -fuzz '^FuzzPathsFor$' -fuzztime 30s
go test ./investigator -run '^$' -fuzz '^FuzzServe$' -fuzztime 30s
go test ./plan -run '^$' -fuzz '^FuzzHybrid$' -fuzztime 60s
```

## The evaluation

```
haven-sim -seeds 3     # every workload, attack and noise: about a minute and a half, no ports
```

## Scripts

- `scripts/schedule.sh`: three ARK nodes, a control plane and an agent, from the
  real binaries; an asset snapshotted every minute, its ledger read back, the
  latest snapshot restored and compared with `diff -r`, the control plane
  restarted, and a canary encrypted on the host to see the next snapshot judged
  infected, isolated, and an incident opened. About two and a half minutes.
- `scripts/recovery.sh`: the same, through a recovery: an attack on two files and
  a canary with a ransom note and honest work beside it, judged infected; a plan
  made with `haven plan`, a wrong code refused, the right one approved with
  `haven approve`; the clean room verified and cut over; the files and the canary
  as they were, the honest work kept, the note gone, the old tree kept, the next
  snapshot judged clean and the ledger verified; the web page served under its
  policy; and, before the approval, `haven-mcp` run over stdio with a reader's
  token, reading the report and giving an account. About three minutes.
- `scripts/dismiss.sh`: the same set-up, through a false alarm: a canary overwritten,
  judged infected and isolated; `haven dismiss` shows the incident and its code; a
  reader's token, a host's, a wrong code and no reason are each refused; the dismissal
  is recorded with who and why and the asset shows `dismissed`; no plan can be made;
  the next snapshot is clean and opens nothing; a real attack soon after is infected,
  a new incident, and can be planned; the ledger verifies. About three and a half minutes.
- `scripts/kill.sh`: the agent killed with SIGKILL in its first snapshot's
  upload and while it writes a recovery's clean room, and the control plane killed
  with the recovery under way; each time the target is the old tree or the new one,
  and the recovery carries on. A tree of about 120 MB. About five and a half
  minutes.
- The web page's test (`server`, `TestThePageTakesAPersonThroughAPlan`) runs the
  page's script under Node if `node` is on the path, and is skipped if not.
