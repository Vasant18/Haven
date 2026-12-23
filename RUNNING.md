# Running Haven's tests and scripts

Everything runs offline, on one machine, with Go 1.27. Nothing needs a network
beyond loopback. ARK is expected beside this repository, in `../ark`.

## Ports

| What | Ports | Lives |
|---|---|---|
| `go test ./...` | random free loopback ports (Go's `httptest`), an ARK cluster inside the test process | for each test only |
| `scripts/schedule.sh` | `127.0.0.1:17800` the control plane; `17811` to `17813` three ARK nodes | until the script ends |
| `scripts/recovery.sh` | the same ports, so not at the same time as `schedule.sh` | until the script ends |
| `haven-server run` by hand | `127.0.0.1:17800` unless `-listen` says otherwise | until stopped |

Haven keeps to 17800 to 17899. Before a script, check its ports are free:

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
go test ./ledger -run '^$' -fuzz FuzzParse -fuzztime 30s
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
- The web page's test (`server`, `TestThePageTakesAPersonThroughAPlan`) runs the
  page's script under Node if `node` is on the path, and is skipped if not.
