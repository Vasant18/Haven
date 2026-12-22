# Running Haven's tests and scripts

Everything runs offline, on one machine, with Go 1.27. Nothing needs a network
beyond loopback. ARK is expected beside this repository, in `../ark`.

## Ports

| What | Ports | Lives |
|---|---|---|
| `go test ./...` | random free loopback ports (Go's `httptest`), an ARK cluster inside the test process | for each test only |
| `scripts/schedule.sh` | `127.0.0.1:17800` the control plane; `17811` to `17813` three ARK nodes | until the script ends |
| `haven-server run` by hand | `127.0.0.1:17800` unless `-listen` says otherwise | until stopped |

Haven keeps to 17800 to 17899. Before a script, check its ports are free:

```
for p in 17800 17811 17812 17813; do lsof -nP -iTCP:$p -sTCP:LISTEN; done
```

Every script stops what it started and deletes its temporary directory when it
ends, pass or fail.

## Tests

```
go test ./...          # about half a minute
go test -race ./...    # about a minute and a half; before committing
go test ./ledger -run '^$' -fuzz FuzzParse -fuzztime 30s
```

## Scripts

- `scripts/schedule.sh`: three ARK nodes, a control plane and an agent, from the
  real binaries; an asset snapshotted every minute, its ledger read back, the
  latest snapshot restored and compared with `diff -r`, the control plane
  restarted, and a canary encrypted on the host to see the next snapshot judged
  infected. About two and a half minutes.
