# Changelog

## v0.1.1

- The demo no longer gives the agent container the operator and reader tokens. The
  Compose demo now keeps the agent's token on a volume only the agent reads, the
  operator's and reader's tokens on one only the `haven` command reads, and gives each
  service only the ARK credentials it needs. `examples/demo-isolation.sh` (`make
  demo-check`) shows that the agent container cannot read the other tokens or the
  signing key, and that its token is refused as an operator's.
- The demo no longer shares every ARK node's private keys with every node: each node
  gets only its own Raft and heartbeat keys, in its own volume, and the nodes and the
  join step share a volume that holds public keys only. The same script checks it.

## v0.1.0

First public release.

- An agent (`haven-agent`) that snapshots a protected folder into ARK on a
  schedule with a put-only token, plants and watches canary files, and carries
  out approved recoveries.
- A control plane (`haven-server`) that reads each snapshot from ARK, judges it
  clean, suspect or infected from the data itself, and keeps a signed, hash-chained
  ledger of every snapshot, verdict, plan, approval and recovery step in locked ARK
  sets.
- Isolation: a snapshot that is not clean, and the 48 before it, are locked
  against retention.
- Recovery: the onset and the clean point found from the ledger, a hybrid plan
  (the clean point plus every later version the evidence vouches for), approval by
  as many operators as the asset asks for, a clean room written, verified and cut
  over, the replaced tree kept.
- The `haven` command, a web page, and a read-only MCP server (`haven-mcp`) with
  an incident report, for an investigator.
- `haven-sim`, an evaluation of four workloads, twelve attacks and five kinds of
  honest work that looks like an attack.
- `--version` on every program; release tarballs for Linux and macOS; a container
  image and a Compose demo of ARK, the control plane and an agent on one machine;
  systemd units and a monitoring script in `examples/`.
