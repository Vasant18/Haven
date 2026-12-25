# Deploying Haven

Haven needs three things running: an [ARK](https://github.com/Vasant18/ARK)
cluster that holds the backups, one control plane (`haven-server`), and an agent
(`haven-agent`) on every machine you protect. This page covers what to run where,
how to install it, and a worked set-up for a small company. To try it first on one
machine, use the Docker demo in the [README](../README.md#quick-start). It follows
the layout below: the agent's token is on the agent's side, the operator's and reader's
tokens and ARK's cluster token are not, and each ARK node makes and keeps its own private
keys, so only public keys are ever shared.

## What runs where

| Part | Where | What it holds |
|---|---|---|
| ARK nodes, three or more | Separate machines, disks or sites | Every chunk of every snapshot, three copies, and the catalog |
| `haven-server` | One small machine that is **not** one you protect | Its directory (keys, who may do what, the assets), and the ARK cluster token |
| `haven-agent` | The file server, or any host with a folder to protect | A put-only token for ARK in each task, and its own host token. Nothing else |
| `haven`, the web page | A person's laptop | An operator's token |

The control plane is the only part that holds ARK's cluster token. The agent holds
a token that can send chunks and ask whether one is held, and nothing else, so an
attacker who owns the file server cannot delete or read a backup through it.

## Requirements

- **Agents**: Linux or macOS on amd64 or arm64. Those are the systems it is built and
  tested on. Elsewhere it has no change time to go by and reads every file every
  time, and it has not been tested.
- **Control plane**: any Linux or macOS machine; it is one process with a small
  directory. Give it a clock that is right: records, locks and the margin before an
  attack are all dated.
- **ARK**: three or more nodes of [ARK v0.1.0](https://github.com/Vasant18/ARK/releases),
  started with a put-only token (below). See ARK's own deploy guide for nodes,
  members and keys.
- **Disk**: ARK stores every chunk three times. Plan for three times the data
  you protect, plus the changes you keep (see Sizing).
- **Go 1.27**, only if you build from source.

## Install

Pick one. All give the same five programs: `haven`, `haven-server`, `haven-agent`,
`haven-mcp` and `haven-sim`.

**A release tarball** (Linux and macOS, amd64 and arm64), with a `SHA256SUMS` file:

```sh
curl -LO https://github.com/Vasant18/Haven/releases/download/v0.1.0/haven-v0.1.0-linux-amd64.tar.gz
tar -xzf haven-v0.1.0-linux-amd64.tar.gz
sudo install haven-v0.1.0-linux-amd64/haven* /usr/local/bin/
haven-server --version
```

**The container image**: `make docker` builds `haven:VERSION`, which holds all of
Haven's programs and ARK's two. The same image runs the demo in `docker-compose.yml`.

**From source**:

```sh
go install github.com/Vasant18/haven/cmd/haven-server@v0.1.0
go install github.com/Vasant18/haven/cmd/haven-agent@v0.1.0
go install github.com/Vasant18/haven/cmd/haven@v0.1.0
```

## A worked set-up: a 50-person company with one file server

The file server holds 800 GB of shared documents at `/srv/files`. There is a spare
box in the server room, a NAS in the second building, and a small off-site VM.

| Machine | Runs |
|---|---|
| `files` (the file server) | `haven-agent` for `/srv/files` |
| `backup1` (server room), `backup2` (second building), `backup3` (off-site VM) | an ARK node each, three metadata replicas |
| `haven` (a small VM, not the file server) | `haven-server` |
| the IT person's laptop | `haven`, and the web page |

### 1. ARK, with a put-only token

Set up the three nodes as ARK's deploy guide says. Every node is also started with
a second token that may only send chunks:

```sh
ARK_TOKEN=<the cluster token> ARK_PUT_TOKENS=<a put-only token> arknode -dir /var/lib/ark/chunks ...
```

Generate both with `openssl rand -hex 24`. Keep the cluster token for the control
plane. Haven's agents are handed the put-only token one task at a time.

### 2. The control plane

On `haven`, make its directory and its first people:

```sh
sudo useradd --system --home /var/lib/haven haven
sudo install -d -o haven -m 0700 /var/lib/haven
sudo -u haven haven-server init -dir /var/lib/haven
sudo -u haven haven-server host add -dir /var/lib/haven files        # prints hv_..., once
sudo -u haven haven-server operator add -dir /var/lib/haven alice    # prints hvo_..., once
```

Each token is shown once; only its hash is kept. Adding a name again makes a new
token and voids the old one. Then describe what to protect ([configure.md](configure.md)
has every setting):

```sh
cat > /tmp/files.json <<'JSON'
{
  "name": "files",
  "host": "files",
  "path": "/srv/files",
  "policy": { "every": "1h", "canaries": 8, "approvals": 2 }
}
JSON
sudo -u haven haven-server asset put -dir /var/lib/haven /tmp/files.json
```

Put its settings in `/etc/haven/haven-server.env` (see `examples/haven-server.env`),
install `examples/systemd/haven-server.service`, and start it:

```sh
sudo systemctl enable --now haven-server
curl -s http://127.0.0.1:17800/v1/health      # ok
```

It listens on `127.0.0.1:17800` in the example unit. The agents and the people must
reach it, so either bind it to the private network (`-listen 10.0.0.20:17800`) or put a
TLS reverse proxy in front. See Network.

### 3. The agent

On `files`, give the agent its token and start it:

```sh
sudo install -d -m 0755 /etc/haven
echo 'HAVEN_TOKEN=hv_...' | sudo tee /etc/haven/haven-agent.env >/dev/null
sudo chmod 600 /etc/haven/haven-agent.env
sudo cp examples/systemd/haven-agent.service /etc/systemd/system/    # edit -server
sudo systemctl enable --now haven-agent
```

Run the agent as a user that can read `/srv/files` and write in its parent
directory: a recovery builds the clean tree beside `/srv/files` and swaps it in.
Within a minute the first snapshot is taken. From the laptop:

```sh
export HAVEN_SERVER=http://haven.example.com:17800 HAVEN_OPERATOR_TOKEN=hvo_...
haven assets
haven timeline files
```

### 4. Try a recovery before you need one

Do this once on a throwaway asset, so the first real recovery is not the first.
[operate.md](operate.md#a-restore-drill) has the steps.

## Sizing

- **ARK disk**: three copies of every chunk. The first snapshot of 800 GB is about
  2.4 TB across the three nodes; after that, each snapshot adds the chunks that
  changed. A snapshot is locked for 30 days by default and retention then follows
  the keep rules (336 latest, 60 daily and 52 weekly by default), so what you
  keep is the changes inside those windows.
- **Agent**: it reads every changed file and, every 24th snapshot, every file
  (`-full-every`). Most of the cost is the first snapshot. Put it on a schedule that
  leaves the file server idle (`every`), and exclude caches and build output.
- **Control plane**: it reads each new snapshot from ARK and measures a sample of
  each changed file: 7.5 ms for a snapshot of 2,000 files in the benchmark
  ([numbers.md](numbers.md)). A small VM is plenty.

## Network

| From | To | Port | What |
|---|---|---|---|
| agent | control plane | 17800 | work, reports |
| agent | each ARK node | 7600 | chunks, with the put-only token |
| control plane | each ARK node | 7600 | the catalog, the evidence, with the cluster token |
| people | control plane | 17800 | the API, the command and the web page |
| ARK nodes | each other | 7600 | replication and Raft |

Haven's API and ARK both speak **plain HTTP with bearer tokens**. Run them on a
private network, inside a VPN, or behind a TLS proxy, and never expose 7600 or
17800 to the internet. The agent needs no inbound port.

## Hardening checklist

- The control plane is not a machine an attacker on the file server can reach with
  a login. Give it its own host, firewalled to the agents and the people.
- `/var/lib/haven` is mode 0700, owned by the service user, and **backed up** (see
  [operate.md](operate.md#backing-up-the-control-plane)).
- The ARK cluster token lives only in `haven-server.env` on the control plane
  (mode 0600). It is on no file server.
- Give each person their own operator token and set `approvals` to 2 for assets
  that matter, so a recovery needs two people.
- Keep the agent's account to what it needs: read the tree, write beside it.

## Upgrading

Replace the binaries and restart: the control plane first, then the agents. A
control plane that restarts picks up where it was: ledgers live in ARK, and a
recovery in progress resumes. Read the [CHANGELOG](../CHANGELOG.md) before each
upgrade; version 0.1.0 has no migrations.

## Uninstalling

Stop the agents and the control plane. Nothing is deleted from ARK: snapshots and
ledgers stay locked there until their locks end.
