# Configuring Haven

Haven is configured in three places: **assets** (what to protect and how), a few
environment variables and flags on each program, and the control plane's
directory. There is no global config file.

## Assets

An asset is one protected directory on one host, written as JSON and registered with
`haven-server asset put -dir DIR FILE.json` (`-` reads standard input). Registering
an asset again with the same name replaces its settings; the control plane picks the
change up on its next poll, with no restart. Unknown fields are refused.

```json
{
  "name": "files",
  "host": "files",
  "path": "/srv/files",
  "depends_on": ["database"],
  "policy": {
    "every": "1h",
    "lock": "720h",
    "keep_last": 336, "keep_daily": 60, "keep_weekly": 52,
    "isolation_hold": "336h",
    "evidence_lock": "8760h",
    "ledger_lock": "26280h",
    "margin": { "snapshots": 2, "time": "2h" },
    "canaries": 8,
    "sensitivity": "normal",
    "approvals": 2,
    "exclude": ["tmp", "*/cache", "*.iso"]
  }
}
```

| Field | Default | Meaning and limits |
|---|---|---|
| `name` | required | 1 to 64 of lowercase letters, digits, dots, dashes and underscores, starting with a letter |
| `host` | required | The agent that protects it, by the name given to `host add`. Same rules as `name` |
| `path` | required | An absolute, clean directory below `/`, on that host |
| `depends_on` | none | Assets that must be recovered first (the database before the application). At most 32, no cycles |
| `every` | `1h` | Time between snapshots. At least `1m` |
| `lock` | `720h` (30 days) | How long each snapshot is locked in ARK against being forgotten. At least `every`. ARK's locks only grow, so a shorter lock later changes nothing already kept |
| `keep_last`, `keep_daily`, `keep_weekly` | 336, 60, 52 | What ARK keeps once a snapshot's lock has ended. Set any one and the others are not filled in |
| `isolation_hold` | `336h` (14 days) | How long the snapshots of a suspect or infected verdict are held, and the 48 before it. Haven renews the hold while the incident is open: when less than half is left, it extends it to a whole hold again. A dismissed incident is not renewed, so the hold lapses. From `24h` to `8760h`. Choose it longer than the longest time you would leave the control plane down, and than the time people need to look at an alarm |
| `evidence_lock` | `8760h` (1 year) | How long the snapshots of an incident that was recovered from are kept, from the cutover. At least `isolation_hold` |
| `ledger_lock` | `26280h` (3 years) | How long each ledger record is locked. It is evidence, so it is long. At least `evidence_lock` |
| `margin` | 2 snapshots | How far before the onset of an attack the clean point is taken: at least `snapshots` earlier, and at least `time` if set |
| `canaries` | 8 | Decoy files the agent plants and watches, 1 to 64 |
| `sensitivity` | `normal` | `low`, `normal` or `high`: how readily the detection rules fire (below) |
| `approvals` | 1 | How many different operators must approve a recovery plan, or the dismissal of an incident, 1 to 5 |
| `exclude` | none | Relative globs, slash separated, of paths not snapshotted (caches, build output). A match excludes a directory and everything in it. At most 256 |

Durations are Go durations: `90m`, `720h`. There is no `d` unit.

### Choosing a sensitivity

Haven learns each asset's own pattern of change first: for its first 12 snapshots
that teach, relative rules are held below an attack's score, though a changed
canary or a ransom note is infected at once. After that, a rule's thresholds are the
asset's usual count times a factor:

| Sensitivity | Suspect at | Infected at | Use it when |
|---|---|---|---|
| `low` | 2 × usual | 5 × usual | the asset has big, regular batch jobs that rewrite many files |
| `normal` | 1.5 × usual | 3 × usual | most assets |
| `high` | 1.2 × usual | 2 × usual | small, quiet assets where any rewriting is news |

[analyzer.md](analyzer.md) lists every rule and its floors. In the evaluation, `normal`
caught every attack and called no honest work an attack
([evaluation.md](evaluation.md)); change it only after watching a few weeks of
verdicts.

### Choosing the margin and the lock

- A **margin** of 2 snapshots means the clean point is at least two snapshots before
  the first one that looked wrong, in case the attack began quietly. Raise it for
  slow-moving assets; add a `time` (`"24h"`) when snapshots are close together.
- A **lock** should be longer than the time you would take to notice and decide. 30
  days is the default. A longer lock costs more disk; a shorter one leaves a smaller
  window to recover from.

## `haven-server`

```
haven-server init -dir DIR
haven-server host add -dir DIR NAME              prints a host's token, once
haven-server operator add -dir DIR NAME          a person who may approve recoveries
haven-server reader add -dir DIR NAME            one who may read and give an account
haven-server asset put -dir DIR FILE.json        (- for standard input)
haven-server asset list -dir DIR
haven-server run -dir DIR [-listen ADDR] [-poll 5s]
haven-server ledger -dir DIR [-verify] ASSET     an asset's ledger, read from ARK
haven-server --version
```

| Flag | Default | Meaning |
|---|---|---|
| `-dir` | required | The control plane's directory |
| `-listen` | `127.0.0.1:17800` | Where agents and people connect |
| `-poll` | `5s` | How often it reads ARK's catalog for new snapshots and its registry for changed hosts and assets |
| `-verify` | off | With `ledger`: read every piece of evidence and check it |

| Environment variable | Meaning |
|---|---|
| `ARK_META` | The ARK cluster's metadata replicas, as `url,url,...` |
| `ARK_TOKEN` | The ARK cluster token. Only the control plane holds it |
| `ARK_PUT_TOKEN` | The put-only token the ARK nodes accept (`ARK_PUT_TOKENS` on them). It is handed to agents in each task |

New hosts, operators, readers and assets are picked up without a restart. Rotating a
token is adding the same name again: the old token stops working.

## `haven-agent`

```
haven-agent -server URL -host NAME -state DIR [-full-every 24] [-scanner PROGRAM]
```

| Flag or variable | Default | Meaning |
|---|---|---|
| `-server` | `http://127.0.0.1:17800` | The control plane |
| `-host` | required | This host's name, as given to `host add` |
| `-state` | required | The agent's own directory, for its file-change cache. Keep it outside any protected directory |
| `-full-every` | 24 | Read every file, not only changed ones, every this many snapshots |
| `-scanner` | none | A program run over every clean room with its path as the one argument. It must exit 0 for the recovery to go on; a small wrapper script around your antivirus's command-line scanner is the usual choice |
| `HAVEN_TOKEN` | required | The agent's token, from `host add` |

## `haven`

The operator's command line. It reads two variables:

| Variable | Default | Meaning |
|---|---|---|
| `HAVEN_SERVER` | `http://127.0.0.1:17800` | The control plane |
| `HAVEN_OPERATOR_TOKEN` | required | An operator's token, from `operator add` |

Commands are in [interfaces.md](interfaces.md): `assets`, `timeline`, `plan`, `show`,
`approve`, `refuse`, `recovery`, `dismiss`, `report`.

## `haven-mcp`

The investigator's door, run as a subprocess by an MCP client (a WAYNE agent, or any
other). It reads `HAVEN_READ_TOKEN` (from `reader add`) and takes `-server`. See
[investigator.md](investigator.md).

## `haven-sim`

The evaluation, with no ports: `haven-sim -seeds 3` runs every workload, attack and
noise; `-profile`, `-attack`, `-noise` and `-sensitivity` narrow it; `-list` names them
all.

## The control plane's directory

Made by `init`; `haven-server run` reads it. Back it up (see
[operate.md](operate.md#backing-up-the-control-plane)).

| File | What it is |
|---|---|
| `ledger.key`, `ledger.pub` | The key that signs every ledger record, and its public half. **Losing `ledger.key` means no new records can be signed.** |
| `canary.key` | The secret the canary names and contents are made from. Anyone who has it can write files that look like your canaries |
| `hosts.json` | Each host's name and the hash of its token |
| `operators.json` | Each operator's and reader's name and the hash of their token |
| `assets/` | One JSON file per asset |

Everything else is in ARK: an asset's snapshots in the set `haven/ASSET`, and its
ledger (verdicts, plans, approvals, recovery steps) in `haven/ASSET/ledger`, both locked.

## Ports

| Port | Used by |
|---|---|
| 17800 | `haven-server`, for agents and people (change with `-listen`) |
| 7600 | ARK nodes (ARK's default) |
