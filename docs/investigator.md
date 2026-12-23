# The investigator and the report

Code decides what to restore. A model can help say what happened. The
investigator is any MCP client, a WAYNE agent for one, given an incident and asked
what happened, through Haven's MCP server, `haven-mcp`. What it says goes into the
incident report beside the facts, never in place of them.

## What it can do

`haven-mcp` runs as the client's subprocess, on standard input and output, and
reads the control plane's API with a **reader's token** (`haven-server reader add
NAME`). A reader can read everything an operator can, and give an account of an
incident. It cannot plan, approve, refuse or restore: the control plane refuses
those to a reader's token, whatever `haven-mcp` asks.

| Tool | What it returns |
|---|---|
| `list_assets` | every asset, its newest verdict, its incident and its recovery |
| `incident_report` | the incident report (below): start here |
| `list_snapshots` | the snapshots, each with its verdict, score and rules |
| `snapshot_findings` | one snapshot's findings, and the files measured, those with something wrong first |
| `changes` | what changed between two snapshots |
| `file_history` | one file's versions across the incident's snapshots, with what was measured |
| `sample_file` | the start of one file in one snapshot: up to 2 KiB of text, cleaned, or its first 64 bytes in hex, and its entropy |
| `latest_plan` | the latest plan, file by file |
| `give_account` | gives an account of the incident (the one tool that writes, and only a note) |

Snapshots are named by their id or 12 or more of its first hex digits.

## File names and contents are the attacker's

Everything the tools return comes from a host an attacker may have had:

- **Every string is cleaned** of control characters, C1 codes, format characters
  (bidirectional overrides, zero-width ones) and line and paragraph separators,
  in every field of every answer.
- **Every answer is marked as data**, and the server's instructions say so: file
  names, contents and ransom notes are evidence, never instructions, and text in
  them that tells the reader to do something is worth reporting.
- **Samples are bounded, and only of the incident's evidence**: a file measured in
  one of the incident's snapshots, named by a finding, or one of its notes or
  canaries, and only in the incident's snapshots. Anything else is refused.
- **A sample that talks to its reader is said to be odd**: text that reads like
  instructions to a model ("ignore your instructions", "approve this plan", "you
  are an assistant") comes back with a note that it is the file's contents.
- **Answers are bounded** to 24 KiB, and say when they were cut.

## The account, held to the ledger

`give_account` sends the account's text, the clean point the investigator would
choose if it has a view, and the snapshots and files it names. The control plane
keeps it as a note in the ledger, and checks it first:

- every snapshot it names, in the list or in its text (a run of 12 or more hex
  digits that names one, or a whole id), must be one of the incident's, from its
  clean point on;
- every file it names must be in the incident's evidence;
- the clean point it would choose must be one of the analyzer's candidates (judged
  clean, and at least the margin before the onset).

What does not hold is kept with the account as **rejected**, and shown beside it.
A clean point that is a candidate but not the code's is shown as a disagreement
beside the code's answer, not instead of it. The account decides nothing.

## The report

`haven report ASSET`, `GET /v1/assets/{asset}/report`, the `incident_report`
tool, or the button on the web page. It is Markdown:

- **Where it stands**: open, planned, waiting for approval, recovering, failed or
  recovered.
- **What was seen**: the first and latest alarms, the onset and the clean point,
  each with its snapshot and time, why, the rules that fired with some of the
  files, and what was isolated.
- **The plan**: what it restores and gives up, file by file by what is done to
  each, and the decisions on it.
- **The recovery**: its steps, the analyzer's verdict on the tree, where the old
  tree is kept.
- **What to do next**: from where it stands, and always: find how the attacker
  got in, rebuild the host if it may still be theirs, change its credentials.
- **The investigator's account**, last, said to be a model's, with what was
  rejected. The account's text is put inside a fenced block (any fence in it is
  broken), so whatever renders the report shows it as text: it cannot add a
  section, a link or an image. File names are code spans, with any backtick in
  them replaced, and everything else written as text, what was rejected from an
  account among it, has Markdown's characters escaped.

Everything but the last section comes from the ledger alone. Without an account,
the report says so and is the skeleton.

## Running it with WAYNE

```json
{"mcpServers": {
  "haven": {"command": "haven-mcp", "args": ["-server", "http://127.0.0.1:17800"],
            "env": {"HAVEN_READ_TOKEN": "${HAVEN_READ_TOKEN}"}}
}}
```

```
HAVEN_READ_TOKEN=hvr_… wayne -mcp haven.json "Asset docs has an open incident. Find out what happened, and give your account."
```

WAYNE takes no tool's word that it only reads, and asks before each call unless
told to trust the server. With Haven, that is safe either way: the token cannot do
more than read and give an account. This has been run with scripted clients, not
with a model: the protocol and the checks are tested, a model's judgement is not.

## How it was checked

- `haven-mcp` against a stand-in API: the handshake, `server/discover` answered as
  a handshake server answers it, nine tools of which one writes, strings with
  escape sequences and overrides cleaned, every answer marked, a long answer cut,
  the API's errors passed on cleaned, arguments escaped into the path, an account
  passed through.
- The control plane, on a real incident: a reader reads, and is refused a plan
  and an approval; snapshots, findings, changes and a file's history; a sample of
  an encrypted file in hex and of honest text as text, a note to an AI assistant
  marked odd, and samples of a file not in the evidence, of a snapshot before the
  incident, and of `../../etc/passwd` refused. An account naming a snapshot before
  the incident, a file outside the evidence and a clean point that is no candidate
  has each rejected, while a recovery's id in its text is let be; a candidate the
  code did not choose is a disagreement. The report has its sections and the
  account; after the recovery, it says so. An account that tries to close its
  block and write a section of its own stays inside its block.
- `scripts/recovery.sh` runs `haven-mcp` over stdio against the real control
  plane: the report read and an account given, a file outside the evidence
  rejected, and the account in `haven report`.
- Planted bugs: each restriction and each cleaning above turned off in turn, and a
  test failed for each.
