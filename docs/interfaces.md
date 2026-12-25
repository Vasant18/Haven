# The API, the haven command and the web page

A person reaches Haven three ways, all served by `haven-server run` on the address
the agents use (`127.0.0.1:17800` by default), and all with an **operator's token**
(`haven-server operator add NAME`) as a bearer token. A host's token is refused by
every one of them, and an operator's is refused by the agents' API.

## The API

| Method and path | What it does |
|---|---|
| `GET /v1/assets` | every asset: its host and directory, its newest verdict, its incident, its recovery's latest step |
| `GET /v1/assets/{asset}/timeline?limit=N` | the asset's ledger, newest first, each record told in a line, with the findings or steps behind it (200 by default, up to 5000) |
| `POST /v1/assets/{asset}/plans` | makes a recovery plan. It restores nothing |
| `GET /v1/assets/{asset}/plans/{seq}` | a plan (`latest` for the newest): what it costs, file by file what it does and why, its approval code, the decisions on it, how many approvals it needs, and whether it can be decided on |
| `POST /v1/assets/{asset}/plans/{seq}/decision` | `{"code": "…", "approve": true, "with_review": false}`: a decision on it |
| `GET /v1/assets/{asset}/recovery` | the latest recovery, step by step |
| `GET /v1/assets/{asset}/dismissal` | where the asset's latest incident stands for a dismissal as a false alarm: the incident, its code, the approvals given of this state, how many it needs, how many snapshots it would cover, when their hold ends, and why it cannot be dismissed if it cannot (a reader's token may read it) |
| `POST /v1/assets/{asset}/dismissal` | `{"code": "…", "reason": "…", "teach": true}`: one operator's word that it is a false alarm. The last approval needed closes the incident. Operators only: a reader's or a host's token is refused with 401 |
| `GET /v1/assets/{asset}/report` | the incident report, in Markdown |

What an investigator reads (snapshots, findings, changes, a file's history, a
sample) and where it gives its account are in [investigator.md](investigator.md).
A **reader's** token (`haven-server reader add`) reads all of this and gives an
account; only an operator's makes a plan or decides on one.

The types are in package `api`. Failures are `{"error": "…"}` with a status that
says which kind: 401 for a token that is no operator's, 404 for an asset or plan
that is not, 409 for a decision the plan refuses (a wrong code, a stale plan, a
second decision by the same person, a dismissal of an incident that is not open or has a recovery under way).

## The haven command

```
export HAVEN_OPERATOR_TOKEN=hvo_…        # HAVEN_SERVER if not http://127.0.0.1:17800
haven assets
haven timeline docs -n 40
haven plan docs                          # ends with: approve with: haven approve docs SEQ CODE
haven show docs [SEQ] [-all]
haven approve docs SEQ CODE [-review]
haven refuse docs SEQ CODE
haven recovery docs
haven dismiss docs                       # the incident, its hold and the code to dismiss it with
haven dismiss docs CODE -reason "why" [-teach=false]
```

Everything it prints from the ledger, file names first of all, is printed as
plain characters: control characters, C1 codes and bidirectional overrides are
replaced, so a file name cannot move the cursor, colour the screen or turn what
is shown around.

## The web page

`http://127.0.0.1:17800/`: sign in with an operator's token (kept in the tab's
session storage, sent as a bearer token, never as a cookie, so another site cannot
make the browser act on it). It shows the assets; an asset's newest verdict, its
incident and its timeline; a button to plan a recovery; the plan's cost, its code
and its files with a filter by what is done to each; the approve and refuse
buttons, which take the code; for an open incident, a card to dismiss it as a false
alarm (its code, a reason, whether the baseline may learn from it); and the
recovery's steps. It draws itself again
every five seconds, but not while a code is being typed.

It is one HTML file, one stylesheet and one script, with no build step and
nothing from elsewhere. It is served under a policy that lets it load nothing but
itself and call nothing but this server (`default-src 'none'; script-src 'self';
connect-src 'self'; …`). Everything the ledger holds is put on the page as text,
never as markup: there is no `innerHTML` in it, and a test fails if there is.

## How it was checked

- The API, with an ARK cluster and a real agent: a host's token, no token and a
  token that is no one's each refused everywhere; the assets, the timeline with an
  infected verdict and its findings, paging; a plan made, shown as the latest, a
  wrong code and a host's token refused, an approval, and the recovery followed to
  its cutover, after which the asset shows its incident closed.
- The page, run under Node against a running control plane with a stand-in for a
  browser's document that turns anything that is not a node into text, as a
  browser does: signing in, the asset infected, a plan made with the page's
  button, its code typed and approved with the page's button, and the approval
  started on the server. It fails if `null`, `undefined` or `[object` shows up on
  the page. It has not been clicked through in a real browser.
- `Printable` against escape sequences, a C1 introducer, a right-to-left
  override, line breaks and bad UTF-8, with ordinary non-ASCII left alone.
- `scripts/recovery.sh`, with the real binaries: the whole flow through the
  `haven` command, and the page served under its policy.
- Planted bugs: the API opened to anyone, a looser policy, findings or
  decidability not shown, nulls drawn on the page, the page's approve button
  refusing, C1 codes or bidirectional overrides printed; a test failed for each.
