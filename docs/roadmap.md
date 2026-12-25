# Roadmap and known gaps

What Haven does not do yet, found while preparing the first release. Each item is
something to plan around today.

| Gap | What it means today | Status |
|---|---|---|
| **No way to dismiss a false alarm** | An incident closes only when a recovery is cut over. A false alarm's isolated snapshots (49 of them) stay locked for the ledger lock. For now, approve the plan, which for a false alarm restores nearly the present state ([operate.md](operate.md#a-false-alarm)) | planned: dismiss an incident with a recorded reason, and unlock what it isolated |
| **No transport encryption** | The control plane's API and ARK speak plain HTTP with bearer tokens ([deploy.md](deploy.md#network)) | planned: TLS on the control plane, and on ARK |
| **No alerting** | Haven shows a verdict; it does not tell anyone. `examples/check.sh` turns the verdict into an exit code for a monitor | planned: a webhook and email on suspect and infected |
| **No metrics endpoint** | Health is `GET /v1/health` and `haven assets` | planned: Prometheus metrics |
| **One control plane, whose directory is not in ARK** | It can be restarted without losing anything (ledgers are in ARK), but its directory holds the ledger signing key. Lose that and no new record can be signed ([operate.md](operate.md#backing-up-the-control-plane)) | planned: key backup and rotation, a standby |
| **Every operator may approve any asset** | There are operators and readers, and `approvals` per asset, but no per-asset roles | planned |
| **Slow attacks are caught late** | One file an hour below every line is infected on the 19th to 21st snapshot, with 5 to 13 percent of the files encrypted by then ([evaluation.md](evaluation.md)) | known; the clean point has a margin for it |
| **Attacks outside the evaluation** | Encryption into text, and encryption that keeps a photo's header, are not in the matrix | planned: more attacks |
| **Owners are not restored** | A recovery restores contents and modes, not file owners | planned |
| **It does not clean the host** | Rebuild a host that may still be the attacker's before recovering onto it | by design |
| **The web page has not been clicked through in a browser** | It was run under Node against a live control plane with a stand-in for a browser's document; the plan, approval and recovery flow works through the `haven` command and the API | planned |
| **The investigator has not met a real model** | `haven-mcp` is tested over MCP with a scripted client; an account is held to the ledger whatever the model says | planned: an evaluation with a real model |
| **Linux and macOS agents only** | Elsewhere the agent has no change time to go by and reads every file every time, and it is untested | known |
| **No independent audit** | See [SECURITY.md](../SECURITY.md) | planned |
