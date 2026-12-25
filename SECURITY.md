# Security

Haven is an early release (v0.1) and has not had an independent security audit.

## Reporting a problem

Please report a vulnerability privately through GitHub's "Report a vulnerability"
button on this repository's Security tab (a private advisory), not in a public
issue. Say what you found, the version, and how to reproduce it. You will get an
answer within a week.

## What Haven is built to withstand

The threat model is in [DESIGN.md](DESIGN.md#threat-model): ransomware on the
protected host, the same with root and the agent's credentials, an attacker who
tries to approve a recovery, change a verdict or erase the evidence, a slow
attacker, a poisoned baseline, a prompt-injecting file name, and a stolen ARK
cluster token. [docs/numbers.md](docs/numbers.md) says how each part was fuzzed,
killed and tried with every credential.

## What it does not cover

- **Traffic is not encrypted.** The control plane's API and ARK speak plain HTTP
  with bearer tokens. Run them on a private network, inside a VPN, or behind a
  TLS-terminating proxy ([docs/deploy.md](docs/deploy.md#network)).
- **A compromised control plane.** It holds ARK's cluster token and signs the
  ledger. Run it on its own host and require two approvers for assets that matter.
  ARK and the ledger still hold what happened.
- **A host that is still the attacker's.** Haven restores files; it does not clean
  a machine. The agent's read-back and scanner run on that host, so rebuild a host
  that may be compromised before recovering onto it.
- **Slow or unusual attacks.** One file an hour is caught on the 19th to 21st hour,
  not the first. Attacks that encrypt into text, or keep photo headers, are not in
  the evaluation ([docs/evaluation.md](docs/evaluation.md)).
- **`ledger.key`.** Whoever holds the control plane's directory can sign ledger
  records. Keep it mode 0700 and back it up to a place the file server cannot write.
