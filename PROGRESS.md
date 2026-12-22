# Progress

| Part | State | Notes |
|---|---|---|
| The ledger and the asset model | built | [docs/ledger.md](docs/ledger.md): hash-chained records per asset in a locked ARK set, reopened from the catalog alone, forks, gaps and foreign backups refused; assets, policies, the registry and recovery order |
| The snapshotter and the schedule | built | [docs/snapshots.md](docs/snapshots.md): the agent's snapshots into ARK with a stat cache that a reset modification time cannot fool, the sensor's report, canaries made by the control plane and found in the manifest; the control plane's schedule, catalog-first recording and an agent API held to its host; the ledger moved to a tail and segments to keep within ARK's catalog; `scripts/schedule.sh` end to end |
| The analyzer | built | [docs/analyzer.md](docs/analyzer.md): manifests diffed and changed chunks sampled from ARK, ten rules with suspect and infected lines from each asset's own clean history, learning, burn over a day, guards against a baseline taught by an attack, the agent's report checked against ARK; every snapshot judged in the control plane, measurements kept as evidence |
| The simulator and the evaluation | | |
| Isolation | | |
| The clean point and the hybrid plan | | |
| Recovery | | |
| API, CLI and web page | | |
| The investigator and the report | | |
| Hardening and numbers | | |
