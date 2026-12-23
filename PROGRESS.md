# Progress

| Part | State | Notes |
|---|---|---|
| The ledger and the asset model | built | [docs/ledger.md](docs/ledger.md): hash-chained records per asset in a locked ARK set, reopened from the catalog alone, forks, gaps and foreign backups refused; assets, policies, the registry and recovery order |
| The snapshotter and the schedule | built | [docs/snapshots.md](docs/snapshots.md): the agent's snapshots into ARK with a stat cache that a reset modification time cannot fool, the sensor's report, canaries made by the control plane and found in the manifest; the control plane's schedule, catalog-first recording and an agent API held to its host; the ledger moved to a tail and segments to keep within ARK's catalog; `scripts/schedule.sh` end to end |
| The analyzer | built | [docs/analyzer.md](docs/analyzer.md): manifests diffed and changed chunks sampled from ARK, ten rules with suspect and infected lines from each asset's own clean history, learning, burn over a day, guards against a baseline taught by an attack, the agent's report checked against ARK; every snapshot judged in the control plane, measurements kept as evidence |
| The simulator and the evaluation | built | [docs/evaluation.md](docs/evaluation.md): four workloads, twelve attacks, five noises, every snapshot judged; all attacks caught, none of the noise or honest work called an attack; `haven-sim` prints the tables and a test holds the code to them. What the matrix found was fixed: compressed files, bulk photo encryption, files that lose their format, token stand-ins |
| Isolation | built | [docs/isolation.md](docs/isolation.md): a snapshot not judged clean, and the 48 before it, locked for the ledger's lock and recorded; caught up after a crash; retention seen to forget around it |
| The clean point and the hybrid plan | built | [docs/plan.md](docs/plan.md): incidents found from the ledger's verdicts, the onset moved back to where a burn began, the clean point a margin before it; a plan that keeps every later version whose chunks the evidence vouches for, undoes the attack's deletions, sees moves, and puts photos, archives and programs to a person; recorded with its trees as evidence. In the simulator no plan holds any of the attack's work |
| Recovery | | |
| API, CLI and web page | | |
| The investigator and the report | | |
| Hardening and numbers | | |
