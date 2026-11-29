# Agent task context for nomvium

Use the [shared compact task packet](https://github.com/gonz0w/suite-standards/blob/e9653b677a3b295d5a7c2d507f86cdc3805bd94e/docs/task-packets.md)
from immutable Suite-Standards revision `e9653b677a3b295d5a7c2d507f86cdc3805bd94e`.
This advisory pointer leaves existing standards manifests/pins and stronger local
instructions, reviews and acceptance gates unchanged.

## Local path and command index

- Scope the packet to `internal/`, `tools/`, `tools/tests/`, `docs/milestones/`. Read the applicable
  instructions and relevant design sections; do not load all sibling documentation.
- Run commands from this repository root using the pinned development tools.
  The authoritative foundation command is `make verify`; see `Makefile`,
  `README.md` and `CONTRIBUTING.md` for setup and required final checks.
- Use the relevant source/contract targets from `Makefile`; do not silently replace the required aggregate check with a smaller subset.
- OpenBSD DNS/DHCP/publication, stability and recovery remain native gates; do not use live DNS/network state as a fixture.

Naming a command does not authorize native effects, downloads, credentials or
retries. Record exact commands actually run, tested base/head/tree, outcomes and
remaining blocked/not-run gates. Keep dirty work, active owners and failed evidence
intact; a focused source check does not replace a required final gate.
