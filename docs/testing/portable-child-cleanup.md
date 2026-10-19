# Portable child ownership and cleanup

The 2026-10-19 startup fixture failure exposed a teardown defect: an Abort
callback called `testing.T.Fatal` after `/bin/ps` failed with EPERM. Fatal calls
`runtime.Goexit`. Because Abort and process cleanup shared one deferred function,
the later kill and sole wait were skipped. Eight detached busy-loop fixtures
survived. The original failed logs and separate authorized cleanup evidence are
retained. A prior `owned_group_absent` runner field described only the launcher's
group; it did not establish absence of detached fixture sessions.

This source repair is tracked by [#212](https://github.com/gonz0w/nomvium/issues/212).
It does not satisfy the complete native bootstrap gate in
[#177](https://github.com/gonz0w/nomvium/issues/177).

## Unwind-safe owners

Startup accepts an unstarted command with its own session and required observers.
It binds the direct process immediately after Start. Separate registered defers
run Abort, then callback-free group termination and the sole wait, then retained
stderr/final guards. An interrupted body supplies an explicit failure to Abort.
Panic and Goexit still propagate. Observer errors remain failures; ps permission
is not needed to terminate the already owned unreaped child. The fixed bootstrap self-signal action also waits a bounded second if a
successful process-directed SIGKILL returns, preventing ordinary error/zero exit
from racing the signal under qualification. Actual wait state,
PID absence and group absence remain distinct facts. No positive signal follows
Wait, observed ownership loss, or changed process identity.

The stopped-child owner likewise separates callbacks from its reserved terminal
core. Constructor unwind cleans a born child before ownership can be lost at
return. Bootstrap constructors and callers install abort/cleanup scopes before
later callbacks, and completion unlocks its stop scope before deferred cleanup.
The ordinary build supervisor installs independent cleanup before guards and
requires actual terminal wait state. Callback errors do not overwrite earlier
failures.

Bootstrap cleanup retains its separate positive reservation contract. A denied or
interrupted reservation does not authorize a kill or another wait. Interrupted
cleanup stays failed; close/release are attempted at most once. Portable guardians
bound fixtures independently of that admission decision. This supplies no native
reservation, installed authority, full bootstrap memory proof or native support.

## Fixed fixtures and retained evidence

Startup and ordinary-supervisor tests use fixed Go reexec modes instead of shell
busy loops. Every command is registered before Start. Each running helper has a
five-second self deadline and a parent-held EOF lease, independent of callbacks
and testing cleanup. Deliberate unexpected descendants use fixed four-second
sleep helpers; their intent, PID/group and terminal absence are retained. Their
reaping after group termination belongs to init; a direct-child receipt is not
borrowed as their wait status.

A stopped process cannot run its own timer. Test-only stopped/bootstrap/completion
fixtures therefore start a separate same-group guardian before they can stop.
The fixture requires a bounded ready acknowledgment after the guardian arms its
timer/EOF watcher and records its ownership. On EOF or expiry the guardian signals
its own current group with `kill(0, SIGKILL)`. Membership reserves that group;
there is no later numeric PID/group adoption. The default limit is ten seconds.
The existing thirty-second pending bootstrap qualification fixture alone uses a
fixed forty-second guardian, preserving its original execution and cleanup bounds.
These guardians do not run a native product or relax a permission check.

The two portable C stop fixtures use a test-only C guardian header. A same-group
fork acknowledges its armed alarm and retained ledger record before the actual
fixture may stop. Parent EOF or ten-second expiry kills only that current group.
The original executable, arguments, environment and standard descriptor routes
are preserved. Pipe/guardian descriptors are test containment, not native FD or
profile qualification.

`NOMVIUM_TEST_CHILD_LEDGER` names the retained append-only JSONL run ledger. Without
an explicit path, tests create a unique ignored `.tools/portable-children` ledger.
The startup ledger records individual command intent, actual child and descendant
identities and terminal audits. The guardian registry supplements it with a
parent-suite registration and individual observed session/guardian PID/groups;
it is explicitly an aggregate registry, not a per-command launch receipt.
Source owners separately bind their immutable PID immediately at birth. The
parent registry keys a bounded executable digest, allowing path aliases and
private byte-identical fixture copies without borrowing a different image.

Use the checked-in runner for externally audited evidence:

```sh
.tools/venv/bin/python3 tools/portable-child-check.py \
  --seconds 300 --evidence .tools/portable-run-UNIQUE -- \
  .tools/go/bin/go test -pgo=off -count=1 ./tools/unbound-build
```

The evidence directory must not exist. The runner retains command output, raw
ledger, hashes, the sole launcher wait and separate PID/group observations for
all recorded fixture targets. Missing, ambiguous, failed or permission-denied
observations fail. A reused PID fails conservatively; the auditor never signals a
detached recorded PID. Its timeout may signal only its own unreaped launcher
session. Fixture leases/guardians provide the independent detached bounds. This
is not a discovery/cleanup mechanism for unrelated processes or an assertion
about every compiler, native VM or system descendant. Original failed evidence
must remain separate from corrected runs.

Regressions cover EPERM, panic and Goexit in startup lifecycle phases; stopped
cleanup, constructor and caller unwind; bootstrap reservation interruption and
single-attempt queue close; completion mutex unwind; and ordinary supervisor
guard unwind. A dedicated stopped-fixture regression deliberately omits ordinary
cleanup and requires actual guardian SIGKILL plus independently absent PID/group.
