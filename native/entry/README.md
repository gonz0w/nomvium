# Fixed exec-only entry source

This is the adopted non-setuid bootstrap/entry source for the one-shot publisher.
It forks no supervisor and accepts no arbitrary executable, environment or limit.
The production `main.c` has no installed profile, and the system qualification
callback independently refuses. Linking it does not activate it. Do not install
or execute it as evidence of native qualification.

`entry.c` validates fixed role arguments, calls the private qualification gate,
checks identities, narrows inherited descriptors, takes P's permanent SH lease,
checks the protected target image, applies DATA/STACK/finite NOFILE and fixed
CORE=0 limits, applies the fixed child execpromises, and execs in the same PID.
P retains its owner duties without a leaf pledge.
`system.c` supplies actual OpenBSD file/lease, digest, identity, DATA/STACK and
exec operations. The qualified closure must additionally bind all loader/library
dependencies, actual parent/child reservation lineage and installed generation;
target hashing alone is insufficient. M enters after P's existing credential
drop; it preserves its private protocol fd3, never P's installation lease.
P/helpers preserve no incoming fd3. P entry creates the lease handoff itself.
Darwin's descriptor adapter refuses; host compilation is not target execution.

The resolver owner accepts no arguments. Its foreground daemon uses the fixed
Unbound configuration and separate resource limits. Control commands admit
only the [guard and two-slot operations](../../docs/milestones/M3/stock-startup.md).
The installed gate remains closed for these roles.

The Go process backend now starts only this fixed entry with the derived role.
Its private binding requires P's qualified inherited installation window and
verified entry digest. `publisher_install.go` retains P's raw lease/ancestry FDs
through kernel exit and implements a cooperating update barrier with EX and a
one-use generation/invocation/inode-bound nested cleanup capability. No
production qualification or complete external-owner cleanup issuer exists.
The barrier does not choose a package/release format, run an installer, replace
the stable bootstrap or mint authority from a persisted receipt.

For the portable source test, run the repository Python interpreter with
`native/entry/check.py FRESH_RETAINED_OUTPUT_DIRECTORY`. It links the production
entry **without running it**, then runs `entry-test.c` against the actual engine
with synthetic operations. The actual system limit function is tested with its
get/set syscalls redirected to fixtures. Pledge calls are intercepted in the
engine; no host pledge call or real resource change occurs. No real limit, protected file, credential,
process launch or DNS operation runs. Failure cases cover every resource read/set/reread, including NOFILE and CORE,
reread mismatches, attempted increases, fixed roles/vectors/promises and ordering.
Raw management fd3 avoids post-exec SO_TYPE/FileConn inspection. Finite NOFILE
soft=hard avoids the Go init setter. CORE=0 prevents the credential-bearing core
route from pledge failure; native behavior is still unqualified.
Go tests cover fd3 acceptance/CLOEXEC, fixed child routing, update exclusion,
stale/replayed proof, changed inode, uncertain mutation and close failure.

The [source contract](../../docs/milestones/M2/entry-updater-source-contract.md)
and independently frozen test literals predate implementation. No positive limit
numbers are issued. Shell wait, target C build/runtime, bootstrap/loader lineage,
descriptor semantics, descendant/crash/update cleanup, complete peak within
the [adopted runtime group budgets](../../docs/milestones/M2/publisher-runtime-rebaseline.md)
and all DNS completion/continuity gates remain mandatory. The individual C
entry guard remains134217727 bytes, compatible with the smaller96MiB Go/helper
role ceilings; no live limit or native entry operation is executed.

The target descriptor adapter checks the one `closefrom` result before any lease,
image, limit, pledge or exec stage. At its fixed valid threshold, return0 or the
documented already-empty `-1/EBADF` succeeds; interruption and every other result
refuse without retry or a descriptor scan. Management validates its socket fd3
first and prunes from4; filter management does likewise. F validates its eight
write-only regular run endpoints and prunes from12; other roles prune from3. The
[independent target-API oracle](closefrom-independent.json) predates this
correction. The same entry-engine fixture now redirects descriptor metadata,
socket-option and pruning calls as well as limits. It exercises the actual
system adapter and proves failure stops downstream stages. No host fd3 or real
descriptor pruning is touched. Target execution remains unqualified.
