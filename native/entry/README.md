# Fixed exec-only entry source

This is the adopted non-setuid bootstrap/entry source for the one-shot publisher.
It forks no supervisor and accepts no arbitrary executable, environment or limit.
The production `main.c` has no installed profile, and the system qualification
callback independently refuses. Linking it does not activate it. Do not install
or execute it as evidence of native qualification.

`entry.c` validates fixed role arguments, calls the private qualification gate,
checks identities, narrows inherited descriptors, takes P's permanent SH lease,
checks the protected target image, applies limits, and execs in the same PID.
`system.c` supplies actual OpenBSD file/lease, digest, identity, DATA/STACK and
exec operations. The qualified closure must additionally bind all loader/library
dependencies, actual parent/child reservation lineage and installed generation;
target hashing alone is insufficient. M enters after P's existing credential
drop; it preserves its private protocol fd3, never P's installation lease.
P/helpers preserve no incoming fd3. P entry creates the lease handoff itself.
Darwin's descriptor adapter refuses; host compilation is not target execution.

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
get/set syscalls redirected to fixtures. No real limit, protected file, credential,
process launch or DNS operation runs. Failure cases cover both resource calls,
reread mismatches, attempted increases, fixed roles/vectors and stage ordering.
Go tests cover fd3 acceptance/CLOEXEC, fixed child routing, update exclusion,
stale/replayed proof, changed inode, uncertain mutation and close failure.

The [source contract](../../docs/milestones/M2/entry-updater-source-contract.md)
and independently frozen test literals predate implementation. No positive limit
numbers are issued. Shell wait, target C build/runtime, bootstrap/loader lineage,
descriptor semantics, descendant/crash/update cleanup, complete peak below
134217727 bytes and all DNS completion/continuity gates remain mandatory.
