# Native resolver qualification milestone

Status: Draft for review. No native implementation or qualification has run.
Related: [PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md).

The first implementation milestone answers whether the selected OpenBSD resolver
can supply predictable private DNS while management is absent and changes fail.
Start with a disposable lab and native capability receipts. Do not begin with a
dashboard or live-network deployment.

## Work sequence

1. Review the proposed test profile/budgets and record approved spike scope.
2. Create isolated OpenBSD and client/authority fixtures; verify teardown ownership.
3. Capture exact release/patch/build/modules and test ordinary protocol behavior.
4. Exercise validation, upstream failure, configuration rejection, reload/cache,
   process termination and reboot, measuring query continuity independently.
5. Characterize publication interruption and recovery; compare base authority
   against private zone/update needs before adopting native mechanisms.
6. Record findings, limits and accepted ADRs; draft M2 around observed behavior.

The native harness, privilege transport and exact durable publication model are
not yet selected. The packet defines required evidence rather than invented
product commands, sockets, public routes or service configuration schemas.
