# Inert wait and signal ABI producer prerequisite

Tracking [#149](https://github.com/gonz0w/nomvium/issues/149), under
[#55](https://github.com/gonz0w/nomvium/issues/55). This bounded authorized M1
research component follows merged [PR #148](https://github.com/gonz0w/nomvium/pull/148),
canonical `80942d0ee67fe864fb884cef09c4ba99c12359fb`, and the
[constructor packet](../milestones/M1/NATIVE-STOP-CONSTRUCTOR-TDD.md).
LIMIT-02/LIMIT-04–LIMIT-05 / CONTROL-03 / PROBE-08 / M1-01 / M1-09 remain broader.
The [metadata ABI subset](metadata-abi-producer.md) and
[command ownership reader](command-ownership-records.md) stay separately scoped.

Native-only inert source is unwired and has not been compiled or executed on
OpenBSD. Shared formatter/reader checks use synthetic facts. No existing owner,
Wait4, collector, native caller or resolver behavior changes.

## Private compiled-fact contract

Exact private grammar fixed before coding: 84 canonical ASCII LF rows, each `NV_STOP_WAIT_ABI<TAB>1<TAB>KEY<TAB>VALUE<LF>`, exact ordered keys below. Canonical unsigned32 decimal VALUE (0..4294967295); all facts required; line including LF <=128 bytes, complete batch <=8192 bytes, no unknown/reordered/duplicate/missing/extra/partial/blank/CR/NUL/non-ASCII or padded/signed/hex/exponent values. Parsing preserves unsupported facts diagnostically. No live process values, raw struct/padding/pointer, caller-selected keys, public protocol or output repair.

Keys in order: CHAR_BITS, INT_BITS, INT_SIGNED, PID_T_BITS, PID_T_SIGNED, UID_T_BITS, UID_T_SIGNED, ID_T_BITS, ID_T_SIGNED, IDTYPE_T_BITS, IDTYPE_T_SIGNED, SIGINFO_BYTES, INFO_PID_OFFSET, INFO_PID_BYTES, INFO_PID_SIGNED, INFO_SIGNO_OFFSET, INFO_SIGNO_BYTES, INFO_SIGNO_SIGNED, INFO_UID_OFFSET, INFO_UID_BYTES, INFO_UID_SIGNED, INFO_CODE_OFFSET, INFO_CODE_BYTES, INFO_CODE_SIGNED, INFO_STATUS_OFFSET, INFO_STATUS_BYTES, INFO_STATUS_SIGNED, P_PID, CLD_EXITED, CLD_KILLED, CLD_DUMPED, CLD_STOPPED, CLD_TRAPPED, CLD_CONTINUED, SIGSTOP, SIGCONT, SIGKILL, SIGCHLD, WNOHANG, WUNTRACED, WCONTINUED, WEXITED, WNOWAIT, WSTOPPED, WTRAPPED, ESRCH, ECHILD, EINTR, STOP_RAW, STOP_STOPPED, STOP_STOPSIG, STOP_EXITED, STOP_EXITSTATUS, STOP_SIGNALED, STOP_TERMSIG, STOP_CONTINUED, STOP_COREDUMP, EXIT_ZERO_RAW, EXIT_ZERO_STOPPED, EXIT_ZERO_STOPSIG, EXIT_ZERO_EXITED, EXIT_ZERO_EXITSTATUS, EXIT_ZERO_SIGNALED, EXIT_ZERO_TERMSIG, EXIT_ZERO_CONTINUED, EXIT_ZERO_COREDUMP, EXIT_SEVENTEEN_RAW, EXIT_SEVENTEEN_STOPPED, EXIT_SEVENTEEN_STOPSIG, EXIT_SEVENTEEN_EXITED, EXIT_SEVENTEEN_EXITSTATUS, EXIT_SEVENTEEN_SIGNALED, EXIT_SEVENTEEN_TERMSIG, EXIT_SEVENTEEN_CONTINUED, EXIT_SEVENTEEN_COREDUMP, KILL_RAW, KILL_STOPPED, KILL_STOPSIG, KILL_EXITED, KILL_EXITSTATUS, KILL_SIGNALED, KILL_TERMSIG, KILL_CONTINUED, KILL_COREDUMP.

INFO_* layout fields describe si_pid/si_signo/si_uid/si_code/si_status in that semantic order; offsets may follow independent physical order. SIGNED=1 signed, 0 unsigned. Native code obtains sizeof/offsetof and signedness through initialized local types and members assigned -1, never live siginfo. Four samples are local compiler macro evaluations: STOP uses W_STOPCODE(SIGSTOP); EXIT_ZERO W_EXITCODE(0,0); EXIT_SEVENTEEN W_EXITCODE(17,0); KILL W_EXITCODE(0,SIGKILL). RAW preserves uint32 bits of int status; following eight decoded facts invoke WIFSTOPPED/WSTOPSIG/WIFEXITED/WEXITSTATUS/WIFSIGNALED/WTERMSIG/WIFCONTINUED/WCOREDUMP. Predicate/core results normalize to boolean; decoder results retain actual unsigned values even when semantically irrelevant. This samples the installed macros; it neither observes a child nor proves all possible status encodings. No WNOWAIT in Go Wait4 or conversion into native authority.

Supported shape: CHAR8/INT32 signed; pid_t32 signed, uid_t32 unsigned, id_t32 signedness 0 or1 and idtype_t32 signedness0 or1 (compiler-dependent representation is compared, not guessed); SIGINFO_BYTES1..65536; selected five fields4 bytes, signed except UID unsigned, bounded nonoverlapping intervals using wide arithmetic. P_PID0..INT32MAX; six CLD codes distinct positive signed32, four signals distinct1..255; options distinct positive signed32 powers of2 except WSTOPPED equals WUNTRACED; three errno distinct positive signed32. All sample predicates0/1. STOP only stopped with decoded SIGSTOP, exit samples only exited with decoded0/17, KILL only signaled with decoded SIGKILL; none continued/core. RAW and irrelevant decoder values require complete separately trusted expected fact agreement, never hard-coded host/moving-header constants. Immutable retained original is reparsed and all decoded facts compared; separately valid expected facts required. Self-consistent/fabricated expected facts supply no authentication.

Native-only unwired function has no main/CLI/PID/caller/syscall/resource-read/fork/signal/wait. A fixed stdout writer alone emits one full formatted batch and retains immediate actual return/errno; exact full write only success, no retry or repair, ambient errno restored. Compile bounds reject unsupported type/layout/constant conversions before casts. Future native owner must authenticate include/tool/source/artifact/kernel/held-route identities and actual Go stopped/terminal agreement. Resource rlim_t/RLIMIT_NOFILE/sentinels and state/profile meanings remain separate. Portable fixture uses explicitly synthetic types/layout/constants/status results, never foreign stand-ins for native headers.

## Source and trust boundary

[Native source](../../tools/native/stop-wait-abi-native.c) obtains facts from the
actual compile include closure, initialized local typedef/member values and
installed macro evaluations. Compile-time bounds cover type-bit multiplication,
struct/selected member geometry and every constant conversion; int is signed32,
byte8 and signals fit the macro shift. No foreign header, target define, invented
numeric constant or live siginfo/status is used in that source. Signedness of the
id selector types is retained and compared instead of assuming an enum representation.
Selected union-member offsets use the installed siginfo aliases; no raw union,
padding, pointer or timing fields are exported.

[Shared C engine](../../tools/native/stop-wait-abi.h) formats the complete fixed
84-fact vector before its single trusted write callback. Stack buffer8193, batch8192,
line128; no external key/format control. Its typed internal report retains write
attempt, requested bytes, actual ssize_t return and immediate actual errno,
including nonzero ambient errno on successful writes. Success means exact full
write. Invalid facts/writer/result do no write; short/EINTR/zero/over-reported
returns never trigger repair/retry. Ambient caller errno is restored on every path.
The report is internal, not an ownership wire record.

[Pure Go reader](../../tools/unbound-build/wait_abi.go) separates exact syntax
from supported shape and complete independently trusted expected facts. It copies
and retains its original batch; reparse compares every public fact and the original
string to reject coordinated replacement. Missing/unknown facts fail. Supported
self-consistent facts do not authenticate their origin, held route, compiler/include
closure, source/artifact or kernel behavior. No constants feed the lifecycle or
command reader; no supplied batch can authorize signaling, waiting or adoption.

The [OpenBSD 7.9 waitid manual](https://man.openbsd.org/OpenBSD-7.9/waitid.2)
distinguishes a full signed exit value from the narrower wait-status exit decoder.
A no-event return establishes only zero PID/signo; remaining siginfo stays absent
in the separate command receipt. These inert macro samples observe neither case.
Moving [wait header](https://github.com/openbsd/src/blob/master/sys/sys/wait.h),
[siginfo header](https://github.com/openbsd/src/blob/master/sys/sys/siginfo.h) and
[type header](https://github.com/openbsd/src/blob/master/sys/sys/types.h) informed
source review; they are not pinned installed-input or native kernel receipts.

## Portable checks and remaining qualification

[Exact shared C fixture](../../tools/native/stop-wait-abi-test.c) supplies synthetic
constants/layout/raw and decoded samples, intentionally unlike a host/native ABI.
[Producer checks](../../tools/unbound-build/wait_abi_producer_test.go) use bounded
owned real host compiler/children, actual exits, capped separate outputs and
independent PID/group absence. The host fixture does not compile native source
through fake headers or execute wait/signal/resource observations. Foreign-source
rejection must leave no object; its native-host skip is explicit.
[Reader tests](../../tools/unbound-build/wait_abi_test.go) retain unsupported/max
facts diagnostically and exercise all-key framing/numbers, geometry/type/constant/
status failures, independent layout/enum/raw facts, every expected fact, original
replacement, concurrency and bounded fuzz. No actual status encoding is inferred
from host constants; irrelevant macro decoders remain complete compared facts.

Next resource ABI/sentinels and state/profile meanings remain separate. Bounded
independent command/completion/bootstrap ownership and authenticated installed
include/tool/source/artifact/kernel agreement, actual Go raw stop/terminal matches
and metadata read qualification precede constructor wiring. Native process/FD/
trace/eight-arm, historical EOF/SERVFAIL, security/recovery/load/soak/backend and
personal-use acceptance stay open. Product staticcheck/govulncheck/browser/native
performance gates are not supplied. No dependency, Actions, base/resolver patch,
installed service, deployment or live-system change; removal needs no migration.
