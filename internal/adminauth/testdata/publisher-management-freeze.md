# Private installed management composition: independent expectations

Frozen 2026-10-22 before this composition's Go implementation, from the
independent review at clean `288e5c98`. This is supplied content, not a claim that
the reviewer ran checks or qualified native behavior.

M's fd3 is the protocol socket, not P's installation lease. Qualification must
bind this invocation's actual borrowed stdin, fixed fd3, installed entry/image,
parent lifetime and resource profile before effects. A parsed Hello, UID, PID,
policy tuple or descriptor number cannot create that qualification. No positive
issuer exists. Parent ownership of physical timeout/reaping is unchanged.

| ID | Independent required outcome |
| --- | --- |
| M01 | Missing/refused qualification, nil input, wrong role/target/FD identity: no bootstrap, secret/channel I/O or owner writes. Unidentified fd3 is never closed. |
| M02 | Partial descriptor/Busy read, inconsistent pairing or uncertain reader Close: fixed failure, no secret/owner start, no retry, uncertainty retained. |
| M03 | Clean/Observed/Recovery, wrong epoch/incarnation/policy/profile/M UID/GID, or changed protected pairing: refuse; Hello cannot repair it. |
| M04 | Malformed/mismatched Hello: zero secret/candidate reads and owner starts. |
| M05 | Bad/short secret: one NoApply, zero candidate reads and owner starts/writes. |
| M06 | Malformed candidate after authentication: one NoApply, logout/retire once, no owner mutation. |
| M07 | Success uses the same Bootstrap Manager and Busy-bound owner, retaining existing Pending/auth-handoff/Observed/Ready behavior. |
| M08 | Channel read/write/EOF/Close failure: no retry/reconnect or manufactured success; no secret/error-text output. |
| M09 | Caller stdin remains borrowed (Close count0); admitted raw channel has Close count at most1. Close error retains uncertainty; no numeric-FD retry. |
| M10 | Partial startup preserves its first failure and independent cleanup uncertainty. Existing owner/root cleanup closes each input once; unknown Close poisons the lifetime. |
| M11 | Failed, finished or uncertain composition cannot run/prepare again or create a fresh Manager/owner/reset charges. |
| M12 | Public P/M entrypoints remain unconditional pre-effect refusal. Tests never replace actual host fd3 or perform native operations. |

Tests may use newly created retained synthetic files and the real existing
Manager, protected stores and paired stream. Every fd3 syscall, process, command,
settlement and DNS boundary is intercepted. Every controlled pipe/goroutine must
be unconditionally released and joined. No live secret, socket/listener, child
process, signal, credential/limit/pledge operation or actual publication runs.
