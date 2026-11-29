# Adopted fixed child-role pledge source contract

The maintainer approved source implementation on 2026-10-21. No live pledge,
resource-limit change, native invocation, DNS effect or deployment is authorized.
Both installed Go entrypoints and native entry qualification remain refusing.
Independent literals in `pledge-independent.json` predate this implementation.

| Role | Exec-surviving promises | Required source behavior |
| --- | --- | --- |
| Management | `stdio rpath wpath cpath flock` | Raw inherited fd3; protected checkpoint reads, create/write/rename, fsync and lock |
| Checkzone | `stdio rpath` | Fixed no-IXFR/no-output-option validation vector and read-only zone parsing |
| NSD control | `stdio rpath inet unix` | Fixed completion begin/status, protected config/TLS reads, numeric or UNIX control transport |
| Unbound control | `stdio rpath inet unix` | Fixed flush-zone, protected config/TLS reads, numeric/interface or UNIX control transport |

P has no child-leaf pledge: it owns and launches the fixed children. After actual
qualification, identity/FD narrowing and target inspection, entry lowers DATA,
STACK and finite per-role NOFILE, rereads exact soft/hard values, then calls
`pledge("stdio exec", role_promises)` immediately before the fixed same-PID exec.
Only that initial exec is permitted. Target execpromises omit `proc`, `exec`,
`id`, `error`, descriptor passing and `prot_exec`. Any failure refuses exec;
there is no broader fallback or target self-pledge gap.

Management uses `os.File`-style raw descriptor I/O, not `net.FileConn`, after exec.
The trusted entry performs socket type/admission checks before pledge. Retained
kernel `pledge_sockopt` requires INET/UNIX for SO_TYPE; STDIO is not sufficient.
Future target peer-credential/socket-option checks must stay entry-side or have
their promise needs separately justified. This table does not authorize a new
listener, pathname channel or DNS publication authority.

The retained Go1.27.3 `syscall/rlimit.go` init tries to raise NOFILE when soft is
below hard minus one. Entry must establish finite qualified soft=hard before the
Go loader/runtime starts, lowering only and checking both values afterward.
This avoids that forbidden setter without adding `proc` or `id`. No numeric
production limits or aggregate fit are supplied by this source contract.

Pledge violations can deliver a kernel core containing M's transient secret or
control TLS material. Entry therefore also fixes soft/hard CORE to zero for
every target role before child pledge/exec, with checked initial/set/reread calls.
There is no configurable positive allowance. The independent CORE addendum was
received after the initial pledge C and frozen before CORE implementation; it is
not backdated into the original pledge expectations. Fixtures redirect these
syscalls and perform no actual core or limit experiment. This closes that dump
route, without claiming debugger/swap or other credential-disclosure proof.

Retained OpenBSD `pledge.2`, `kern_pledge.c`, `kern_exec.c` and `kern_fork.c`
establish execpromises inheritance, fork/vfork PROC, exec EXEC, and thread
creation under STDIO. Initial loader executable mappings are allowed before
kbind; later executable mappings remain excluded. Exact installed loader and
crypto-library behavior still require qualification. Controls preserve the
existing numeric/UNIX transport scope; no DNS/getpw lookup promise is added.
No include/IXFR/start/SHM helper branch is admitted by the fixed command vectors.

Threads remain possible and need resource bounds. Source pledge does not prove
installed syscall behavior, a complete native envelope within the
[adopted runtime group budgets](publisher-runtime-rebaseline.md), daemon
settlement, P's own termination or crash-surviving children. P crash and unknown
cleanup continue to block updater authority. Native acceptance remains mandatory.
