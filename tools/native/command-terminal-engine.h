/* SPDX-License-Identifier: BSD-3-Clause */
/* Research step only. Bound callbacks are trusted code, not ownership proof. */
#ifndef NOMVIUM_COMMAND_TERMINAL_ENGINE_H
#define NOMVIUM_COMMAND_TERMINAL_ENGINE_H
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
typedef char nv_ct_int_width[CHAR_BIT == 8 && sizeof(int) * CHAR_BIT == 32 ? 1 : -1];
enum nv_ct_stage { NV_CT_OBSERVE, NV_CT_KILL, NV_CT_REAP, NV_CT_PID, NV_CT_GROUP };
enum nv_ct_fault {
 NV_CT_OK, NV_CT_INPUT, NV_CT_GUARD, NV_CT_WAITID, NV_CT_PENDING,
 NV_CT_WITNESS, NV_CT_KILL_FAILED, NV_CT_REAP_FAILED,
 NV_CT_PID_FAILED, NV_CT_GROUP_FAILED, NV_CT_COMMAND_FAILED
};
struct nv_ct_info { int pid, signo; uint32_t uid; int code, status; };
struct nv_ct_expected { int pid; uint32_t uid; int exited, killed, dumped, chld, esrch; uint32_t exit_zero; };
struct nv_ct_call { int attempted, result, actual_errno; };
struct nv_ct_guard_record { enum nv_ct_stage stage; int after, result, actual_errno; };
struct nv_ct_report {
 enum nv_ct_fault fault;
 struct nv_ct_call observe, kill, reap, pid_probe, group_probe;
 struct nv_ct_info info;
 int info_present, raw_present, terminal;
 uint32_t raw;
 unsigned guard_count;
 struct nv_ct_guard_record guards[10];
};
/* No operation accepts a target/signal argument. A separately qualified owner
 * binds the same reserved child/session/group to the trusted context. The guard
 * owns namespace/authority/deadline checks; this engine implements none of them. */
struct nv_ct_ops {
 int (*guard)(void *, enum nv_ct_stage, int);
 int (*observe)(void *, struct nv_ct_info *);
 int (*kill_group)(void *);
 int (*reap)(void *, uint32_t *, int *);
 int (*pid_probe)(void *);
 int (*group_probe)(void *);
};
static int
nv_ct_guard(const struct nv_ct_ops *ops, void *ctx, struct nv_ct_report *r,
 enum nv_ct_stage stage, int after)
{
 struct nv_ct_guard_record *g = &r->guards[r->guard_count++];
 g->stage = stage; g->after = after;
 g->result = ops->guard(ctx, stage, after); g->actual_errno = errno;
 if (g->result != 0) { r->fault = NV_CT_GUARD; return 1; }
 return 0;
}
/* At most one observation and four cleanup operations, each behind guards.
 * Pending/lost/foreign observations never authorize a mutation or adoption.
 * This is not a poller, deadline owner, native adapter, launcher or constructor. */
static int
nv_command_terminal_run(const struct nv_ct_expected *e, const struct nv_ct_ops *ops,
 void *ctx, struct nv_ct_report *r)
{
 int ambient = errno, success = 0;
 if (r == NULL) goto done;
 memset(r, 0, sizeof(*r)); r->fault = NV_CT_INPUT;
 if (e == NULL || ops == NULL || e->pid < 1 || e->exited < 1 || e->killed < 1 ||
     e->dumped < 1 || e->exited == e->killed || e->exited == e->dumped ||
     e->killed == e->dumped || e->chld < 1 || e->chld > 255 || e->esrch < 1 ||
     e->exit_zero != 0 || ops->guard == NULL || ops->observe == NULL ||
     ops->kill_group == NULL || ops->reap == NULL || ops->pid_probe == NULL ||
     ops->group_probe == NULL) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_OBSERVE, 0)) goto done;
 r->observe.attempted = 1;
 r->observe.result = ops->observe(ctx, &r->info);
 r->observe.actual_errno = errno;
 r->fault = NV_CT_WAITID;
 if (r->observe.result != 0) goto done;
 r->fault = NV_CT_WITNESS;
 if (r->info.pid == 0 && r->info.signo == 0) {
  r->fault = NV_CT_PENDING;
  (void)nv_ct_guard(ops, ctx, r, NV_CT_OBSERVE, 1);
  goto done;
 }
 r->info_present = r->info.pid > 0 && r->info.signo > 0;
 if (r->info.pid != e->pid || r->info.signo != e->chld || r->info.uid != e->uid ||
     (r->info.code != e->exited && r->info.code != e->killed && r->info.code != e->dumped) ||
     (r->info.code != e->exited && (r->info.status < 1 || r->info.status > 255))) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_OBSERVE, 1)) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_KILL, 0)) goto done;
 r->kill.attempted = 1; r->kill.result = ops->kill_group(ctx); r->kill.actual_errno = errno;
 r->fault = NV_CT_KILL_FAILED;
 if (r->kill.result != 0) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_KILL, 1)) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_REAP, 0)) goto done;
 r->reap.attempted = 1;
 r->reap.result = ops->reap(ctx, &r->raw, &r->terminal); r->reap.actual_errno = errno;
 r->raw_present = r->reap.result > 0;
 r->fault = NV_CT_REAP_FAILED;
 if (r->reap.result != e->pid || r->terminal != 1) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_REAP, 1)) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_PID, 0)) goto done;
 r->pid_probe.attempted = 1;
 r->pid_probe.result = ops->pid_probe(ctx); r->pid_probe.actual_errno = errno;
 r->fault = NV_CT_PID_FAILED;
 if (r->pid_probe.result != -1 || r->pid_probe.actual_errno != e->esrch) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_PID, 1)) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_GROUP, 0)) goto done;
 r->group_probe.attempted = 1;
 r->group_probe.result = ops->group_probe(ctx); r->group_probe.actual_errno = errno;
 r->fault = NV_CT_GROUP_FAILED;
 if (r->group_probe.result != -1 || r->group_probe.actual_errno != e->esrch) goto done;
 if (nv_ct_guard(ops, ctx, r, NV_CT_GROUP, 1)) goto done;
 r->fault = NV_CT_COMMAND_FAILED;
 if (r->info.code != e->exited || r->info.status != 0 || r->raw != e->exit_zero) goto done;
 r->fault = NV_CT_OK; success = 1;
done:
 errno = ambient;
 return success ? 0 : 1;
}
#endif
