/* SPDX-License-Identifier: BSD-3-Clause */
/* Typed research bridge only. Binding shapes are not ownership proof. */
#ifndef NOMVIUM_COMMAND_TERMINAL_ADAPTERS_H
#define NOMVIUM_COMMAND_TERMINAL_ADAPTERS_H
#include "command-terminal-engine.h"
struct nv_ct_backend {
 int (*observe)(void *, int, uint32_t, struct nv_ct_info *, int);
 int (*reap)(void *, int, uint32_t *, int *, int);
 int (*signal)(void *, int, int);
};
struct nv_ct_binding {
 struct nv_ct_expected expected;
 int owner, group, session;
 int pid_selector, nohang, exited_option, nowait, kill_signal;
 struct nv_ct_backend backend;
 void *backend_ctx;
 int (*guard)(void *, enum nv_ct_stage, int);
 void *guard_ctx;
};
struct nv_ct_child_shape { int pid, group, session; uint32_t uid; };
static int nv_ct_adapter_guard(void *ctx, enum nv_ct_stage stage, int after) {
 const struct nv_ct_binding *b = ctx;
 return b->guard(b->guard_ctx, stage, after);
}
static int nv_ct_adapter_observe(void *ctx, struct nv_ct_info *out) {
 const struct nv_ct_binding *b = ctx;
 struct nv_ct_info info = {0}; int result, saved;
 memset(out, 0, sizeof(*out));
 result = b->backend.observe(b->backend_ctx, b->pid_selector,
   (uint32_t)b->expected.pid, &info, b->exited_option | b->nohang | b->nowait);
 saved = errno;
 if (result == 0) {
  out->pid = info.pid; out->signo = info.signo;
  /* No-event exposes only PID/signo; failed reads expose no info fields. */
  if (info.pid != 0 || info.signo != 0) {
   out->uid = info.uid; out->code = info.code; out->status = info.status;
  }
 }
 errno = saved; return result;
}
static int nv_ct_adapter_kill(void *ctx) {
 const struct nv_ct_binding *b = ctx;
 return b->backend.signal(b->backend_ctx, -b->group, b->kill_signal);
}
static int nv_ct_adapter_reap(void *ctx, uint32_t *out, int *terminal) {
 const struct nv_ct_binding *b = ctx;
 uint32_t raw = 0; int kind = 0, result, saved;
 *out = 0; *terminal = 0;
 result = b->backend.reap(b->backend_ctx, b->expected.pid, &raw, &kind, b->nohang);
 saved = errno;
 if (result > 0) { *out = raw; *terminal = kind; }
 errno = saved; return result;
}
static int nv_ct_adapter_pid(void *ctx) {
 const struct nv_ct_binding *b = ctx;
 return b->backend.signal(b->backend_ctx, b->expected.pid, 0);
}
static int nv_ct_adapter_group(void *ctx) {
 const struct nv_ct_binding *b = ctx;
 return b->backend.signal(b->backend_ctx, -b->group, 0);
}
static int nv_ct_single_bit(int n) { return n > 0 && ((unsigned)n & ((unsigned)n-1)) == 0; }
/* Snapshot scalar targets, facts and callback table before any trusted callback.
 * No raw backend may target self, PID0, PID1 or an alternative group/session.
 * Real reservation, callback authorization and wall-clock bounds are separate. */
static int
nv_command_terminal_adapters_run(const struct nv_ct_binding *input, struct nv_ct_report *r)
{
 const struct nv_ct_ops ops = {nv_ct_adapter_guard, nv_ct_adapter_observe,
   nv_ct_adapter_kill, nv_ct_adapter_reap, nv_ct_adapter_pid, nv_ct_adapter_group};
 struct nv_ct_binding b;
 int ambient = errno, result = 1;
 if (r == NULL) goto done;
 memset(r, 0, sizeof(*r)); r->fault = NV_CT_INPUT;
 if (input == NULL) goto done;
 b = *input;
 if (b.expected.pid < 2 || b.owner < 2 || b.expected.pid == b.owner ||
     b.group != b.expected.pid || b.session != b.expected.pid || b.pid_selector < 0 ||
     !nv_ct_single_bit(b.nohang) || !nv_ct_single_bit(b.exited_option) || !nv_ct_single_bit(b.nowait) ||
     b.nohang == b.exited_option || b.nohang == b.nowait || b.exited_option == b.nowait ||
     b.kill_signal < 1 || b.kill_signal > 255 || b.kill_signal == b.expected.chld ||
     b.backend.observe == NULL || b.backend.reap == NULL || b.backend.signal == NULL || b.guard == NULL) goto done;
 result = nv_command_terminal_run(&b.expected, &ops, &b, r);
done:
 errno = ambient;
 return result;
}
#endif
