/* SPDX-License-Identifier: BSD-3-Clause */
/* Tests shared mappings with synthetic raw backends; no native calls/headers. */
#include "command-terminal-adapters.h"
static int fixture_adapter_run(const struct nv_ct_expected *, const struct nv_ct_ops *, void *, struct nv_ct_report *);
#define NV_CT_FIXTURE_RUN fixture_adapter_run
#define main terminal_fixture_main
#include "command-terminal-test.c"
#undef main
struct adapter_model {
 const struct nv_ct_ops *ops; void *ctx;
 int pid; struct nv_ct_binding *mutable;
};
static int raw_observe(void *ctx, int selector, uint32_t pid, struct nv_ct_info *info, int options) {
 struct adapter_model *a = ctx;
 if (selector != 73 || pid != (uint32_t)a->pid || options != 49) exit(99);
 return a->ops->observe(a->ctx, info);
}
static int raw_reap(void *ctx, int pid, uint32_t *raw, int *terminal, int options) {
 struct adapter_model *a = ctx;
 if (pid != a->pid || options != 1) exit(99);
 return a->ops->reap(a->ctx, raw, terminal);
}
static int raw_signal(void *ctx, int pid, int signal) {
 struct adapter_model *a = ctx;
 if (pid == -a->pid && signal == 9) return a->ops->kill_group(a->ctx);
 if (pid == a->pid && signal == 0) return a->ops->pid_probe(a->ctx);
 if (pid == -a->pid && signal == 0) return a->ops->group_probe(a->ctx);
 exit(99); return -1;
}
static int adapter_guard(void *ctx, enum nv_ct_stage stage, int after) {
 struct adapter_model *a = ctx;
 /* Changing caller scalars/table after admission must not retarget later calls. */
 if (a->mutable != NULL) {
  a->mutable->expected.pid = 124; a->mutable->group = 124; a->mutable->session = 124;
  a->mutable->kill_signal = 19; a->mutable->backend.signal = NULL;
 }
 return a->ops->guard(a->ctx, stage, after);
}
static struct nv_ct_binding binding(const struct nv_ct_expected *e, struct adapter_model *a) {
 struct nv_ct_binding b;
 memset(&b, 0, sizeof(b)); b.expected = *e;
 b.owner = 234; b.group = b.session = e->pid;
 b.pid_selector = 73; b.nohang = 1; b.exited_option = 16; b.nowait = 32; b.kill_signal = 9;
 b.backend.observe = raw_observe; b.backend.reap = raw_reap; b.backend.signal = raw_signal;
 b.backend_ctx = a; b.guard = adapter_guard; b.guard_ctx = a;
 return b;
}
static int fixture_adapter_run(const struct nv_ct_expected *e, const struct nv_ct_ops *ops, void *ctx, struct nv_ct_report *r) {
 struct adapter_model a; struct nv_ct_binding b; int ambient = errno, result = 1;
 if (r != NULL) { memset(r, 0, sizeof(*r)); r->fault = NV_CT_INPUT; }
 if (e == NULL || ops == NULL || ops->guard == NULL || ops->observe == NULL ||
     ops->kill_group == NULL || ops->reap == NULL || ops->pid_probe == NULL || ops->group_probe == NULL) goto done;
 a.ops = ops; a.ctx = ctx; a.pid = e->pid; a.mutable = NULL; b = binding(e, &a);
 result = nv_command_terminal_adapters_run(&b, r);
done:
 errno = ambient; return result;
}
int main(int argc, char **argv) {
 struct nv_ct_expected e = {123,0,1,2,3,20,3,0};
 struct nv_ct_ops ops = {guard,observe,kill_group,reap,pid_probe,group_probe};
 struct model m = {{123,20,0,1,0},0,123,0,123,123,123,1,-1,3,-1,3,-1,0,{0},0};
 struct adapter_model a = {&ops,&m,123,NULL};
 struct nv_ct_binding b = binding(&e,&a), *bp = &b;
 struct nv_ct_report r; const char *mode; int expected = 1, result;
 if (argc != 2) return 99;
 mode = argv[1];
 if (strncmp(mode,"adapter-",8) != 0) return terminal_fixture_main(argc,argv);
 if (strcmp(mode,"adapter-zero") == 0) b.expected.pid = 0;
 else if (strcmp(mode,"adapter-one") == 0) b.expected.pid = b.group = b.session = 1;
 else if (strcmp(mode,"adapter-negative") == 0) b.expected.pid = -1;
 else if (strcmp(mode,"adapter-int-min") == 0) b.expected.pid = INT_MIN;
 else if (strcmp(mode,"adapter-self") == 0) b.owner = b.expected.pid;
 else if (strcmp(mode,"adapter-owner-zero") == 0) b.owner = 0;
 else if (strcmp(mode,"adapter-owner-one") == 0) b.owner = 1;
 else if (strcmp(mode,"adapter-group") == 0) b.group++;
 else if (strcmp(mode,"adapter-session") == 0) b.session++;
 else if (strcmp(mode,"adapter-group-zero") == 0) b.group = 0;
 else if (strcmp(mode,"adapter-group-negative") == 0) b.group = -1;
 else if (strcmp(mode,"adapter-selector") == 0) b.pid_selector = -1;
 else if (strcmp(mode,"adapter-option-zero") == 0) b.nohang = 0;
 else if (strcmp(mode,"adapter-option-aggregate") == 0) b.exited_option = 3;
 else if (strcmp(mode,"adapter-option-negative") == 0) b.nowait = INT_MIN;
 else if (strcmp(mode,"adapter-option-alias") == 0) b.nowait = b.nohang;
 else if (strcmp(mode,"adapter-signal-zero") == 0) b.kill_signal = 0;
 else if (strcmp(mode,"adapter-signal-wide") == 0) b.kill_signal = 256;
 else if (strcmp(mode,"adapter-signal-alias") == 0) b.kill_signal = b.expected.chld;
 else if (strcmp(mode,"adapter-missing-observe") == 0) b.backend.observe = NULL;
 else if (strcmp(mode,"adapter-missing-reap") == 0) b.backend.reap = NULL;
 else if (strcmp(mode,"adapter-missing-signal") == 0) b.backend.signal = NULL;
 else if (strcmp(mode,"adapter-missing-guard") == 0) b.guard = NULL;
 else if (strcmp(mode,"adapter-null-binding") == 0) bp = NULL;
 else if (strcmp(mode,"adapter-mutation") == 0) { a.mutable = &b; expected = 0; }
 else return 99;
 errno = 67; memset(&r,0xff,sizeof(r));
 result = nv_command_terminal_adapters_run(bp,&r);
 if (result != expected || errno != 67) return 99;
 if (expected == 1) {
  if (r.fault != NV_CT_INPUT || m.events[0] != '\0' || r.guard_count != 0 ||
      r.observe.attempted || r.kill.attempted || r.reap.attempted || r.pid_probe.attempted || r.group_probe.attempted) return 99;
 } else {
  if (r.fault != NV_CT_OK || strcmp(m.events,"0w12k34r56p78g9") != 0 ||
      b.expected.pid != 124 || b.backend.signal != NULL) return 99;
  print_report(123,&r);
 }
 return result;
}
