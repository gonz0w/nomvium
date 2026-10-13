/* SPDX-License-Identifier: BSD-3-Clause */
/* All inner syscall/guard observations are synthetic; no inner child exists. */
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include "command-terminal-engine.h"
/* Fixture-only execution seam; default still executes the original engine. */
#ifndef NV_CT_FIXTURE_RUN
#define NV_CT_FIXTURE_RUN nv_command_terminal_run
#endif
struct model {
 struct nv_ct_info info;
 int observe, observe_errno, kill, kill_errno, reap, reap_errno;
 int terminal, pid, pid_errno, group, group_errno, fail_guard;
 uint32_t raw;
 char events[32]; size_t length;
};
static void event(struct model *m, char c) {
 if (m->length >= sizeof(m->events)-1) exit(99);
 m->events[m->length++] = c; m->events[m->length] = '\0';
}
static int guard(void *ctx, enum nv_ct_stage s, int after) {
 struct model *m = ctx; int n = (int)s * 2 + after;
 event(m, (char)('0' + n)); errno = n == m->fail_guard ? 4 : 123;
 return n == m->fail_guard ? -1 : 0;
}
static int observe(void *ctx, struct nv_ct_info *info) {
 struct model *m = ctx; event(m, 'w'); *info = m->info;
 errno = m->observe_errno; return m->observe;
}
static int kill_group(void *ctx) {
 struct model *m = ctx; event(m, 'k'); errno = m->kill_errno; return m->kill;
}
static int reap(void *ctx, uint32_t *raw, int *terminal) {
 struct model *m = ctx; event(m, 'r'); *raw = m->raw; *terminal = m->terminal;
 errno = m->reap_errno; return m->reap;
}
static int pid_probe(void *ctx) {
 struct model *m = ctx; event(m, 'p'); errno = m->pid_errno; return m->pid;
}
static int group_probe(void *ctx) {
 struct model *m = ctx; event(m, 'g'); errno = m->group_errno; return m->group;
}
static void print_call(const struct nv_ct_call *c) {
 if (!c->attempted) printf("\t-\t-");
 else printf("\t%d\t%d", c->result, c->result < 0 ? c->actual_errno : 0);
}
/* Fixture serialization only, using the already reviewed command receipt.
 * It is not a native helper producer, and never repairs unsupported returns. */
static void print_report(int pid, const struct nv_ct_report *r) {
 if (!r->observe.attempted) return;
 printf("NV_STOP_OWNER\t1\t%d", pid); print_call(&r->observe);
 if (r->observe.result != 0) printf("\t-\t-\t-\t-\t-");
 else if (!r->info_present) printf("\t%d\t%d\t-\t-\t-", r->info.pid, r->info.signo);
 else printf("\t%d\t%d\t%" PRIu32 "\t%d\t%d", r->info.pid, r->info.signo,
   r->info.uid, r->info.code, r->info.status);
 print_call(&r->kill); print_call(&r->reap);
 if (r->raw_present) printf("\t%" PRIu32, r->raw); else printf("\t-");
 print_call(&r->pid_probe); print_call(&r->group_probe); printf("\n");
}
int main(int argc, char **argv) {
 struct nv_ct_expected e = {123, 0, 1, 2, 3, 20, 3, 0};
 struct nv_ct_ops ops = {guard, observe, kill_group, reap, pid_probe, group_probe};
 struct model m = {{123,20,0,1,0},0,123,0,123,123,123,1,-1,3,-1,3,-1,0,{0},0};
 struct { uint64_t left; struct nv_ct_report r; uint64_t right; } storage;
 struct nv_ct_report *r = &storage.r;
 const struct nv_ct_expected *ep = &e; const struct nv_ct_ops *op = &ops;
 const char *path = "0w12k34r56p78g9", *mode;
 enum nv_ct_fault fault = NV_CT_OK;
 int result, expected = 0, i;
 if (argc != 2) return 99;
 mode = argv[1];
 if (strcmp(mode,"normal") == 0) { }
 else if (strcmp(mode,"uid-max") == 0) { e.uid = m.info.uid = UINT32_MAX; }
 else if (strcmp(mode,"pid-max") == 0) { e.pid = m.info.pid = m.reap = INT_MAX; }
 else if (strncmp(mode,"guard-",6) == 0 && strlen(mode) == 7 && mode[6] >= '0' && mode[6] <= '9') {
  static const char *const paths[10] = {"0","0w1","0w12","0w12k3","0w12k34","0w12k34r5","0w12k34r56","0w12k34r56p7","0w12k34r56p78","0w12k34r56p78g9"};
  m.fail_guard = mode[6]-'0'; path = paths[m.fail_guard]; fault = NV_CT_GUARD;
 } else if (strcmp(mode,"observe-echild") == 0 || strcmp(mode,"observe-eintr") == 0 || strcmp(mode,"observe-invalid") == 0) {
  m.observe = strcmp(mode,"observe-invalid") == 0 ? -2 : -1;
  m.observe_errno = strcmp(mode,"observe-eintr") == 0 ? 4 : 10;
  path = "0w"; fault = NV_CT_WAITID;
 } else if (strcmp(mode,"pending") == 0) { m.info.pid = m.info.signo = 0; m.info.uid = UINT32_MAX; m.info.status = INT_MIN; path = "0w1"; fault = NV_CT_PENDING; }
 else if (strcmp(mode,"foreign") == 0) { m.info.pid++; path = "0w"; fault = NV_CT_WITNESS; }
 else if (strcmp(mode,"uid-drift") == 0) { m.info.uid++; path = "0w"; fault = NV_CT_WITNESS; }
 else if (strcmp(mode,"signo-drift") == 0) { m.info.signo++; path = "0w"; fault = NV_CT_WITNESS; }
 else if (strcmp(mode,"pid-only") == 0) { m.info.signo = 0; path = "0w"; fault = NV_CT_WITNESS; }
 else if (strcmp(mode,"signo-only") == 0) { m.info.pid = 0; path = "0w"; fault = NV_CT_WITNESS; }
 else if (strcmp(mode,"stopped") == 0 || strcmp(mode,"continued") == 0 || strcmp(mode,"negative-code") == 0) {
  m.info.code = strcmp(mode,"stopped") == 0 ? 5 : strcmp(mode,"continued") == 0 ? 6 : -1;
  path = "0w"; fault = NV_CT_WITNESS;
 } else if (strcmp(mode,"invalid-signal") == 0) { m.info.code = 2; m.info.status = 0; path = "0w"; fault = NV_CT_WITNESS; }
 else if (strcmp(mode,"exit17") == 0) { m.info.status = 17; m.raw = 4352; fault = NV_CT_COMMAND_FAILED; }
 else if (strcmp(mode,"exit256") == 0) { m.info.status = 256; fault = NV_CT_COMMAND_FAILED; }
 else if (strcmp(mode,"exit-min") == 0) { m.info.status = INT_MIN; m.raw = UINT32_MAX; fault = NV_CT_COMMAND_FAILED; }
 else if (strcmp(mode,"exit-max") == 0) { m.info.status = INT_MAX; m.raw = UINT32_MAX; fault = NV_CT_COMMAND_FAILED; }
 else if (strcmp(mode,"signal") == 0) { m.info.code = 2; m.info.status = 9; m.raw = 9; fault = NV_CT_COMMAND_FAILED; }
 else if (strcmp(mode,"core") == 0) { m.info.code = 3; m.info.status = 11; m.raw = 139; fault = NV_CT_COMMAND_FAILED; }
 else if (strcmp(mode,"raw-disagree") == 0) { m.raw = UINT32_MAX; fault = NV_CT_COMMAND_FAILED; }
 else if (strcmp(mode,"kill-eperm") == 0 || strcmp(mode,"kill-esrch") == 0) { m.kill = -1; m.kill_errno = strcmp(mode,"kill-eperm") == 0 ? 1 : 3; path = "0w12k"; fault = NV_CT_KILL_FAILED; }
 else if (strcmp(mode,"reap-echild") == 0 || strcmp(mode,"reap-eintr") == 0 || strcmp(mode,"reap-pending") == 0 || strcmp(mode,"reap-foreign") == 0 || strcmp(mode,"reap-not-terminal") == 0 || strcmp(mode,"reap-invalid-terminal") == 0) {
  m.reap = strcmp(mode,"reap-pending") == 0 ? 0 : strcmp(mode,"reap-foreign") == 0 ? 124 : strcmp(mode,"reap-echild") == 0 || strcmp(mode,"reap-eintr") == 0 ? -1 : 123;
  m.reap_errno = strcmp(mode,"reap-eintr") == 0 ? 4 : 10;
  m.terminal = strcmp(mode,"reap-invalid-terminal") == 0 ? 2 : 0;
  m.raw = UINT32_MAX; path = "0w12k34r"; fault = NV_CT_REAP_FAILED;
 } else if (strcmp(mode,"pid-present") == 0 || strcmp(mode,"pid-eperm") == 0) { m.pid = strcmp(mode,"pid-present") == 0 ? 0 : -1; m.pid_errno = 1; path = "0w12k34r56p"; fault = NV_CT_PID_FAILED; }
 else if (strcmp(mode,"group-present") == 0 || strcmp(mode,"group-eperm") == 0) { m.group = strcmp(mode,"group-present") == 0 ? 0 : -1; m.group_errno = 1; path = "0w12k34r56p78g"; fault = NV_CT_GROUP_FAILED; }
 else if (strcmp(mode,"reuse-failure") == 0) { /* Checked below after a first success. */ }
 else {
  path = ""; fault = NV_CT_INPUT;
  if (strcmp(mode,"null-result") == 0) r = NULL;
  else if (strcmp(mode,"null-facts") == 0) ep = NULL;
  else if (strcmp(mode,"null-ops") == 0) op = NULL;
  else if (strcmp(mode,"missing-guard") == 0) ops.guard = NULL;
  else if (strcmp(mode,"missing-observe") == 0) ops.observe = NULL;
  else if (strcmp(mode,"missing-kill") == 0) ops.kill_group = NULL;
  else if (strcmp(mode,"missing-reap") == 0) ops.reap = NULL;
  else if (strcmp(mode,"missing-pid") == 0) ops.pid_probe = NULL;
  else if (strcmp(mode,"missing-group") == 0) ops.group_probe = NULL;
  else if (strcmp(mode,"zero-pid") == 0) e.pid = 0;
  else if (strcmp(mode,"negative-pid") == 0) e.pid = -1;
  else if (strcmp(mode,"aliased-codes") == 0) e.dumped = e.killed;
  else if (strcmp(mode,"zero-code") == 0) e.exited = 0;
  else if (strcmp(mode,"zero-signo") == 0) e.chld = 0;
  else if (strcmp(mode,"wide-signo") == 0) e.chld = 256;
  else if (strcmp(mode,"zero-esrch") == 0) e.esrch = 0;
  else if (strcmp(mode,"nonzero-raw") == 0) e.exit_zero = UINT32_MAX;
  else return 99;
 }
 storage.left = UINT64_C(0x1122334455667788); storage.right = storage.left;
 memset(&storage.r, 0xff, sizeof(storage.r));
 errno = 67;
 result = NV_CT_FIXTURE_RUN(ep, op, &m, r);
 if (strcmp(mode,"reuse-failure") == 0) {
  if (result != 0 || strcmp(m.events,path) != 0 || errno != 67) return 99;
  m.length = 0; m.events[0] = '\0'; m.observe = -1; m.observe_errno = 10;
  result = NV_CT_FIXTURE_RUN(ep, op, &m, r); path = "0w"; fault = NV_CT_WAITID;
 }
 expected = fault == NV_CT_OK ? 0 : 1;
 if (result != expected || strcmp(m.events,path) != 0 || errno != 67 ||
     storage.left != UINT64_C(0x1122334455667788) || storage.right != storage.left) return 99;
 if (r != NULL) {
  if (r->fault != fault || r->guard_count > 10 || r->observe.attempted != (strchr(path,'w') != NULL) ||
      r->kill.attempted != (strchr(path,'k') != NULL) || r->reap.attempted != (strchr(path,'r') != NULL) ||
      r->pid_probe.attempted != (strchr(path,'p') != NULL) || r->group_probe.attempted != (strchr(path,'g') != NULL)) return 99;
  for (i = 0; i < (int)r->guard_count; ++i) {
   if ((int)r->guards[i].stage * 2 + r->guards[i].after != i || r->guards[i].result != (i == m.fail_guard ? -1 : 0) || r->guards[i].actual_errno != (i == m.fail_guard ? 4 : 123)) return 99;
  }
  if (r->observe.attempted && r->observe.actual_errno != m.observe_errno) return 99;
  if (r->kill.attempted && r->kill.actual_errno != m.kill_errno) return 99;
  if (r->reap.attempted && r->reap.actual_errno != m.reap_errno) return 99;
  if (r->pid_probe.attempted && r->pid_probe.actual_errno != m.pid_errno) return 99;
  if (r->group_probe.attempted && r->group_probe.actual_errno != m.group_errno) return 99;
  print_report(e.pid, r);
 }
 return result;
}
