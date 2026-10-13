/* SPDX-License-Identifier: BSD-3-Clause */
/* Unwired source, no main/CLI. Native ownership/input/guard admission pending. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error This command terminal source requires authenticated native OpenBSD amd64 inputs
#endif
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include "command-terminal-adapters.h"
typedef char nv_ct_native_pid[sizeof(pid_t)*CHAR_BIT == 32 && (pid_t)-1 < 0 ? 1 : -1];
typedef char nv_ct_native_uid[sizeof(uid_t)*CHAR_BIT == 32 && (uid_t)-1 > 0 ? 1 : -1];
typedef char nv_ct_native_id[sizeof(id_t)*CHAR_BIT == 32 && sizeof(idtype_t)*CHAR_BIT == 32 ? 1 : -1];
#define NV_CT_NATIVE_FIELD(member) typedef char nv_ct_native_##member[sizeof(((siginfo_t *)0)->member)*CHAR_BIT == 32 ? 1 : -1]
NV_CT_NATIVE_FIELD(si_pid); NV_CT_NATIVE_FIELD(si_signo); NV_CT_NATIVE_FIELD(si_uid);
NV_CT_NATIVE_FIELD(si_code); NV_CT_NATIVE_FIELD(si_status);
#undef NV_CT_NATIVE_FIELD
static int
nv_ct_native_observe(void *ctx, int selector, uint32_t pid, struct nv_ct_info *out, int options)
{
 siginfo_t info; int result, saved;
 (void)ctx; memset(&info, 0, sizeof(info));
 result = waitid((idtype_t)selector, (id_t)pid, &info, options);
 saved = errno;
 if (result == 0) {
  out->pid = info.si_pid; out->signo = info.si_signo;
  if (info.si_pid != 0 || info.si_signo != 0) {
   out->uid = info.si_uid; out->code = info.si_code; out->status = info.si_status;
  }
 }
 errno = saved; return result;
}
static int
nv_ct_native_reap(void *ctx, int pid, uint32_t *raw, int *terminal, int options)
{
 int status = 0, saved; pid_t result;
 (void)ctx;
 result = waitpid((pid_t)pid, &status, options); saved = errno;
 if (result > 0) {
  *raw = (uint32_t)(unsigned int)status;
  *terminal = (WIFEXITED(status) || WIFSIGNALED(status)) ? 1 : 0;
 }
 errno = saved; return (int)result;
}
static int nv_ct_native_signal(void *ctx, int pid, int signal) {
 (void)ctx; return kill((pid_t)pid, signal);
}
/* The future fixed supervisor must supply authenticated/reserved child facts and
 * independently qualified guards. This function cannot establish lineage, output
 * routes, reservation or deadlines. No caller or operator interface is connected. */
int
nv_command_terminal_native(const struct nv_ct_child_shape *child,
 int (*guard)(void *, enum nv_ct_stage, int), void *guard_ctx, struct nv_ct_report *out)
{
 struct nv_ct_binding b; siginfo_t widths;
 int ambient = errno, result = 1;
 if (out == NULL) goto done;
 memset(out, 0, sizeof(*out)); out->fault = NV_CT_INPUT;
 if (child == NULL || guard == NULL) goto done;
 /* Native field signedness is checked before any operation or owner read. */
 memset(&widths, 0, sizeof(widths));
 widths.si_pid = -1; widths.si_signo = -1; widths.si_uid = -1;
 widths.si_code = -1; widths.si_status = -1;
 if (widths.si_pid >= 0 || widths.si_signo >= 0 || widths.si_uid <= 0 ||
     widths.si_code >= 0 || widths.si_status >= 0) goto done;
 memset(&b, 0, sizeof(b));
 b.expected.pid = child->pid; b.expected.uid = child->uid;
 b.expected.exited = CLD_EXITED; b.expected.killed = CLD_KILLED;
 b.expected.dumped = CLD_DUMPED; b.expected.chld = SIGCHLD; b.expected.esrch = ESRCH;
 b.expected.exit_zero = (uint32_t)(unsigned int)W_EXITCODE(0, 0);
 b.group = child->group; b.session = child->session; b.owner = getpid();
 b.pid_selector = P_PID; b.nohang = WNOHANG; b.exited_option = WEXITED;
 b.nowait = WNOWAIT; b.kill_signal = SIGKILL;
 b.backend.observe = nv_ct_native_observe; b.backend.reap = nv_ct_native_reap;
 b.backend.signal = nv_ct_native_signal; b.guard = guard; b.guard_ctx = guard_ctx;
 result = nv_command_terminal_adapters_run(&b, out);
done:
 errno = ambient; return result;
}
