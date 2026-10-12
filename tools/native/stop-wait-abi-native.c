/* SPDX-License-Identifier: BSD-3-Clause */
/* Unwired inert research source; installed inputs/owner/native ABI unqualified. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error This wait ABI source requires authenticated native OpenBSD amd64 inputs
#endif
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include "stop-wait-abi.h"

typedef char nv_wait_abi_int[CHAR_BIT == 8 && sizeof(int) * CHAR_BIT == 32 ? 1 : -1];
typedef char nv_wait_abi_types[sizeof(pid_t) <= UINT32_MAX / CHAR_BIT &&
    sizeof(uid_t) <= UINT32_MAX / CHAR_BIT && sizeof(id_t) <= UINT32_MAX / CHAR_BIT &&
    sizeof(idtype_t) <= UINT32_MAX / CHAR_BIT ? 1 : -1];
typedef char nv_wait_abi_layout[sizeof(siginfo_t) > 0 && sizeof(siginfo_t) <= 65536 ? 1 : -1];
typedef char nv_wait_abi_bound_P_PID[P_PID >= 0 && P_PID <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_CLD_EXITED[CLD_EXITED > 0 && CLD_EXITED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_CLD_KILLED[CLD_KILLED > 0 && CLD_KILLED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_CLD_DUMPED[CLD_DUMPED > 0 && CLD_DUMPED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_CLD_STOPPED[CLD_STOPPED > 0 && CLD_STOPPED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_CLD_TRAPPED[CLD_TRAPPED > 0 && CLD_TRAPPED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_CLD_CONTINUED[CLD_CONTINUED > 0 && CLD_CONTINUED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_SIGSTOP[SIGSTOP > 0 && SIGSTOP <= 255 ? 1 : -1];
typedef char nv_wait_abi_bound_SIGCONT[SIGCONT > 0 && SIGCONT <= 255 ? 1 : -1];
typedef char nv_wait_abi_bound_SIGKILL[SIGKILL > 0 && SIGKILL <= 255 ? 1 : -1];
typedef char nv_wait_abi_bound_SIGCHLD[SIGCHLD > 0 && SIGCHLD <= 255 ? 1 : -1];
typedef char nv_wait_abi_bound_WNOHANG[WNOHANG > 0 && WNOHANG <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_WUNTRACED[WUNTRACED > 0 && WUNTRACED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_WCONTINUED[WCONTINUED > 0 && WCONTINUED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_WEXITED[WEXITED > 0 && WEXITED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_WNOWAIT[WNOWAIT > 0 && WNOWAIT <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_WSTOPPED[WSTOPPED > 0 && WSTOPPED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_WTRAPPED[WTRAPPED > 0 && WTRAPPED <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_ESRCH[ESRCH > 0 && ESRCH <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_ECHILD[ECHILD > 0 && ECHILD <= INT32_MAX ? 1 : -1];
typedef char nv_wait_abi_bound_EINTR[EINTR > 0 && EINTR <= INT32_MAX ? 1 : -1];

static ssize_t
nv_wait_abi_native_write(void *arg, const char *record, size_t length)
{
    (void)arg;
    return write(STDOUT_FILENO, record, length);
}
/* Only local typedef/member/macro evaluations and one fixed stdout write.
 * No main, PID input, wait, signal, fork or process/resource observation.
 * Future owner must authenticate installed include/tool/source/artifact/kernel
 * and held-route identities, plus actual Go raw stopped/terminal agreement. */
int
nv_stop_wait_abi_native(struct nv_wait_abi_result *out)
{
    siginfo_t info;
    int integer = -1;
    pid_t pid = (pid_t)-1;
    uid_t uid = (uid_t)-1;
    id_t id = (id_t)-1;
    idtype_t idtype = (idtype_t)-1;
    uint32_t facts[NV_WAIT_ABI_FACTS] = {0};
    memset(&info, 0, sizeof(info));
    facts[NV_WAIT_ABI_CHAR_BITS] = CHAR_BIT;
    facts[NV_WAIT_ABI_INT_BITS] = sizeof(integer) * CHAR_BIT;
    facts[NV_WAIT_ABI_INT_SIGNED] = integer > 0 ? 0 : 1;
    facts[NV_WAIT_ABI_PID_T_BITS] = sizeof(pid) * CHAR_BIT;
    facts[NV_WAIT_ABI_PID_T_SIGNED] = pid > 0 ? 0 : 1;
    facts[NV_WAIT_ABI_UID_T_BITS] = sizeof(uid) * CHAR_BIT;
    facts[NV_WAIT_ABI_UID_T_SIGNED] = uid > 0 ? 0 : 1;
    facts[NV_WAIT_ABI_ID_T_BITS] = sizeof(id) * CHAR_BIT;
    facts[NV_WAIT_ABI_ID_T_SIGNED] = id > 0 ? 0 : 1;
    facts[NV_WAIT_ABI_IDTYPE_T_BITS] = sizeof(idtype) * CHAR_BIT;
    facts[NV_WAIT_ABI_IDTYPE_T_SIGNED] = idtype > 0 ? 0 : 1;
    facts[NV_WAIT_ABI_SIGINFO_BYTES] = (uint32_t)sizeof(info);
#define NV_WAIT_FIELD(key, member) do { \
    info.member = -1; \
    facts[NV_WAIT_ABI_##key##_OFFSET] = (uint32_t)offsetof(siginfo_t, member); \
    facts[NV_WAIT_ABI_##key##_BYTES] = (uint32_t)sizeof(info.member); \
    facts[NV_WAIT_ABI_##key##_SIGNED] = info.member > 0 ? 0 : 1; \
} while (0)
    NV_WAIT_FIELD(INFO_PID, si_pid);
    NV_WAIT_FIELD(INFO_SIGNO, si_signo);
    NV_WAIT_FIELD(INFO_UID, si_uid);
    NV_WAIT_FIELD(INFO_CODE, si_code);
    NV_WAIT_FIELD(INFO_STATUS, si_status);
#undef NV_WAIT_FIELD
    facts[NV_WAIT_ABI_P_PID] = (uint32_t)P_PID;
    facts[NV_WAIT_ABI_CLD_EXITED] = (uint32_t)CLD_EXITED;
    facts[NV_WAIT_ABI_CLD_KILLED] = (uint32_t)CLD_KILLED;
    facts[NV_WAIT_ABI_CLD_DUMPED] = (uint32_t)CLD_DUMPED;
    facts[NV_WAIT_ABI_CLD_STOPPED] = (uint32_t)CLD_STOPPED;
    facts[NV_WAIT_ABI_CLD_TRAPPED] = (uint32_t)CLD_TRAPPED;
    facts[NV_WAIT_ABI_CLD_CONTINUED] = (uint32_t)CLD_CONTINUED;
    facts[NV_WAIT_ABI_SIGSTOP] = (uint32_t)SIGSTOP;
    facts[NV_WAIT_ABI_SIGCONT] = (uint32_t)SIGCONT;
    facts[NV_WAIT_ABI_SIGKILL] = (uint32_t)SIGKILL;
    facts[NV_WAIT_ABI_SIGCHLD] = (uint32_t)SIGCHLD;
    facts[NV_WAIT_ABI_WNOHANG] = (uint32_t)WNOHANG;
    facts[NV_WAIT_ABI_WUNTRACED] = (uint32_t)WUNTRACED;
    facts[NV_WAIT_ABI_WCONTINUED] = (uint32_t)WCONTINUED;
    facts[NV_WAIT_ABI_WEXITED] = (uint32_t)WEXITED;
    facts[NV_WAIT_ABI_WNOWAIT] = (uint32_t)WNOWAIT;
    facts[NV_WAIT_ABI_WSTOPPED] = (uint32_t)WSTOPPED;
    facts[NV_WAIT_ABI_WTRAPPED] = (uint32_t)WTRAPPED;
    facts[NV_WAIT_ABI_ESRCH] = (uint32_t)ESRCH;
    facts[NV_WAIT_ABI_ECHILD] = (uint32_t)ECHILD;
    facts[NV_WAIT_ABI_EINTR] = (uint32_t)EINTR;
#define NV_WAIT_SAMPLE(key, value) do { \
    int status = (value); \
    facts[NV_WAIT_ABI_##key##_RAW] = (uint32_t)(unsigned int)status; \
    facts[NV_WAIT_ABI_##key##_STOPPED] = !!WIFSTOPPED(status); \
    facts[NV_WAIT_ABI_##key##_STOPSIG] = (uint32_t)WSTOPSIG(status); \
    facts[NV_WAIT_ABI_##key##_EXITED] = !!WIFEXITED(status); \
    facts[NV_WAIT_ABI_##key##_EXITSTATUS] = (uint32_t)WEXITSTATUS(status); \
    facts[NV_WAIT_ABI_##key##_SIGNALED] = !!WIFSIGNALED(status); \
    facts[NV_WAIT_ABI_##key##_TERMSIG] = (uint32_t)WTERMSIG(status); \
    facts[NV_WAIT_ABI_##key##_CONTINUED] = !!WIFCONTINUED(status); \
    facts[NV_WAIT_ABI_##key##_COREDUMP] = !!WCOREDUMP(status); \
} while (0)
    NV_WAIT_SAMPLE(STOP, W_STOPCODE(SIGSTOP));
    NV_WAIT_SAMPLE(EXIT_ZERO, W_EXITCODE(0, 0));
    NV_WAIT_SAMPLE(EXIT_SEVENTEEN, W_EXITCODE(17, 0));
    NV_WAIT_SAMPLE(KILL, W_EXITCODE(0, SIGKILL));
#undef NV_WAIT_SAMPLE
    return nv_wait_abi_run(facts, nv_wait_abi_native_write, NULL, out);
}
