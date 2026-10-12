/* SPDX-License-Identifier: BSD-3-Clause */
/* Unwired inert research source; installed inputs/owner/native ABI unqualified. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error This metadata ABI source requires authenticated native OpenBSD amd64 inputs
#endif
#include <sys/types.h>
#include <sys/sysctl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include "stop-metadata-abi.h"

typedef char nv_meta_abi_bytes[CHAR_BIT == 8 ? 1 : -1];
typedef char nv_meta_abi_type_bits[sizeof(int) <= UINT32_MAX / CHAR_BIT &&
				sizeof(pid_t) <= UINT32_MAX / CHAR_BIT &&
				sizeof(uid_t) <= UINT32_MAX / CHAR_BIT &&
				sizeof(gid_t) <= UINT32_MAX / CHAR_BIT ? 1 : -1];
typedef char nv_meta_abi_layout[sizeof(struct kinfo_proc) > 0 &&
				sizeof(struct kinfo_proc) <= 65536 ? 1 : -1];
typedef char nv_meta_abi_capacity[KI_NGROUPS > 0 && KI_NGROUPS <= 128 ? 1 : -1];
typedef char nv_meta_abi_array[sizeof(((struct kinfo_proc *)0)->p_groups) /
				sizeof(((struct kinfo_proc *)0)->p_groups[0]) == KI_NGROUPS ? 1 : -1];
typedef char nv_meta_abi_selectors[CTL_KERN > 0 && CTL_KERN <= INT32_MAX &&
				KERN_PROC > 0 && KERN_PROC <= INT32_MAX && KERN_PROC_PID > 0 &&
				KERN_PROC_PID <= INT32_MAX ? 1 : -1];

static ssize_t
nv_meta_abi_native_write(void *arg, const char *record, size_t length)
{
	(void)arg;
	return write(STDOUT_FILENO, record, length);
}
/* No PID, sysctl, resource read, signal, wait or main. Only local typed values.
	* A future owner must authenticate installed headers/tools/source/artifact,
	* the held FD1 route, completion stop and cleanup before interpreting output. */
int
nv_stop_metadata_abi_native(struct nv_meta_abi_result *out)
{
	struct kinfo_proc kp;
	pid_t pid = (pid_t)-1;
	uid_t uid = (uid_t)-1;
	gid_t gid = (gid_t)-1;
	uint32_t facts[NV_META_ABI_FACTS] = {0};
	memset(&kp, 0, sizeof(kp));
	facts[NV_META_ABI_CHAR_BITS] = CHAR_BIT;
	facts[NV_META_ABI_INT_BITS] = sizeof(int) * CHAR_BIT;
	facts[NV_META_ABI_PID_T_BITS] = sizeof(pid) * CHAR_BIT;
	facts[NV_META_ABI_PID_T_SIGNED] = pid > 0 ? 0 : 1;
	facts[NV_META_ABI_UID_T_BITS] = sizeof(uid) * CHAR_BIT;
	facts[NV_META_ABI_UID_T_SIGNED] = uid > 0 ? 0 : 1;
	facts[NV_META_ABI_GID_T_BITS] = sizeof(gid) * CHAR_BIT;
	facts[NV_META_ABI_GID_T_SIGNED] = gid > 0 ? 0 : 1;
	facts[NV_META_ABI_CTL_KERN] = CTL_KERN;
	facts[NV_META_ABI_KERN_PROC] = KERN_PROC;
	facts[NV_META_ABI_KERN_PROC_PID] = KERN_PROC_PID;
	facts[NV_META_ABI_KINFO_BYTES] = (uint32_t)sizeof(kp);
	facts[NV_META_ABI_GROUP_CAPACITY] = KI_NGROUPS;
	facts[NV_META_ABI_GROUP_STRIDE] = (uint32_t)sizeof(kp.p_groups[0]);
#define NV_ABI_FIELD(key, member) do { \
	kp.member = -1; \
	facts[NV_META_ABI_##key##_OFFSET] = (uint32_t)offsetof(struct kinfo_proc, member); \
	facts[NV_META_ABI_##key##_BYTES] = (uint32_t)sizeof(kp.member); \
	facts[NV_META_ABI_##key##_SIGNED] = kp.member > 0 ? 0 : 1; \
} while (0)
	NV_ABI_FIELD(PID, p_pid);
	NV_ABI_FIELD(PPID, p_ppid);
	NV_ABI_FIELD(PGID, p__pgid);
	NV_ABI_FIELD(SID, p_sid);
	NV_ABI_FIELD(RUID, p_ruid);
	NV_ABI_FIELD(EUID, p_uid);
	NV_ABI_FIELD(SUID, p_svuid);
	NV_ABI_FIELD(RGID, p_rgid);
	NV_ABI_FIELD(EGID, p_gid);
	NV_ABI_FIELD(SGID, p_svgid);
	NV_ABI_FIELD(NGROUPS, p_ngroups);
	facts[NV_META_ABI_GROUPS_OFFSET] = (uint32_t)offsetof(struct kinfo_proc, p_groups);
	facts[NV_META_ABI_GROUPS_BYTES] = (uint32_t)sizeof(kp.p_groups);
	kp.p_groups[0] = -1;
	facts[NV_META_ABI_GROUPS_SIGNED] = kp.p_groups[0] > 0 ? 0 : 1;
	NV_ABI_FIELD(THREAD_FLAGS, p_flag);
	NV_ABI_FIELD(PROCESS_FLAGS, p_psflags);
	NV_ABI_FIELD(EXTRA_FLAGS, p_eflag);
	NV_ABI_FIELD(TRACE_FLAGS, p_traceflag);
	NV_ABI_FIELD(PLEDGE_BITS, p_pledge);
	NV_ABI_FIELD(STATE, p_stat);
#undef NV_ABI_FIELD
	return nv_meta_abi_run(facts, nv_meta_abi_native_write, NULL, out);
}
