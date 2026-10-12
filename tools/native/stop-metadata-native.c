/* SPDX-License-Identifier: BSD-3-Clause */
/* Unwired disposable source, no main/CLI. Native admission/owner remain pending. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error This metadata source requires authenticated native OpenBSD amd64 inputs
#endif
#include <sys/types.h>
#include <sys/sysctl.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include "stop-metadata-records.h"

#define NV_META_WIDTH(field, bits) \
    typedef char nv_meta_##field##_width[ \
    sizeof(((struct kinfo_proc *)0)->field) * CHAR_BIT == (bits) ? 1 : -1]
typedef char nv_meta_bytes[CHAR_BIT == 8 ? 1 : -1];
typedef char nv_meta_pid_width[sizeof(pid_t) * CHAR_BIT == 32 ? 1 : -1];
typedef char nv_meta_layout_size[sizeof(struct kinfo_proc) <= INT_MAX ? 1 : -1];
typedef char nv_meta_capacity[KI_NGROUPS > 0 && KI_NGROUPS <= NV_META_MAX_GROUPS ? 1 : -1];
typedef char nv_meta_group_width[sizeof(((struct kinfo_proc *)0)->p_groups[0]) * CHAR_BIT == 32 ? 1 : -1];
typedef char nv_meta_group_capacity[sizeof(((struct kinfo_proc *)0)->p_groups) / sizeof(((struct kinfo_proc *)0)->p_groups[0]) == KI_NGROUPS ? 1 : -1];
NV_META_WIDTH(p_pid, 32); NV_META_WIDTH(p_ppid, 32);
NV_META_WIDTH(p__pgid, 32); NV_META_WIDTH(p_sid, 32);
NV_META_WIDTH(p_ruid, 32); NV_META_WIDTH(p_uid, 32); NV_META_WIDTH(p_svuid, 32);
NV_META_WIDTH(p_rgid, 32); NV_META_WIDTH(p_gid, 32); NV_META_WIDTH(p_svgid, 32);
NV_META_WIDTH(p_ngroups, 16); NV_META_WIDTH(p_flag, 32);
NV_META_WIDTH(p_psflags, 32); NV_META_WIDTH(p_eflag, 32);
NV_META_WIDTH(p_traceflag, 32); NV_META_WIDTH(p_pledge, 64);
NV_META_WIDTH(p_stat, 8);
#undef NV_META_WIDTH

struct nv_meta_native { int pid; };
static int
nv_meta_native_read(void *arg, struct nv_meta_sample *sample, size_t *returned)
{
	const struct nv_meta_native *owned = arg;
	struct kinfo_proc kp;
	int mib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, owned->pid,
	    (int)sizeof(kp), 1 };
	size_t bytes = sizeof(kp);
	int result, saved, i;

	memset(&kp, 0, sizeof(kp));
	result = sysctl(mib, 6, &kp, &bytes, NULL, 0);
	saved = errno; /* Before any mapping; no retry, growth or fallback. */
	*returned = bytes;
	if (result == 0 && bytes == sizeof(kp)) {
		/* Actual returned PID, never the requested PID substituted for it. */
		sample->pid = kp.p_pid;
		sample->parent = kp.p_ppid;
		sample->group = kp.p__pgid;
		sample->session = kp.p_sid;
		sample->uids[0] = kp.p_ruid; sample->uids[1] = kp.p_uid;
		sample->uids[2] = kp.p_svuid;
		sample->gids[0] = kp.p_rgid; sample->gids[1] = kp.p_gid;
		sample->gids[2] = kp.p_svgid;
		sample->group_count = kp.p_ngroups;
		if (kp.p_ngroups >= 0 && kp.p_ngroups <= KI_NGROUPS)
			for (i = 0; i < kp.p_ngroups; ++i)
				sample->groups[i] = kp.p_groups[i];
		/* Explicit casts retain complete patterns from signed kernel fields. */
		sample->thread_flags = (uint32_t)kp.p_flag;
		sample->process_flags = (uint32_t)kp.p_psflags;
		sample->extra_flags = (uint32_t)kp.p_eflag;
		sample->trace_flags = (uint32_t)kp.p_traceflag;
		sample->pledge = (uint64_t)kp.p_pledge;
		sample->state = (uint8_t)kp.p_stat;
	}
	errno = saved;
	return result;
}
static ssize_t
nv_meta_native_write(void *arg, const char *record, size_t length)
{
	(void)arg;
	return write(STDOUT_FILENO, record, length);
}
/* Future native supervisor must authenticate/reserve this PID and held FD1,
 * bound this call and retain report plus completion/cleanup evidence. No caller
 * is connected, and this function alone cannot grant ownership or admission. */
int
nv_stop_metadata_native(int owned_pid, struct nv_meta_result *report)
{
	const struct nv_meta_ops ops = { nv_meta_native_read, nv_meta_native_write };
	struct nv_meta_native owned = { owned_pid };
	return nv_meta_run(owned_pid, KI_NGROUPS, sizeof(struct kinfo_proc),
	    &ops, &owned, report);
}
