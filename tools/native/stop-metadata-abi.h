/* SPDX-License-Identifier: BSD-3-Clause */
/* Private inert research codec. Typed facts/writer are trusted internal code. */
#ifndef NOMVIUM_STOP_METADATA_ABI_H
#define NOMVIUM_STOP_METADATA_ABI_H
#include <sys/types.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define NV_META_ABI_FACTS 68
#define NV_META_ABI_LINE_BYTES 128
#define NV_META_ABI_BATCH_BYTES 8192

typedef char nv_meta_abi_uint_width[sizeof(unsigned int) * CHAR_BIT == 32 ? 1 : -1];
enum nv_meta_abi_key {
	NV_META_ABI_CHAR_BITS,
	NV_META_ABI_INT_BITS,
	NV_META_ABI_PID_T_BITS,
	NV_META_ABI_PID_T_SIGNED,
	NV_META_ABI_UID_T_BITS,
	NV_META_ABI_UID_T_SIGNED,
	NV_META_ABI_GID_T_BITS,
	NV_META_ABI_GID_T_SIGNED,
	NV_META_ABI_CTL_KERN,
	NV_META_ABI_KERN_PROC,
	NV_META_ABI_KERN_PROC_PID,
	NV_META_ABI_KINFO_BYTES,
	NV_META_ABI_GROUP_CAPACITY,
	NV_META_ABI_GROUP_STRIDE,
	NV_META_ABI_PID_OFFSET,
	NV_META_ABI_PID_BYTES,
	NV_META_ABI_PID_SIGNED,
	NV_META_ABI_PPID_OFFSET,
	NV_META_ABI_PPID_BYTES,
	NV_META_ABI_PPID_SIGNED,
	NV_META_ABI_PGID_OFFSET,
	NV_META_ABI_PGID_BYTES,
	NV_META_ABI_PGID_SIGNED,
	NV_META_ABI_SID_OFFSET,
	NV_META_ABI_SID_BYTES,
	NV_META_ABI_SID_SIGNED,
	NV_META_ABI_RUID_OFFSET,
	NV_META_ABI_RUID_BYTES,
	NV_META_ABI_RUID_SIGNED,
	NV_META_ABI_EUID_OFFSET,
	NV_META_ABI_EUID_BYTES,
	NV_META_ABI_EUID_SIGNED,
	NV_META_ABI_SUID_OFFSET,
	NV_META_ABI_SUID_BYTES,
	NV_META_ABI_SUID_SIGNED,
	NV_META_ABI_RGID_OFFSET,
	NV_META_ABI_RGID_BYTES,
	NV_META_ABI_RGID_SIGNED,
	NV_META_ABI_EGID_OFFSET,
	NV_META_ABI_EGID_BYTES,
	NV_META_ABI_EGID_SIGNED,
	NV_META_ABI_SGID_OFFSET,
	NV_META_ABI_SGID_BYTES,
	NV_META_ABI_SGID_SIGNED,
	NV_META_ABI_NGROUPS_OFFSET,
	NV_META_ABI_NGROUPS_BYTES,
	NV_META_ABI_NGROUPS_SIGNED,
	NV_META_ABI_GROUPS_OFFSET,
	NV_META_ABI_GROUPS_BYTES,
	NV_META_ABI_GROUPS_SIGNED,
	NV_META_ABI_THREAD_FLAGS_OFFSET,
	NV_META_ABI_THREAD_FLAGS_BYTES,
	NV_META_ABI_THREAD_FLAGS_SIGNED,
	NV_META_ABI_PROCESS_FLAGS_OFFSET,
	NV_META_ABI_PROCESS_FLAGS_BYTES,
	NV_META_ABI_PROCESS_FLAGS_SIGNED,
	NV_META_ABI_EXTRA_FLAGS_OFFSET,
	NV_META_ABI_EXTRA_FLAGS_BYTES,
	NV_META_ABI_EXTRA_FLAGS_SIGNED,
	NV_META_ABI_TRACE_FLAGS_OFFSET,
	NV_META_ABI_TRACE_FLAGS_BYTES,
	NV_META_ABI_TRACE_FLAGS_SIGNED,
	NV_META_ABI_PLEDGE_BITS_OFFSET,
	NV_META_ABI_PLEDGE_BITS_BYTES,
	NV_META_ABI_PLEDGE_BITS_SIGNED,
	NV_META_ABI_STATE_OFFSET,
	NV_META_ABI_STATE_BYTES,
	NV_META_ABI_STATE_SIGNED,
};
static const char *const nv_meta_abi_keys[NV_META_ABI_FACTS] = {
	"CHAR_BITS",
	"INT_BITS",
	"PID_T_BITS",
	"PID_T_SIGNED",
	"UID_T_BITS",
	"UID_T_SIGNED",
	"GID_T_BITS",
	"GID_T_SIGNED",
	"CTL_KERN",
	"KERN_PROC",
	"KERN_PROC_PID",
	"KINFO_BYTES",
	"GROUP_CAPACITY",
	"GROUP_STRIDE",
	"PID_OFFSET",
	"PID_BYTES",
	"PID_SIGNED",
	"PPID_OFFSET",
	"PPID_BYTES",
	"PPID_SIGNED",
	"PGID_OFFSET",
	"PGID_BYTES",
	"PGID_SIGNED",
	"SID_OFFSET",
	"SID_BYTES",
	"SID_SIGNED",
	"RUID_OFFSET",
	"RUID_BYTES",
	"RUID_SIGNED",
	"EUID_OFFSET",
	"EUID_BYTES",
	"EUID_SIGNED",
	"SUID_OFFSET",
	"SUID_BYTES",
	"SUID_SIGNED",
	"RGID_OFFSET",
	"RGID_BYTES",
	"RGID_SIGNED",
	"EGID_OFFSET",
	"EGID_BYTES",
	"EGID_SIGNED",
	"SGID_OFFSET",
	"SGID_BYTES",
	"SGID_SIGNED",
	"NGROUPS_OFFSET",
	"NGROUPS_BYTES",
	"NGROUPS_SIGNED",
	"GROUPS_OFFSET",
	"GROUPS_BYTES",
	"GROUPS_SIGNED",
	"THREAD_FLAGS_OFFSET",
	"THREAD_FLAGS_BYTES",
	"THREAD_FLAGS_SIGNED",
	"PROCESS_FLAGS_OFFSET",
	"PROCESS_FLAGS_BYTES",
	"PROCESS_FLAGS_SIGNED",
	"EXTRA_FLAGS_OFFSET",
	"EXTRA_FLAGS_BYTES",
	"EXTRA_FLAGS_SIGNED",
	"TRACE_FLAGS_OFFSET",
	"TRACE_FLAGS_BYTES",
	"TRACE_FLAGS_SIGNED",
	"PLEDGE_BITS_OFFSET",
	"PLEDGE_BITS_BYTES",
	"PLEDGE_BITS_SIGNED",
	"STATE_OFFSET",
	"STATE_BYTES",
	"STATE_SIGNED",
};
enum nv_meta_abi_fault { NV_META_ABI_OK, NV_META_ABI_INPUT, NV_META_ABI_FORMAT, NV_META_ABI_WRITE };
struct nv_meta_abi_result {
	enum nv_meta_abi_fault fault;
	int write_attempted, write_errno;
	size_t record_bytes;
	ssize_t write_return;
};
typedef ssize_t (*nv_meta_abi_writer)(void *, const char *, size_t);
/* Format the complete fixed batch, then at most one write. No retry or repair.
	* An output vector describes reported facts only, never authenticated native ABI. */
static int
nv_meta_abi_run(const uint32_t facts[NV_META_ABI_FACTS],
				nv_meta_abi_writer writer, void *arg, struct nv_meta_abi_result *out)
{
	char record[NV_META_ABI_BATCH_BYTES + 1];
	size_t used = 0;
	int i, n, ambient = errno, result = 1;
	if (out == NULL)
		goto done;
	memset(out, 0, sizeof(*out));
	out->fault = NV_META_ABI_INPUT;
	if (facts == NULL || writer == NULL)
		goto done;
	out->fault = NV_META_ABI_FORMAT;
	for (i = 0; i < NV_META_ABI_FACTS; ++i) {
		n = snprintf(record + used, sizeof(record) - used,
						"NV_STOP_META_ABI\t1\t%s\t%u\n", nv_meta_abi_keys[i],
						(unsigned int)facts[i]);
		if (n < 1 || n > NV_META_ABI_LINE_BYTES ||
						(size_t)n > NV_META_ABI_BATCH_BYTES - used)
			goto done;
		used += (size_t)n;
	}
	out->record_bytes = used;
	out->write_attempted = 1;
	out->write_return = writer(arg, record, used);
	out->write_errno = errno; /* Immediate actual errno, including ambient success errno. */
	out->fault = NV_META_ABI_WRITE;
	if (out->write_return != (ssize_t)used)
		goto done;
	out->fault = NV_META_ABI_OK;
	result = 0;
done:
	errno = ambient;
	return result;
}
#endif
