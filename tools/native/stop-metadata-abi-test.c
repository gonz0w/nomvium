/* SPDX-License-Identifier: BSD-3-Clause */
/* Exact shared codec with explicitly synthetic layout/typedef/selector values. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "stop-metadata-abi.h"
struct fixture { const char *mode; int writes; };
static ssize_t
fixture_write(void *arg, const char *record, size_t length)
{
	struct fixture *f = arg;
	++f->writes;
	if (!strcmp(f->mode, "write-eintr")) { errno = EINTR; return -1; }
	if (!strcmp(f->mode, "write-zero")) { errno = EIO; return 0; }
	if (!strcmp(f->mode, "write-over")) { errno = EIO; return (ssize_t)length + 1; }
	if (!strcmp(f->mode, "write-invalid")) { errno = EIO; return -2; }
	if (!strcmp(f->mode, "write-short")) {
		ssize_t n = write(STDOUT_FILENO, record, length - 1);
		errno = EIO;
		return n;
	}
	/* A full successful write with nonzero ambient errno is not a write failure. */
	errno = ERANGE;
	return write(STDOUT_FILENO, record, length);
}
int
main(int argc, char **argv)
{
	uint32_t facts[NV_META_ABI_FACTS] = {0};
	struct nv_meta_abi_result report;
	struct fixture f;
	nv_meta_abi_writer writer = fixture_write;
	const uint32_t *input = facts;
	struct nv_meta_abi_result *out = &report;
	int i, status, invalid;
	if (argc != 2) return 99;
	f.mode = argv[1]; f.writes = 0;
	facts[NV_META_ABI_CHAR_BITS] = 8;
	facts[NV_META_ABI_INT_BITS] = 32;
	facts[NV_META_ABI_PID_T_BITS] = 32;
	facts[NV_META_ABI_PID_T_SIGNED] = 1;
	facts[NV_META_ABI_UID_T_BITS] = 32;
	facts[NV_META_ABI_UID_T_SIGNED] = 0;
	facts[NV_META_ABI_GID_T_BITS] = 32;
	facts[NV_META_ABI_GID_T_SIGNED] = 0;
	facts[NV_META_ABI_CTL_KERN] = 111;
	facts[NV_META_ABI_KERN_PROC] = 222;
	facts[NV_META_ABI_KERN_PROC_PID] = 333;
	facts[NV_META_ABI_KINFO_BYTES] = 512;
	facts[NV_META_ABI_GROUP_CAPACITY] = 16;
	facts[NV_META_ABI_GROUP_STRIDE] = 4;
	facts[NV_META_ABI_PID_OFFSET] = 0; facts[NV_META_ABI_PID_BYTES] = 4; facts[NV_META_ABI_PID_SIGNED] = 1;
	facts[NV_META_ABI_PPID_OFFSET] = 8; facts[NV_META_ABI_PPID_BYTES] = 4; facts[NV_META_ABI_PPID_SIGNED] = 1;
	facts[NV_META_ABI_PGID_OFFSET] = 16; facts[NV_META_ABI_PGID_BYTES] = 4; facts[NV_META_ABI_PGID_SIGNED] = 1;
	facts[NV_META_ABI_SID_OFFSET] = 24; facts[NV_META_ABI_SID_BYTES] = 4; facts[NV_META_ABI_SID_SIGNED] = 1;
	facts[NV_META_ABI_RUID_OFFSET] = 32; facts[NV_META_ABI_RUID_BYTES] = 4; facts[NV_META_ABI_RUID_SIGNED] = 0;
	facts[NV_META_ABI_EUID_OFFSET] = 40; facts[NV_META_ABI_EUID_BYTES] = 4; facts[NV_META_ABI_EUID_SIGNED] = 0;
	facts[NV_META_ABI_SUID_OFFSET] = 48; facts[NV_META_ABI_SUID_BYTES] = 4; facts[NV_META_ABI_SUID_SIGNED] = 0;
	facts[NV_META_ABI_RGID_OFFSET] = 56; facts[NV_META_ABI_RGID_BYTES] = 4; facts[NV_META_ABI_RGID_SIGNED] = 0;
	facts[NV_META_ABI_EGID_OFFSET] = 64; facts[NV_META_ABI_EGID_BYTES] = 4; facts[NV_META_ABI_EGID_SIGNED] = 0;
	facts[NV_META_ABI_SGID_OFFSET] = 72; facts[NV_META_ABI_SGID_BYTES] = 4; facts[NV_META_ABI_SGID_SIGNED] = 0;
	facts[NV_META_ABI_NGROUPS_OFFSET] = 80; facts[NV_META_ABI_NGROUPS_BYTES] = 2; facts[NV_META_ABI_NGROUPS_SIGNED] = 1;
	facts[NV_META_ABI_GROUPS_OFFSET] = 88; facts[NV_META_ABI_GROUPS_BYTES] = 64; facts[NV_META_ABI_GROUPS_SIGNED] = 0;
	facts[NV_META_ABI_THREAD_FLAGS_OFFSET] = 160; facts[NV_META_ABI_THREAD_FLAGS_BYTES] = 4; facts[NV_META_ABI_THREAD_FLAGS_SIGNED] = 1;
	facts[NV_META_ABI_PROCESS_FLAGS_OFFSET] = 168; facts[NV_META_ABI_PROCESS_FLAGS_BYTES] = 4; facts[NV_META_ABI_PROCESS_FLAGS_SIGNED] = 0;
	facts[NV_META_ABI_EXTRA_FLAGS_OFFSET] = 176; facts[NV_META_ABI_EXTRA_FLAGS_BYTES] = 4; facts[NV_META_ABI_EXTRA_FLAGS_SIGNED] = 1;
	facts[NV_META_ABI_TRACE_FLAGS_OFFSET] = 184; facts[NV_META_ABI_TRACE_FLAGS_BYTES] = 4; facts[NV_META_ABI_TRACE_FLAGS_SIGNED] = 1;
	facts[NV_META_ABI_PLEDGE_BITS_OFFSET] = 192; facts[NV_META_ABI_PLEDGE_BITS_BYTES] = 8; facts[NV_META_ABI_PLEDGE_BITS_SIGNED] = 0;
	facts[NV_META_ABI_STATE_OFFSET] = 200; facts[NV_META_ABI_STATE_BYTES] = 1; facts[NV_META_ABI_STATE_SIGNED] = 1;
	if (!strcmp(f.mode, "wide")) for (i = 0; i < NV_META_ABI_FACTS; ++i) facts[i] = UINT32_MAX;
	else if (!strcmp(f.mode, "zero")) memset(facts, 0, sizeof(facts));
	else if (!strcmp(f.mode, "changed-selector")) facts[NV_META_ABI_KERN_PROC] = 444;
	else if (!strcmp(f.mode, "unsigned-pid")) facts[NV_META_ABI_PID_T_SIGNED] = 0;
	else if (!strcmp(f.mode, "overlap")) facts[NV_META_ABI_PPID_OFFSET] = 0;
	else if (!strcmp(f.mode, "overflow-offset")) facts[NV_META_ABI_PID_OFFSET] = UINT32_MAX;
	else if (!strcmp(f.mode, "distinct-layout"))
		for (i = 14; i < NV_META_ABI_FACTS; i += 3) facts[i] += 16;
	else if (!strcmp(f.mode, "max-groups")) {
		facts[NV_META_ABI_KINFO_BYTES] = 1024;
		facts[NV_META_ABI_GROUP_CAPACITY] = 128;
		facts[NV_META_ABI_GROUPS_BYTES] = 512;
		for (i = NV_META_ABI_THREAD_FLAGS_OFFSET; i < NV_META_ABI_FACTS; i += 3) facts[i] += 512;
	}
	if (!strcmp(f.mode, "null-facts")) input = NULL;
	if (!strcmp(f.mode, "null-writer")) writer = NULL;
	if (!strcmp(f.mode, "null-result")) out = NULL;
	invalid = input == NULL || writer == NULL || out == NULL;
	errno = ERANGE;
	status = nv_meta_abi_run(input, writer, &f, out);
	if (errno != ERANGE || f.writes != (invalid ? 0 : 1)) return 99;
	if (invalid) {
		if (status != 1 || (out != NULL && (report.fault != NV_META_ABI_INPUT || report.write_attempted || report.record_bytes))) return 99;
	} else {
		int failed = !strncmp(f.mode, "write-", 6);
		if (status != (failed ? 1 : 0) || report.fault != (failed ? NV_META_ABI_WRITE : NV_META_ABI_OK) || !report.write_attempted || report.record_bytes == 0 || report.record_bytes > NV_META_ABI_BATCH_BYTES) return 99;
		if (failed) {
			ssize_t expected = !strcmp(f.mode, "write-eintr") ? -1 : !strcmp(f.mode, "write-zero") ? 0 : !strcmp(f.mode, "write-over") ? (ssize_t)report.record_bytes + 1 : !strcmp(f.mode, "write-invalid") ? -2 : (ssize_t)report.record_bytes - 1;
			if (report.write_return != expected || report.write_errno != (!strcmp(f.mode, "write-eintr") ? EINTR : EIO)) return 99;
		} else if (report.write_return != (ssize_t)report.record_bytes || report.write_errno != ERANGE) return 99;
	}
	return status;
}
