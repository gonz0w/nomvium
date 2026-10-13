/* SPDX-License-Identifier: BSD-3-Clause */
/* Shared codec: explicitly synthetic type/layout/selector/sentinel facts. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "stop-resource-abi.h"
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
	uint64_t facts[NV_RESOURCE_ABI_FACTS] = {0};
	struct nv_resource_abi_result report;
	struct fixture f;
	nv_resource_abi_writer writer = fixture_write;
	const uint64_t *input = facts;
	struct nv_resource_abi_result *out = &report;
	int i, status, invalid;
	if (argc != 2) return 99;
	f.mode = argv[1]; f.writes = 0;
	facts[NV_RESOURCE_ABI_CHAR_BITS] = UINT64_C(8);
	facts[NV_RESOURCE_ABI_INT_BITS] = UINT64_C(32);
	facts[NV_RESOURCE_ABI_INT_SIGNED] = UINT64_C(1);
	facts[NV_RESOURCE_ABI_RLIM_T_BITS] = UINT64_C(64);
	facts[NV_RESOURCE_ABI_RLIM_T_SIGNED] = UINT64_C(0);
	facts[NV_RESOURCE_ABI_RLIMIT_NOFILE] = UINT64_C(112);
	facts[NV_RESOURCE_ABI_RLIMIT_STRUCT_BYTES] = UINT64_C(128);
	facts[NV_RESOURCE_ABI_RLIM_INFINITY] = UINT64_C(18446744073709551615);
	facts[NV_RESOURCE_ABI_RLIM_SAVED_CUR] = UINT64_C(18446744073709551614);
	facts[NV_RESOURCE_ABI_RLIM_SAVED_MAX] = UINT64_C(18446744073709551613);
	facts[NV_RESOURCE_ABI_CUR_OFFSET] = UINT64_C(24);
	facts[NV_RESOURCE_ABI_CUR_BYTES] = UINT64_C(8);
	facts[NV_RESOURCE_ABI_CUR_SIGNED] = UINT64_C(0);
	facts[NV_RESOURCE_ABI_MAX_OFFSET] = UINT64_C(48);
	facts[NV_RESOURCE_ABI_MAX_BYTES] = UINT64_C(8);
	facts[NV_RESOURCE_ABI_MAX_SIGNED] = UINT64_C(0);
    if (!strcmp(f.mode, "wide")) for(i=0;i<NV_RESOURCE_ABI_FACTS;++i) facts[i]=UINT64_MAX;
    else if (!strcmp(f.mode, "zero")) memset(facts,0,sizeof(facts));
    else if (!strcmp(f.mode, "changed-selector")) facts[NV_RESOURCE_ABI_RLIMIT_NOFILE]++;
    else if (!strcmp(f.mode, "changed-sentinel")) facts[NV_RESOURCE_ABI_RLIM_INFINITY]--;
    else if (!strcmp(f.mode, "signed-limit")) facts[NV_RESOURCE_ABI_RLIM_T_SIGNED]=1;
    else if (!strcmp(f.mode, "overlap")) facts[NV_RESOURCE_ABI_MAX_OFFSET]=24;
    else if (!strcmp(f.mode, "overflow-offset")) facts[NV_RESOURCE_ABI_CUR_OFFSET]=UINT64_MAX;
    else if (!strcmp(f.mode, "distinct-layout")) { facts[NV_RESOURCE_ABI_CUR_OFFSET]+=16;facts[NV_RESOURCE_ABI_MAX_OFFSET]+=16; }
    else if (!strcmp(f.mode, "aliased")) { facts[NV_RESOURCE_ABI_RLIM_SAVED_CUR]=facts[NV_RESOURCE_ABI_RLIM_INFINITY];facts[NV_RESOURCE_ABI_RLIM_SAVED_MAX]=facts[NV_RESOURCE_ABI_RLIM_INFINITY]; }
	if (!strcmp(f.mode, "null-facts")) input = NULL;
	if (!strcmp(f.mode, "null-writer")) writer = NULL;
	if (!strcmp(f.mode, "null-result")) out = NULL;
	invalid = input == NULL || writer == NULL || out == NULL;
	errno = ERANGE;
	status = nv_resource_abi_run(input, writer, &f, out);
	if (errno != ERANGE || f.writes != (invalid ? 0 : 1)) return 99;
	if (invalid) {
		if (status != 1 || (out != NULL && (report.fault != NV_RESOURCE_ABI_INPUT || report.write_attempted || report.record_bytes))) return 99;
	} else {
		int failed = !strncmp(f.mode, "write-", 6);
		if (status != (failed ? 1 : 0) || report.fault != (failed ? NV_RESOURCE_ABI_WRITE : NV_RESOURCE_ABI_OK) || !report.write_attempted || report.record_bytes == 0 || report.record_bytes > NV_RESOURCE_ABI_BATCH_BYTES) return 99;
		if (failed) {
			ssize_t expected = !strcmp(f.mode, "write-eintr") ? -1 : !strcmp(f.mode, "write-zero") ? 0 : !strcmp(f.mode, "write-over") ? (ssize_t)report.record_bytes + 1 : !strcmp(f.mode, "write-invalid") ? -2 : (ssize_t)report.record_bytes - 1;
			if (report.write_return != expected || report.write_errno != (!strcmp(f.mode, "write-eintr") ? EINTR : EIO)) return 99;
		} else if (report.write_return != (ssize_t)report.record_bytes || report.write_errno != ERANGE) return 99;
	}
	return status;
}
