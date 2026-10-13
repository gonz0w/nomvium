/* SPDX-License-Identifier: BSD-3-Clause */
/* Private inert research codec. Typed facts/writer are trusted internal code. */
#ifndef NOMVIUM_STOP_RESOURCE_ABI_H
#define NOMVIUM_STOP_RESOURCE_ABI_H
#include <sys/types.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#define NV_RESOURCE_ABI_FACTS 16
#define NV_RESOURCE_ABI_LINE_BYTES 128
#define NV_RESOURCE_ABI_BATCH_BYTES 2048

typedef char nv_resource_abi_uint_width[sizeof(uint64_t) * CHAR_BIT == 64 ? 1 : -1];
enum nv_resource_abi_key {
	NV_RESOURCE_ABI_CHAR_BITS,
	NV_RESOURCE_ABI_INT_BITS,
	NV_RESOURCE_ABI_INT_SIGNED,
	NV_RESOURCE_ABI_RLIM_T_BITS,
	NV_RESOURCE_ABI_RLIM_T_SIGNED,
	NV_RESOURCE_ABI_RLIMIT_NOFILE,
	NV_RESOURCE_ABI_RLIMIT_STRUCT_BYTES,
	NV_RESOURCE_ABI_RLIM_INFINITY,
	NV_RESOURCE_ABI_RLIM_SAVED_CUR,
	NV_RESOURCE_ABI_RLIM_SAVED_MAX,
	NV_RESOURCE_ABI_CUR_OFFSET,
	NV_RESOURCE_ABI_CUR_BYTES,
	NV_RESOURCE_ABI_CUR_SIGNED,
	NV_RESOURCE_ABI_MAX_OFFSET,
	NV_RESOURCE_ABI_MAX_BYTES,
	NV_RESOURCE_ABI_MAX_SIGNED,
};
static const char *const nv_resource_abi_keys[NV_RESOURCE_ABI_FACTS] = {
	"CHAR_BITS",
	"INT_BITS",
	"INT_SIGNED",
	"RLIM_T_BITS",
	"RLIM_T_SIGNED",
	"RLIMIT_NOFILE",
	"RLIMIT_STRUCT_BYTES",
	"RLIM_INFINITY",
	"RLIM_SAVED_CUR",
	"RLIM_SAVED_MAX",
	"CUR_OFFSET",
	"CUR_BYTES",
	"CUR_SIGNED",
	"MAX_OFFSET",
	"MAX_BYTES",
	"MAX_SIGNED",
};
enum nv_resource_abi_fault { NV_RESOURCE_ABI_OK, NV_RESOURCE_ABI_INPUT, NV_RESOURCE_ABI_FORMAT, NV_RESOURCE_ABI_WRITE };
struct nv_resource_abi_result {
	enum nv_resource_abi_fault fault;
	int write_attempted, write_errno;
	size_t record_bytes;
	ssize_t write_return;
};
typedef ssize_t (*nv_resource_abi_writer)(void *, const char *, size_t);
/* Format the complete fixed batch, then at most one write. No retry or repair.
	* An output vector describes reported facts only, never authenticated native ABI. */
static int
nv_resource_abi_run(const uint64_t facts[NV_RESOURCE_ABI_FACTS],
				nv_resource_abi_writer writer, void *arg, struct nv_resource_abi_result *out)
{
	char record[NV_RESOURCE_ABI_BATCH_BYTES + 1];
	size_t used = 0;
	int i, n, ambient = errno, result = 1;
	if (out == NULL)
		goto done;
	memset(out, 0, sizeof(*out));
	out->fault = NV_RESOURCE_ABI_INPUT;
	if (facts == NULL || writer == NULL)
		goto done;
	out->fault = NV_RESOURCE_ABI_FORMAT;
	for (i = 0; i < NV_RESOURCE_ABI_FACTS; ++i) {
		n = snprintf(record + used, sizeof(record) - used,
						"NV_STOP_RESOURCE_ABI\t1\t%s\t%" PRIu64 "\n", nv_resource_abi_keys[i],
						facts[i]);
		if (n < 1 || n > NV_RESOURCE_ABI_LINE_BYTES ||
						(size_t)n > NV_RESOURCE_ABI_BATCH_BYTES - used)
			goto done;
		used += (size_t)n;
	}
	out->record_bytes = used;
	out->write_attempted = 1;
	out->write_return = writer(arg, record, used);
	out->write_errno = errno; /* Immediate actual errno, including ambient success errno. */
	out->fault = NV_RESOURCE_ABI_WRITE;
	if (out->write_return != (ssize_t)used)
		goto done;
	out->fault = NV_RESOURCE_ABI_OK;
	result = 0;
done:
	errno = ambient;
	return result;
}
#endif
