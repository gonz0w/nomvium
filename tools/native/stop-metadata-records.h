/* SPDX-License-Identifier: BSD-3-Clause */
/* Internal research engine; callbacks/facts are trusted code, not user inputs. */
#ifndef NOMVIUM_STOP_METADATA_RECORDS_H
#define NOMVIUM_STOP_METADATA_RECORDS_H
#include <sys/types.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define NV_META_MAX_BYTES 4096
#define NV_META_MAX_GROUPS 128

typedef char nv_meta_int_width[sizeof(int) * CHAR_BIT == 32 ? 1 : -1];
struct nv_meta_sample {
	int pid, parent, group, session, group_count;
	uint32_t uids[3], gids[3], groups[NV_META_MAX_GROUPS];
	uint32_t thread_flags, process_flags, extra_flags, trace_flags;
	uint64_t pledge;
	uint8_t state;
};
struct nv_meta_ops {
	int (*read)(void *, struct nv_meta_sample *, size_t *);
	ssize_t (*write)(void *, const char *, size_t);
};
enum nv_meta_fault {
	NV_META_OK, NV_META_INPUT, NV_META_READ_FAILED, NV_META_READ_STATUS,
	NV_META_READ_SHAPE, NV_META_FORMAT, NV_META_WRITE
};
/* Internal observation, not a wire/ABI/ownership receipt. Attempt flags distinguish
 * absence from default numbers. Success ambient errno is not a syscall error. */
struct nv_meta_result {
	enum nv_meta_fault fault;
	int read_attempted, read_return, read_errno, write_attempted, write_errno;
	size_t returned_bytes, record_bytes;
	ssize_t write_return;
};

static int
nv_meta_append(char *record, size_t *used, const char *format, ...)
{
	va_list args;
	int n;
	if (*used > NV_META_MAX_BYTES)
		return -1;
	va_start(args, format);
	n = vsnprintf(record + *used, NV_META_MAX_BYTES + 1 - *used, format, args);
	va_end(args);
	if (n < 0 || (size_t)n > NV_META_MAX_BYTES - *used)
		return -1;
	*used += (size_t)n;
	return 0;
}

/* One read and at most one write. Never repair partial/invalid observations.
 * Native caller supplies authenticated sizeof(kinfo_proc), installed capacity
 * and an independently reserved PID. No ownership/authentication is supplied here. */
static int
nv_meta_run(int pid, int capacity, size_t expected_bytes,
    const struct nv_meta_ops *ops, void *arg, struct nv_meta_result *out)
{
	struct nv_meta_sample sample;
	char record[NV_META_MAX_BYTES + 1];
	size_t used = 0;
	int i, ambient = errno, outcome = 1;

	if (out == NULL)
		goto done;
	memset(out, 0, sizeof(*out));
	out->fault = NV_META_INPUT;
	if (pid < 1 || capacity < 1 || capacity > NV_META_MAX_GROUPS ||
	    expected_bytes < 1 || expected_bytes > INT_MAX || ops == NULL ||
	    ops->read == NULL || ops->write == NULL)
		goto done;
	memset(&sample, 0, sizeof(sample));
	out->read_attempted = 1;
	out->read_return = ops->read(arg, &sample, &out->returned_bytes);
	out->read_errno = errno; /* Immediate actual callback errno, before formatting. */
	if (out->read_return == -1 && out->read_errno > 0) {
		out->fault = NV_META_READ_FAILED;
		if (nv_meta_append(record, &used, "NV_STOP_META\t1\t-1\t%d\t%d",
		    out->read_errno, pid))
			goto format_error;
		for (i = 0; i < 17; ++i)
			if (nv_meta_append(record, &used, "\t-"))
				goto format_error;
	} else if (out->read_return == 0) {
		out->fault = NV_META_READ_SHAPE;
		if (out->returned_bytes != expected_bytes || sample.pid != pid ||
		    sample.parent < 1 || sample.group < 1 || sample.session < 1 ||
		    sample.group_count < 0 || sample.group_count > capacity)
			goto done;
		out->fault = NV_META_OK;
		if (nv_meta_append(record, &used,
		    "NV_STOP_META\t1\t0\t0\t%d\t%d\t%d\t%d"
		    "\t%u\t%u\t%u\t%u\t%u\t%u\t%d\t",
		    sample.pid, sample.parent, sample.group, sample.session,
		    (unsigned int)sample.uids[0], (unsigned int)sample.uids[1],
		    (unsigned int)sample.uids[2], (unsigned int)sample.gids[0],
		    (unsigned int)sample.gids[1], (unsigned int)sample.gids[2],
		    sample.group_count))
			goto format_error;
		if (sample.group_count == 0 && nv_meta_append(record, &used, "-"))
			goto format_error;
		for (i = 0; i < sample.group_count; ++i)
			if (nv_meta_append(record, &used, "%s%u", i == 0 ? "" : ",",
			    (unsigned int)sample.groups[i]))
				goto format_error;
		if (nv_meta_append(record, &used, "\t%u\t%u\t%u\t%u\t%llu\t%u",
		    (unsigned int)sample.thread_flags, (unsigned int)sample.process_flags,
		    (unsigned int)sample.extra_flags, (unsigned int)sample.trace_flags,
		    (unsigned long long)sample.pledge, (unsigned int)sample.state))
			goto format_error;
	} else {
		out->fault = NV_META_READ_STATUS;
		goto done;
	}
	if (nv_meta_append(record, &used, "\n"))
		goto format_error;
	out->record_bytes = used;
	out->write_attempted = 1;
	out->write_return = ops->write(arg, record, used);
	out->write_errno = errno; /* Preserve a failed prefix and immediate write errno. */
	if (out->write_return != (ssize_t)used) {
		out->fault = NV_META_WRITE;
		goto done;
	}
	if (out->read_return == 0)
		outcome = 0;
	goto done;
format_error:
	out->fault = NV_META_FORMAT;
done:
	errno = ambient;
	return outcome;
}
#endif
