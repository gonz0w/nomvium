/* SPDX-License-Identifier: BSD-3-Clause */
/* Internal research engine. Callbacks are trusted code, never supplied inputs. */
#ifndef NOMVIUM_STOP_CAPABILITY_RECORDS_H
#define NOMVIUM_STOP_CAPABILITY_RECORDS_H
#include <sys/types.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

typedef char nv_stop_int_width[sizeof(int) * CHAR_BIT == 32 ? 1 : -1];

struct nv_stop_abi {
	unsigned int bits;
	uint64_t infinity, saved_cur, saved_max;
};
struct nv_stop_ops {
	int (*stop)(void *);
	int (*reassert)(void *);
	int (*read)(void *, uint64_t *, uint64_t *);
	ssize_t (*write)(void *, const char *, size_t);
	int (*pause)(void *);
};

static char
nv_stop_class(uint64_t value, const struct nv_stop_abi *abi)
{
	if (value == abi->infinity)
		return 'I';
	if (value == abi->saved_cur)
		return 'C';
	if (value == abi->saved_max)
		return 'M';
	return 'F';
}

/* Exactly one write. A prefix/EINTR stays failed; never repair the trace. */
static int
nv_stop_write(const struct nv_stop_ops *ops, void *arg,
    const char *record, int length)
{
	if (length < 1 || length > 128)
		return 1;
	return ops->write(arg, record, (size_t)length) != length;
}

/* Return 0 only for a complete successful read and two complete writes.
 * Return 17 for an interruption arm that outlived its fixed pause; it failed.
 * Preserve ambient errno, including through format/write failures. */
static int
nv_stop_run(int pid, int tid, const struct nv_stop_abi *abi,
    const struct nv_stop_ops *ops, void *arg, int interrupt)
{
	char record[129];
	uint64_t soft = 0, hard = 0;
	int length, result, read_error, outcome = 1, ambient = errno;

	if (pid < 1 || tid < 1 || abi == NULL || ops == NULL ||
	    abi->bits != 64 || abi->infinity == 0 || abi->saved_cur == 0 ||
	    abi->saved_max == 0 || ops->stop == NULL || ops->reassert == NULL ||
	    ops->read == NULL || ops->write == NULL || ops->pause == NULL ||
	    (interrupt != 0 && interrupt != 1))
		goto done;
	if (ops->stop(arg) != 0 || ops->reassert(arg) != 0)
		goto done;
	length = snprintf(record, sizeof(record), "NV_STOP_BEGIN\t1\t%d\t%d\n",
	    pid, tid);
	if (nv_stop_write(ops, arg, record, length))
		goto done;
	if (interrupt) {
		if (ops->pause(arg) == 0)
			outcome = 17;
		goto done;
	}
	/* Capture actual failure errno immediately; successful ambient errno is
	 * never exported as a read error. No failed/uninitialized values escape. */
	result = ops->read(arg, &soft, &hard);
	read_error = errno;
	if (result == 0) {
		length = snprintf(record, sizeof(record),
		    "NV_STOP_READ\t1\t%d\t%d\t0\t0\t%c:%llu\t%c:%llu\n",
		    pid, tid, nv_stop_class(soft, abi), (unsigned long long)soft,
		    nv_stop_class(hard, abi), (unsigned long long)hard);
	} else if (result == -1 && read_error > 0) {
		length = snprintf(record, sizeof(record),
		    "NV_STOP_READ\t1\t%d\t%d\t-1\t%d\t-\t-\n",
		    pid, tid, read_error);
	} else {
		goto done;
	}
	if (!nv_stop_write(ops, arg, record, length) && result == 0)
		outcome = 0;
done:
	errno = ambient;
	return outcome;
}
#endif
