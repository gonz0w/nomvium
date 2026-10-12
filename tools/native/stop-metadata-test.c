/* SPDX-License-Identifier: BSD-3-Clause */
/* Host fixture: exact shared engine, explicitly synthetic kernel metadata. */
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include "stop-metadata-records.h"

struct fixture { const char *mode; int reads, writes, order_error; };
static int is(struct fixture *f, const char *mode) { return strcmp(f->mode, mode) == 0; }
static int
read_metadata(void *arg, struct nv_meta_sample *sample, size_t *returned)
{
	struct fixture *f = arg;
	const unsigned char *bytes = (const unsigned char *)sample;
	size_t i;
	if (++f->reads != 1 || f->writes != 0 || *returned != 0)
		f->order_error = 1;
	for (i = 0; i < sizeof(*sample); ++i)
		if (bytes[i] != 0) f->order_error = 1;
	*returned = 512; /* Synthetic native-layout byte count, never a host ABI. */
	sample->pid = 123; sample->parent = 122;
	sample->group = sample->session = 123;
	for (i = 0; i < 3; ++i) { sample->uids[i] = 73; sample->gids[i] = 74; }
	sample->thread_flags = UINT32_C(1) << 31;
	sample->process_flags = 3; sample->extra_flags = 4;
	sample->pledge = 1; sample->state = 6;
	/* Garbage outside count is intentionally present but must not be exported. */
	for (i = 0; i < NV_META_MAX_GROUPS; ++i) sample->groups[i] = 99;
	if (is(f, "distinct-ids")) {
		sample->parent = 121; sample->group = 125; sample->session = 126;
		for (i = 0; i < 3; ++i) { sample->uids[i] = 71 + (uint32_t)i;
			sample->gids[i] = 81 + (uint32_t)i; }
	}
	if (is(f, "groups")) {
		sample->group_count = 4;
		sample->groups[0] = 0; sample->groups[1] = UINT32_MAX;
		sample->groups[2] = sample->groups[3] = 74;
	}
	if (is(f, "max-groups")) {
		sample->group_count = NV_META_MAX_GROUPS;
		for (i = 0; i < NV_META_MAX_GROUPS; ++i) sample->groups[i] = UINT32_MAX;
	}
	if (is(f, "wide")) {
		for (i = 0; i < 3; ++i) sample->uids[i] = sample->gids[i] = UINT32_MAX;
		sample->thread_flags = sample->process_flags = sample->extra_flags =
		    sample->trace_flags = UINT32_MAX;
		sample->pledge = UINT64_MAX; sample->state = UINT8_MAX;
	}
	if (is(f, "post-trace")) sample->trace_flags = (UINT32_C(1) << 31) | 1;
	if (is(f, "root-uid")) sample->uids[1] = 0;
	if (is(f, "zero-bytes")) *returned = 0;
	if (is(f, "short-bytes")) *returned = 511;
	if (is(f, "extra-bytes")) *returned = 513;
	if (is(f, "wrong-pid")) sample->pid = 124;
	if (is(f, "zero-pid")) sample->pid = 0;
	if (is(f, "zero-parent")) sample->parent = 0;
	if (is(f, "zero-group")) sample->group = 0;
	if (is(f, "zero-session")) sample->session = 0;
	if (is(f, "negative-count")) sample->group_count = -1;
	if (is(f, "over-count")) sample->group_count = 17;
	if (is(f, "read-fail")) { *returned = 37; errno = EIO; return -1; }
	if (is(f, "bad-errno")) { errno = 0; return -1; }
	if (is(f, "bad-return")) { errno = EIO; return 1; }
	errno = EDOM; /* Deliberate successful ambient noise, never exported as error. */
	return 0;
}
static ssize_t
write_record(void *arg, const char *record, size_t length)
{
	struct fixture *f = arg;
	if (++f->writes != 1 || f->reads != 1 || length < 1 ||
	    length > NV_META_MAX_BYTES || record[length - 1] != '\n')
		f->order_error = 1;
	if (is(f, "write-eintr")) { errno = EINTR; return -1; }
	if (is(f, "write-zero")) { errno = EBUSY; return 0; }
	if (is(f, "write-over")) { errno = EBUSY; return (ssize_t)length + 1; }
	if (is(f, "write-short")) return write(STDOUT_FILENO, record, length - 1);
	return write(STDOUT_FILENO, record, length);
}
int
main(int argc, char **argv)
{
	struct nv_meta_ops ops = { read_metadata, write_record };
	struct nv_meta_result out;
	struct fixture f;
	int result, expected = NV_META_OK, pid = 123, capacity = 16;
	int want_reads = 1, want_writes = 1;
	size_t expected_bytes = 512;
	if (argc != 2) return 99;
	memset(&f, 0, sizeof(f)); f.mode = argv[1];
	memset(&out, 0, sizeof(out));
	if (is(&f, "max-groups")) capacity = NV_META_MAX_GROUPS;
	if (is(&f, "invalid-pid")) pid = 0;
	if (is(&f, "invalid-capacity")) capacity = 0;
	if (is(&f, "over-capacity")) capacity = NV_META_MAX_GROUPS + 1;
	if (is(&f, "invalid-size")) expected_bytes = 0;
	if (is(&f, "oversize-layout")) expected_bytes = (size_t)INT_MAX + 1;
	if (is(&f, "null-read")) ops.read = NULL;
	if (is(&f, "null-write")) ops.write = NULL;
	if (is(&f, "invalid-pid") || is(&f, "invalid-capacity") ||
	    is(&f, "over-capacity") || is(&f, "invalid-size") ||
	    is(&f, "oversize-layout") || is(&f, "null-read") ||
	    is(&f, "null-write") || is(&f, "null-ops") || is(&f, "null-result")) {
		expected = NV_META_INPUT; want_reads = want_writes = 0;
	}
	if (is(&f, "read-fail")) expected = NV_META_READ_FAILED;
	if (is(&f, "bad-errno") || is(&f, "bad-return")) {
		expected = NV_META_READ_STATUS; want_writes = 0;
	}
	if (is(&f, "zero-bytes") || is(&f, "short-bytes") ||
	    is(&f, "extra-bytes") || is(&f, "wrong-pid") || is(&f, "zero-pid") ||
	    is(&f, "zero-parent") || is(&f, "zero-group") ||
	    is(&f, "zero-session") || is(&f, "negative-count") || is(&f, "over-count")) {
		expected = NV_META_READ_SHAPE; want_writes = 0;
	}
	if (is(&f, "write-eintr") || is(&f, "write-short") ||
	    is(&f, "write-zero") || is(&f, "write-over")) expected = NV_META_WRITE;
	errno = ERANGE;
	result = nv_meta_run(pid, capacity, expected_bytes,
	    is(&f, "null-ops") ? NULL : &ops, &f,
	    is(&f, "null-result") ? NULL : &out);
	if (errno != ERANGE || f.order_error || f.reads != want_reads || f.writes != want_writes)
		return 99;
	if (is(&f, "null-result")) return result;
	if (out.fault != (enum nv_meta_fault)expected || out.read_attempted != want_reads ||
	    out.write_attempted != want_writes || (result == 0) != (expected == NV_META_OK))
		return 99;
	if (want_reads) {
		int want_return = is(&f, "read-fail") || is(&f, "bad-errno") ? -1 :
		    is(&f, "bad-return") ? 1 : 0;
		int want_errno = is(&f, "read-fail") || is(&f, "bad-return") ? EIO :
		    is(&f, "bad-errno") ? 0 : EDOM;
		size_t want_bytes = is(&f, "read-fail") ? 37 :
		    is(&f, "zero-bytes") ? 0 : is(&f, "short-bytes") ? 511 :
		    is(&f, "extra-bytes") ? 513 : 512;
		if (out.read_return != want_return || out.read_errno != want_errno ||
		    out.returned_bytes != want_bytes) return 99;
	}
	if (want_writes) {
		ssize_t want_return = is(&f, "write-eintr") ? -1 :
		    is(&f, "write-zero") ? 0 : (ssize_t)out.record_bytes +
		    (is(&f, "write-over") ? 1 : is(&f, "write-short") ? -1 : 0);
		if (out.record_bytes < 1 || out.record_bytes > NV_META_MAX_BYTES ||
		    out.write_return != want_return ||
		    (is(&f, "write-eintr") && out.write_errno != EINTR) ||
		    ((is(&f, "write-zero") || is(&f, "write-over")) && out.write_errno != EBUSY))
			return 99;
	}
	return result;
}
