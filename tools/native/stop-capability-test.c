/* SPDX-License-Identifier: BSD-3-Clause */
/* Host fixture: synthetic ABI/read/confinement, real self-stop and writes. */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "stop-capability-records.h"
#include "portable-test-guardian.h"

struct fixture {
	const char *mode;
	int phase, stops, asserts, reads, writes, pauses, order_error;
};
static int is(struct fixture *f, const char *mode) { return strcmp(f->mode, mode) == 0; }
static int
stop(void *arg)
{
	struct fixture *f = arg;
	if (f->phase != 0 || ++f->stops != 1) f->order_error = 1;
	f->phase = 1;
	if (is(f, "stop-fail")) { errno = EINTR; return -1; }
	if (nv_test_guardian_start() != 0) return -1;
	return raise(SIGSTOP);
}
static int
reassert(void *arg)
{
	struct fixture *f = arg;
	if (f->phase != 1 || ++f->asserts != 1) f->order_error = 1;
	f->phase = 2;
	errno = EBUSY; /* Deliberate noise before the actual read. */
	return is(f, "reassert-fail") ? -1 : 0;
}
static int
read_limits(void *arg, uint64_t *soft, uint64_t *hard)
{
	struct fixture *f = arg;
	if (f->phase != 3 || ++f->reads != 1) f->order_error = 1;
	f->phase = 4;
	*soft = 0; *hard = 6144;
	if (is(f, "large")) *soft = *hard = UINT64_MAX - 3;
	if (is(f, "infinity") || is(f, "alias")) *hard = UINT64_MAX;
	if (is(f, "saved")) *soft = UINT64_MAX - 1;
	if (is(f, "saved-max")) *hard = UINT64_MAX - 2;
	if (is(f, "read-fail")) { errno = EIO; return -1; }
	if (is(f, "bad-errno")) { errno = 0; return -1; }
	if (is(f, "bad-return")) { errno = EIO; return 1; }
	errno = EDOM; /* Success must emit normalized zero, not this errno. */
	return 0;
}
static ssize_t
write_record(void *arg, const char *record, size_t length)
{
	struct fixture *f = arg;
	int begin = f->writes == 0;
	if (length == 0 || length > 128 || record[length - 1] != '\n' ||
	    f->phase != (begin ? 2 : 4) || ++f->writes > 2)
		f->order_error = 1;
	f->phase = begin ? 3 : 5;
	if ((begin && is(f, "begin-eintr")) || (!begin && is(f, "read-eintr"))) {
		errno = EINTR;
		return -1;
	}
	if ((begin && is(f, "begin-short")) || (!begin && is(f, "read-short")))
		return write(STDERR_FILENO, record, length - 1);
	return write(STDERR_FILENO, record, length);
}
static int
pause_five(void *arg)
{
	struct fixture *f = arg;
	const struct timespec duration = { 5, 0 };
	if (f->phase != 3 || ++f->pauses != 1) f->order_error = 1;
	return nanosleep(&duration, NULL);
}
int
main(int argc, char **argv)
{
	struct nv_stop_abi abi = { 64, UINT64_MAX, UINT64_MAX - 1, UINT64_MAX - 2 };
	const struct nv_stop_ops ops = { stop, reassert, read_limits, write_record, pause_five };
	struct fixture f;
	int result, want_stops = 1, want_asserts = 1, want_reads = 1, want_writes = 2;
	if (argc != 2) return 99;
	memset(&f, 0, sizeof(f)); f.mode = argv[1];
	if (is(&f, "alias")) abi.saved_cur = abi.saved_max = abi.infinity;
	if (is(&f, "invalid-abi")) { abi.bits = 32; want_stops = want_asserts = 0; }
	if (is(&f, "stop-fail")) want_asserts = 0;
	if (is(&f, "invalid-abi") || is(&f, "stop-fail") || is(&f, "reassert-fail"))
		want_reads = want_writes = 0;
	if (is(&f, "begin-short") || is(&f, "begin-eintr") || is(&f, "interrupt")) {
		want_reads = 0; want_writes = 1;
	}
	if (is(&f, "bad-errno") || is(&f, "bad-return")) want_writes = 1;
	errno = ERANGE;
	result = nv_stop_run((int)getpid(), 456, &abi, &ops, &f, is(&f, "interrupt"));
	if (errno != ERANGE || f.order_error || f.stops != want_stops ||
	    f.asserts != want_asserts || f.reads != want_reads || f.writes != want_writes ||
	    f.pauses != (is(&f, "interrupt") ? 1 : 0))
		return 99;
	return result;
}
