/* SPDX-License-Identifier: BSD-3-Clause */
/* Exact shared codec with explicitly synthetic layout/typedef/selector values. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "stop-wait-abi.h"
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
	uint32_t facts[NV_WAIT_ABI_FACTS] = {0};
	struct nv_wait_abi_result report;
	struct fixture f;
	nv_wait_abi_writer writer = fixture_write;
	const uint32_t *input = facts;
	struct nv_wait_abi_result *out = &report;
	int i, status, invalid;
	if (argc != 2) return 99;
	f.mode = argv[1]; f.writes = 0;
	facts[NV_WAIT_ABI_CHAR_BITS] = 8;
	facts[NV_WAIT_ABI_INT_BITS] = 32;
	facts[NV_WAIT_ABI_INT_SIGNED] = 1;
	facts[NV_WAIT_ABI_PID_T_BITS] = 32;
	facts[NV_WAIT_ABI_PID_T_SIGNED] = 1;
	facts[NV_WAIT_ABI_UID_T_BITS] = 32;
	facts[NV_WAIT_ABI_UID_T_SIGNED] = 0;
	facts[NV_WAIT_ABI_ID_T_BITS] = 32;
	facts[NV_WAIT_ABI_ID_T_SIGNED] = 0;
	facts[NV_WAIT_ABI_IDTYPE_T_BITS] = 32;
	facts[NV_WAIT_ABI_IDTYPE_T_SIGNED] = 0;
	facts[NV_WAIT_ABI_SIGINFO_BYTES] = 256;
	facts[NV_WAIT_ABI_INFO_PID_OFFSET] = 0;
	facts[NV_WAIT_ABI_INFO_PID_BYTES] = 4;
	facts[NV_WAIT_ABI_INFO_PID_SIGNED] = 1;
	facts[NV_WAIT_ABI_INFO_SIGNO_OFFSET] = 8;
	facts[NV_WAIT_ABI_INFO_SIGNO_BYTES] = 4;
	facts[NV_WAIT_ABI_INFO_SIGNO_SIGNED] = 1;
	facts[NV_WAIT_ABI_INFO_UID_OFFSET] = 16;
	facts[NV_WAIT_ABI_INFO_UID_BYTES] = 4;
	facts[NV_WAIT_ABI_INFO_UID_SIGNED] = 0;
	facts[NV_WAIT_ABI_INFO_CODE_OFFSET] = 24;
	facts[NV_WAIT_ABI_INFO_CODE_BYTES] = 4;
	facts[NV_WAIT_ABI_INFO_CODE_SIGNED] = 1;
	facts[NV_WAIT_ABI_INFO_STATUS_OFFSET] = 32;
	facts[NV_WAIT_ABI_INFO_STATUS_BYTES] = 4;
	facts[NV_WAIT_ABI_INFO_STATUS_SIGNED] = 1;
	facts[NV_WAIT_ABI_P_PID] = 7;
	facts[NV_WAIT_ABI_CLD_EXITED] = 11;
	facts[NV_WAIT_ABI_CLD_KILLED] = 12;
	facts[NV_WAIT_ABI_CLD_DUMPED] = 13;
	facts[NV_WAIT_ABI_CLD_STOPPED] = 14;
	facts[NV_WAIT_ABI_CLD_TRAPPED] = 15;
	facts[NV_WAIT_ABI_CLD_CONTINUED] = 16;
	facts[NV_WAIT_ABI_SIGSTOP] = 51;
	facts[NV_WAIT_ABI_SIGCONT] = 52;
	facts[NV_WAIT_ABI_SIGKILL] = 53;
	facts[NV_WAIT_ABI_SIGCHLD] = 54;
	facts[NV_WAIT_ABI_WNOHANG] = 1;
	facts[NV_WAIT_ABI_WUNTRACED] = 2;
	facts[NV_WAIT_ABI_WCONTINUED] = 4;
	facts[NV_WAIT_ABI_WEXITED] = 8;
	facts[NV_WAIT_ABI_WNOWAIT] = 16;
	facts[NV_WAIT_ABI_WSTOPPED] = 2;
	facts[NV_WAIT_ABI_WTRAPPED] = 32;
	facts[NV_WAIT_ABI_ESRCH] = 61;
	facts[NV_WAIT_ABI_ECHILD] = 62;
	facts[NV_WAIT_ABI_EINTR] = 63;
	facts[NV_WAIT_ABI_STOP_RAW] = 123456;
	facts[NV_WAIT_ABI_STOP_STOPPED] = 1;
	facts[NV_WAIT_ABI_STOP_STOPSIG] = 51;
	facts[NV_WAIT_ABI_STOP_EXITED] = 0;
	facts[NV_WAIT_ABI_STOP_EXITSTATUS] = 51;
	facts[NV_WAIT_ABI_STOP_SIGNALED] = 0;
	facts[NV_WAIT_ABI_STOP_TERMSIG] = 127;
	facts[NV_WAIT_ABI_STOP_CONTINUED] = 0;
	facts[NV_WAIT_ABI_STOP_COREDUMP] = 0;
	facts[NV_WAIT_ABI_EXIT_ZERO_RAW] = 222;
	facts[NV_WAIT_ABI_EXIT_ZERO_STOPPED] = 0;
	facts[NV_WAIT_ABI_EXIT_ZERO_STOPSIG] = 0;
	facts[NV_WAIT_ABI_EXIT_ZERO_EXITED] = 1;
	facts[NV_WAIT_ABI_EXIT_ZERO_EXITSTATUS] = 0;
	facts[NV_WAIT_ABI_EXIT_ZERO_SIGNALED] = 0;
	facts[NV_WAIT_ABI_EXIT_ZERO_TERMSIG] = 0;
	facts[NV_WAIT_ABI_EXIT_ZERO_CONTINUED] = 0;
	facts[NV_WAIT_ABI_EXIT_ZERO_COREDUMP] = 0;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_RAW] = 333;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_STOPPED] = 0;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_STOPSIG] = 17;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_EXITED] = 1;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_EXITSTATUS] = 17;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_SIGNALED] = 0;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_TERMSIG] = 0;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_CONTINUED] = 0;
	facts[NV_WAIT_ABI_EXIT_SEVENTEEN_COREDUMP] = 0;
	facts[NV_WAIT_ABI_KILL_RAW] = 444;
	facts[NV_WAIT_ABI_KILL_STOPPED] = 0;
	facts[NV_WAIT_ABI_KILL_STOPSIG] = 0;
	facts[NV_WAIT_ABI_KILL_EXITED] = 0;
	facts[NV_WAIT_ABI_KILL_EXITSTATUS] = 0;
	facts[NV_WAIT_ABI_KILL_SIGNALED] = 1;
	facts[NV_WAIT_ABI_KILL_TERMSIG] = 53;
	facts[NV_WAIT_ABI_KILL_CONTINUED] = 0;
	facts[NV_WAIT_ABI_KILL_COREDUMP] = 0;
    if (!strcmp(f.mode, "wide")) for (i=0;i<NV_WAIT_ABI_FACTS;++i) facts[i]=UINT32_MAX;
    else if (!strcmp(f.mode, "zero")) memset(facts,0,sizeof(facts));
    else if (!strcmp(f.mode, "changed-constant")) facts[NV_WAIT_ABI_EINTR]=64;
    else if (!strcmp(f.mode, "unsigned-pid")) facts[NV_WAIT_ABI_PID_T_SIGNED]=0;
    else if (!strcmp(f.mode, "overlap")) facts[NV_WAIT_ABI_INFO_SIGNO_OFFSET]=0;
    else if (!strcmp(f.mode, "overflow-offset")) facts[NV_WAIT_ABI_INFO_PID_OFFSET]=UINT32_MAX;
    else if (!strcmp(f.mode, "distinct-layout")) for(i=12;i<27;i+=3) facts[i]+=16;
    else if (!strcmp(f.mode, "changed-raw")) facts[NV_WAIT_ABI_STOP_RAW]++;
    else if (!strcmp(f.mode, "wrong-stop")) facts[NV_WAIT_ABI_STOP_STOPSIG]=52;
	if (!strcmp(f.mode, "null-facts")) input = NULL;
	if (!strcmp(f.mode, "null-writer")) writer = NULL;
	if (!strcmp(f.mode, "null-result")) out = NULL;
	invalid = input == NULL || writer == NULL || out == NULL;
	errno = ERANGE;
	status = nv_wait_abi_run(input, writer, &f, out);
	if (errno != ERANGE || f.writes != (invalid ? 0 : 1)) return 99;
	if (invalid) {
		if (status != 1 || (out != NULL && (report.fault != NV_WAIT_ABI_INPUT || report.write_attempted || report.record_bytes))) return 99;
	} else {
		int failed = !strncmp(f.mode, "write-", 6);
		if (status != (failed ? 1 : 0) || report.fault != (failed ? NV_WAIT_ABI_WRITE : NV_WAIT_ABI_OK) || !report.write_attempted || report.record_bytes == 0 || report.record_bytes > NV_WAIT_ABI_BATCH_BYTES) return 99;
		if (failed) {
			ssize_t expected = !strcmp(f.mode, "write-eintr") ? -1 : !strcmp(f.mode, "write-zero") ? 0 : !strcmp(f.mode, "write-over") ? (ssize_t)report.record_bytes + 1 : !strcmp(f.mode, "write-invalid") ? -2 : (ssize_t)report.record_bytes - 1;
			if (report.write_return != expected || report.write_errno != (!strcmp(f.mode, "write-eintr") ? EINTR : EIO)) return 99;
		} else if (report.write_return != (ssize_t)report.record_bytes || report.write_errno != ERANGE) return 99;
	}
	return status;
}
