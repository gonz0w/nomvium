/* SPDX-License-Identifier: BSD-3-Clause */
/* Test fixtures only; never include in a native product/profile constructor. */
#ifndef NV_PORTABLE_TEST_GUARDIAN_H
#define NV_PORTABLE_TEST_GUARDIAN_H
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#if defined(NV_TEST_CHILD_LEDGER) && defined(NV_TEST_CHILD_SUITE)
static void
nv_test_guardian_expire(int sig)
{
 (void)sig;
 (void)kill(0, SIGKILL); /* Current kernel-held group; never adopt a numeric PID. */
 _exit(111);
}
static void
nv_test_child_event(const char *kind, pid_t pid, pid_t parent, pid_t group)
{
 int fd = open(NV_TEST_CHILD_LEDGER, O_WRONLY | O_APPEND);
 char row[384]; int n;
 if (fd == -1) nv_test_guardian_expire(0);
 n = snprintf(row, sizeof(row), "{\"Event\":\"%s\",\"ID\":\"%s\",\"PID\":%ld,\"Parent\":%ld,\"Group\":%ld,\"LifetimeSeconds\":10,\"WaitOwner\":\"init-after-group-cleanup\"}\n",
     kind, NV_TEST_CHILD_SUITE, (long)pid, (long)parent, (long)group);
 if (n < 1 || (size_t)n >= sizeof(row) || write(fd, row, (size_t)n) != n || fsync(fd) == -1) nv_test_guardian_expire(0);
 (void)close(fd);
}
static int
nv_test_guardian_start(void)
{
 static int lease = -1;
 int live[2], ready[2]; unsigned char ack; pid_t child;
 struct pollfd p;
 if (getpid() != getpgrp()) return -1;
 if (lease != -1) return -1;
 if (pipe(live) == -1) return -1;
 if (pipe(ready) == -1) { close(live[0]); close(live[1]); return -1; }
 nv_test_child_event("session-started", getpid(), getppid(), getpgrp());
 child = fork();
 if (child == -1) { close(live[0]); close(live[1]); close(ready[0]); close(ready[1]); return -1; }
 if (child == 0) {
  close(live[1]); close(ready[0]);
  if (signal(SIGALRM, nv_test_guardian_expire) == SIG_ERR) nv_test_guardian_expire(0);
  alarm(10); /* Independent of the stopped parent's timers and callbacks. */
  nv_test_child_event("guardian-started", getpid(), getppid(), getpgrp());
  ack = 1;
  if (write(ready[1], &ack, 1) != 1) nv_test_guardian_expire(0);
  close(ready[1]);
  p.fd = live[0]; p.events = POLLIN; p.revents = 0;
  (void)poll(&p, 1, 10000); /* Parent EOF, error or deadline all fail closed. */
  nv_test_guardian_expire(0);
 }
 close(live[0]); close(ready[1]);
 p.fd = ready[0]; p.events = POLLIN; p.revents = 0;
 if (poll(&p, 1, 2000) != 1 || read(ready[0], &ack, 1) != 1 || ack != 1) nv_test_guardian_expire(0);
 close(ready[0]); lease = live[1];
 if (fcntl(lease, F_SETFD, FD_CLOEXEC) == -1) nv_test_guardian_expire(0);
 return 0;
}
#else
/* Standalone models do not self-stop. A real stop must have explicit tracking. */
static int nv_test_guardian_start(void) { return -1; }
#endif
#endif
