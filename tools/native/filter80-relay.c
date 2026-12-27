/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Disposable OpenBSD clone only. Exercise the pinned stock commission()
 * with a held clone root and a waiting child. No installer main, disk,
 * mount, package installation, production enrollment or service launch.
 */
#include <sys/stat.h>
#include <unistd.h>

static int lab_exec(const char *, char *const [], char *const []);
#define BW_LAUNCH_RELAY
#define main unused_installer
#define execve lab_exec
#include "stock_supervisor.c"
#undef execve
#undef main

static int
lab_exec(const char *path, char *const args[], char *const env[])
{
    char *const fixture[] = {"/bin/sh", "/root/stock-setup.sh", NULL};

    if (strcmp(path, "/install.site") || strcmp(args[0], path) || args[1])
        _exit(78);
    return execve(fixture[0], fixture, env);
}

/* The installer entry cannot select any device, set or hook here. */
int bw_stock_target_open(struct bw_stock_target *t) { (void)t; return -1; }
int bw_stock_target_close(struct bw_stock_target *t) { (void)t; return -1; }
int bw_stock_sets(struct bw_stock_target *t) { (void)t; return -1; }
int bw_stock_site(struct bw_stock_target *t) { (void)t; return -1; }
int bw_stock_media_open(void) { return -1; }
int bw_stock_media_close(void) { return -1; }

int
bw_stock_target_current(const struct bw_stock_target *t)
{
    struct stat held, named;
    return t->owner != getpid() || t->root_fd < 3 ||
        fstat(t->root_fd, &held) || lstat("/", &named) ||
        !S_ISDIR(held.st_mode) || held.st_uid || held.st_gid ||
        (held.st_mode & 0022) || held.st_dev != named.st_dev ||
        held.st_ino != named.st_ino;
}

int
bw_stock_target_grant(struct bw_stock_target *t, int fd)
{
    char tag = 'T';
    struct iovec iov = {&tag, 1};
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } ctl = {0};
    struct msghdr m = {.msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = ctl.data, .msg_controllen = sizeof(ctl)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);

    if (t->grant_attempted++ || bw_stock_target_current(t))
        return -1;
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &t->root_fd, sizeof(int));
    return sendmsg(fd, &m, MSG_DONTWAIT | MSG_NOSIGNAL) != 1;
}

int
main(int argc, char **argv)
{
    struct bw_stock_target t = BW_STOCK_TARGET_INIT;
    int hold[2], status;
    (void)argv;

    if (argc != 1 || getuid() || geteuid() || !isatty(0) || !isatty(1) ||
        pipe2(hold, O_CLOEXEC))
        return 78;
    alarm(100);
    pid_t waiter = fork();
    if (!waiter) {
        char byte;
        close(hold[1]);
        _exit(read(hold[0], &byte, 1) == 0 ? 0 : 78);
    }
    if (waiter < 0)
        return 78;
    close(hold[0]);
    t.owner = getpid();
    t.root_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int ok = !commission(&t, waiter) && t.grant_attempted == 1 &&
        !bw_stock_target_current(&t);
    if (close(hold[1]) || wait_install(waiter, &status, 0) != 1 ||
        !WIFEXITED(status) || WEXITSTATUS(status) || close(t.root_fd) || !ok)
        return 78;
    puts("NV_BOUND_COMPLETE");
    return 0;
}
