/* SPDX-License-Identifier: BSD-3-Clause */
#ifndef NOMVIUM_ENTRY_SYSTEM_FIXTURE_H
#define NOMVIUM_ENTRY_SYSTEM_FIXTURE_H
/* Compile-time interception only. Never included by a production build. */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <fcntl.h>
int nv_fixture_fstat(int, struct stat *);
int nv_fixture_getsockopt(int, int, int, void *, socklen_t *);
int nv_fixture_closefrom(int);
int nv_fixture_fcntl(int, int, ...);
#undef fstat
#define fstat nv_fixture_fstat
#define getsockopt nv_fixture_getsockopt
#define closefrom nv_fixture_closefrom
#define fcntl nv_fixture_fcntl
#define NV_ENTRY_DESCRIPTOR_TEST 1
#endif
