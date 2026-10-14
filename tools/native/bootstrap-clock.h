/* SPDX-License-Identifier: BSD-3-Clause */
/* Inert local sample only; its caller must authenticate source/image/ABI/owner. */
#ifndef NOMVIUM_BOOTSTRAP_CLOCK_H
#define NOMVIUM_BOOTSTRAP_CLOCK_H
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <time.h>
static inline int nv_boot_clock_record(char *out,size_t capacity) {
 struct timespec t;int result,saved,ambient=errno,n;uint64_t ns;
 if(out==NULL||capacity<512)return -1;
 result=clock_gettime(CLOCK_MONOTONIC,&t);saved=errno;
 if(result!=0)n=snprintf(out,capacity,"NV_BOOT_CLOCK\t1\t%jd\t%d\t%d\t%d\t-\t-\t-\n",(intmax_t)getpid(),(int)CLOCK_MONOTONIC,result,saved);
 else {
  if(t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000||(uint64_t)t.tv_sec>(UINT64_MAX-(uint64_t)t.tv_nsec)/UINT64_C(1000000000)){errno=ambient;return -1;}
  ns=(uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
  n=snprintf(out,capacity,"NV_BOOT_CLOCK\t1\t%jd\t%d\t0\t0\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\n",(intmax_t)getpid(),(int)CLOCK_MONOTONIC,(uint64_t)t.tv_sec,(uint64_t)t.tv_nsec,ns);
 }
 errno=ambient;return n>0&&(size_t)n<capacity?n:-1;
}
#endif
