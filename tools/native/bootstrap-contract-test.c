/* SPDX-License-Identifier: BSD-3-Clause */
/* Host-only syntax/arithmetic fixture; supplies no native authentication. */
#include <stdio.h>
#include "bootstrap-capsule.h"
#include <time.h>
#include <errno.h>
static int clock_mode;
static int nv_test_clock(clockid_t id,struct timespec *t) {
 if(clock_mode==1){errno=EINVAL;return -1;}
 if(clock_mode==2){t->tv_sec=-1;t->tv_nsec=0;return 0;}
 if(clock_mode==3){t->tv_sec=1;t->tv_nsec=1000000000;return 0;}
 return clock_gettime(id,t);
}
#define clock_gettime nv_test_clock
#include "bootstrap-clock.h"
#undef clock_gettime
#include "bootstrap-registry.h"
int main(int argc,char **argv) {
 char input[NV_BOOT_CAPSULE_MAX+1];struct nv_boot_capsule capsule;size_t n;
 if(argc==2&&(strcmp(argv[1],"clock")==0||strcmp(argv[1],"clock-failure")==0||strcmp(argv[1],"clock-negative")==0||strcmp(argv[1],"clock-denormal")==0)) {
  clock_mode=strcmp(argv[1],"clock-failure")==0?1:strcmp(argv[1],"clock-negative")==0?2:strcmp(argv[1],"clock-denormal")==0?3:0;
  int length=nv_boot_clock_record(input,sizeof(input));
  return length>0&&fwrite(input,1,(size_t)length,stdout)==(size_t)length?0:1;
 }
 if(argc==3&&strcmp(argv[1],"vector")==0) {
  uint64_t job;if(nv_boot_decimal(argv[2],12,&job)||job<1)return 1;
  for(unsigned i=0;nv_boot_vectors[job-1][i]!=NULL;i++)if(printf("%s\n",nv_boot_vectors[job-1][i])<0)return 1;
  return 0;
 }
 if(argc!=1)return 1;
 n=fread(input,1,sizeof(input),stdin);
 if(ferror(stdin)||nv_boot_capsule_parse(input,n,&capsule))return 1;
 if(printf("CAPSULE\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%" PRIu32 "\t%" PRIu64 "\t%" PRIu64 "\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",capsule.role,capsule.job,capsule.ordinal,capsule.parent,capsule.target,capsule.phase,capsule.child_present,capsule.child_euid,capsule.exec_end,capsule.stage_end,capsule.image,capsule.source,capsule.vector,capsule.inputs,capsule.namespace_id,capsule.abi,capsule.vm)<0)return 1;
 return 0;
}
