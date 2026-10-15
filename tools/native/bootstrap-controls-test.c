/* SPDX-License-Identifier: BSD-3-Clause */
/* Actual host FD/read/Exec fixture. Hash/authentication/clock expectations are
 * synthetic. Never a native entry or successful native guard substitute. */
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>
#include "bootstrap-controls.h"
static const char model_source_digest[65]="326b2162cd936893fa0445e898a540c36088804766680b02fbe92ad5dae8964c";
struct model {const char *mode;struct nv_boot_controls controls;struct nv_boot_capsule expected;unsigned guards,digests;struct nv_boot_control_ops *original_ops;};
static int model_guard(void *arg) {
 struct model *m=arg;m->guards++;
 if(m->guards==1&&strcmp(m->mode,"mutate-expected")==0)m->expected.ordinal++;
 if(m->guards==1&&strcmp(m->mode,"mutate-ops")==0)m->original_ops->digest=NULL;
 if(strcmp(m->mode,"guard-before")==0||
  (strcmp(m->mode,"guard-after-read")==0&&m->controls.read_attempted)){errno=EACCES;return -1;}
 return 0;
}
/* Compare actual held bytes with independently fixed model literals. Returning
 * synthetic hex here is NOT a SHA256 implementation or installation authority. */
static int model_digest(void *arg,int fd,off_t size,char out[65]) {
 struct model *m=arg;char bytes[32];const char *wanted=fd==10?"model source\n":"model image\n";
 m->digests++;
 if((fd!=10&&fd!=12)||size!=(off_t)strlen(wanted)||pread(fd,bytes,(size_t)size,0)!=size||memcmp(bytes,wanted,(size_t)size)!=0)return -1;
 memcpy(out,fd==10?model_source_digest:m->expected.image,65);
 if(strcmp(m->mode,"bad-digest")==0)out[0]=out[0]=='a'?'b':'a';
 return 0;
}
static int change(const char *name,int append,int restore) {
 int fd=openat(4,name,O_WRONLY|(append?O_APPEND:0));struct stat before;struct timespec times[2];
 if(fd<0||fstat(fd,&before)!=0)return -1;
 if(write(fd,"X",1)!=1)return -1;
#if defined(__APPLE__) && defined(_POSIX_C_SOURCE) && !defined(_DARWIN_C_SOURCE)
 times[0].tv_sec=before.st_atime;times[0].tv_nsec=before.st_atimensec;
 times[1].tv_sec=before.st_mtime;times[1].tv_nsec=before.st_mtimensec;
#elif defined(__APPLE__)
 times[0]=before.st_atimespec;times[1]=before.st_mtimespec;
#else
 times[0]=before.st_atim;times[1]=before.st_mtim;
#endif
 if(restore&&futimens(fd,times)!=0)return -1;
 return close(fd);
}
int main(int argc,char **argv) {
 struct model m;struct nv_boot_control_ops ops={model_guard,model_digest};
 char data[NV_BOOT_CAPSULE_MAX+1];size_t length;int result;struct nv_boot_control_report report;
 if(argc!=2)return 90;
 if(strcmp(argv[1],"exec-child")==0) {
  for(int fd=3;fd<=12;fd++){errno=0;if(fcntl(fd,F_GETFD)!=-1||errno!=EBADF)return 91;}
  return printf("EXEC_CLOSED\t1\n")>0?0:92;
 }
 memset(&m,0,sizeof(m));m.mode=argv[1];m.original_ops=&ops;
 length=fread(data,1,sizeof(data),stdin);
 if(ferror(stdin)||nv_boot_capsule_parse(data,length,&m.expected))return 93;
 for(int fd=4;fd<=10;fd++)if(fcntl(fd,F_SETFD,FD_CLOEXEC)!=0)return 94;
 if(strcmp(m.mode,"parent")==0)m.expected.parent++;
 if(strcmp(m.mode,"wrong-inherited-flags")==0&&fcntl(11,F_SETFD,FD_CLOEXEC)!=0)return 95;
 result=nv_boot_controls_init(&m.controls,&m.expected,model_source_digest,geteuid(),&ops,&m);
 if(result==0) {
  if(strcmp(m.mode,"changed-capsule")==0&&change("capsule",0,0)!=0)return 96;
  if(strcmp(m.mode,"restored-capsule")==0&&change("capsule",0,1)!=0)return 96;
  if(strcmp(m.mode,"append-capsule")==0&&change("capsule",1,0)!=0)return 96;
  if(strcmp(m.mode,"changed-image")==0&&change("image",0,1)!=0)return 96;
  if(strcmp(m.mode,"changed-source")==0&&change("supervisor.c",0,1)!=0)return 96;
  result=nv_boot_controls_verify(&m.controls);
 }
 if(strcmp(m.mode,"exec")==0&&result==0) {
  if(fcntl(11,F_GETFD)!=FD_CLOEXEC||fcntl(12,F_GETFD)!=FD_CLOEXEC)return 97;
  execl(argv[0],argv[0],"exec-child",(char *)NULL);return 98;
 }
 if(result) {
  unsigned before=m.guards;
  if(!m.controls.failed||nv_boot_controls_verify(&m.controls)!=1||m.guards!=before||
   nv_boot_controls_init(&m.controls,&m.expected,model_source_digest,geteuid(),&ops,&m)!=1)return 99;
 }
 nv_boot_controls_report(&m.controls,&report);
 if(report.failed!=m.controls.failed||report.original_length!=m.controls.original_length||memcmp(report.original,m.controls.original,report.original_length)!=0)return 102;
 if(m.controls.original_set&&fwrite(m.controls.original,1,m.controls.original_length,stdout)!=m.controls.original_length)return 100;
 if(fprintf(stderr,"CONTROL_TEST\t%d\t%d\t%zu\t%zu\t%d\t%u\t%u\t%d\t%" PRId64 "\t%d\t%d\t%d\n",result,m.controls.failed,m.controls.original_length,m.controls.last_length,m.controls.truncated,m.guards,m.digests,m.controls.read_attempted,m.controls.read_result,m.controls.read_errno,m.controls.guard_result,m.controls.guard_errno)<0)return 101;
 return result?1:0;
}
