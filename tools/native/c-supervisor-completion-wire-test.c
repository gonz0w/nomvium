/* SPDX-License-Identifier: BSD-3-Clause */
/* Host transport/fault fixture only; no OpenBSD/native authority. */
#define NV_COMPLETION_TEST_ENTRY nv_existing_completion_model_main
#include "c-supervisor-completion-test.c"
#undef NV_COMPLETION_TEST_ENTRY
#include "c-supervisor-completion-wire.h"
struct wire_model { const char *mode;unsigned writes; };
static ssize_t wire_write(void *ctx,const char *bytes,size_t count) {
 struct wire_model *m=ctx;(void)bytes;m->writes++;errno=EINTR;
 if(strcmp(m->mode,"short")==0)return (ssize_t)count-1;
 if(strcmp(m->mode,"zero")==0)return 0;
 if(strcmp(m->mode,"overcount")==0)return (ssize_t)count+1;
 if(strcmp(m->mode,"eintr")==0)return -1;
 return (ssize_t)count;
}
int main(int argc,char **argv) {
 struct nv_co_completion_record r;struct nv_cw_encoding encoded;
 struct nv_co_publication published;struct wire_model m;
 const char *mode;size_t cap=NV_CO_METADATA_MAX;
 if(argc!=2)return 90;
 mode=argv[1];memset(&r,0,sizeof(r));m.mode=mode;m.writes=0;
 if(strcmp(mode,"extremes")==0) {
  r.diagnostic=INT32_MIN;r.native_result=INT32_MAX;
  r.binding.outer=INT32_MAX;r.binding.uid=UINT32_MAX;
  r.binding.exec_end_ns=UINT64_MAX;r.binding.filter=INT32_MIN;
  r.binding.exit_note=UINT32_MAX;r.capsule.child_euid=UINT32_MAX;r.capsule.stage_end=UINT64_MAX;
  r.owner.observe.status=INT32_MIN;r.owner.observe.raw=UINT32_MAX;
  r.owner.observe.events=UINT32_MAX;
  r.owner.observe.event[0].ident=UINT64_MAX;r.owner.observe.event[0].data=INT64_MIN;
  r.owner.observe.event[1].data=INT64_MAX;r.owner.observe.event[1].token=INT32_MIN;
  r.controls.hash_offset=INT64_MIN;r.controls.hash_wanted=INT64_MAX;
  r.controls.hash_result=-1;r.controls.hash_reads=UINT64_MAX;r.controls.hash_bytes=UINT64_MAX;
  r.controls.read_result=INT64_MIN;
  r.controls.original_length=r.controls.last_length=SIZE_MAX;
  r.controls.original_retained=sizeof(r.controls.original);r.controls.last_retained=sizeof(r.controls.last);
  r.original_prefix=sizeof(r.controls.original);r.last_prefix=sizeof(r.controls.last);
  for(size_t i=0;i<65;i++){r.binding.artifact[i]=(char)(255-i);r.capsule.vm[i]=(char)i;r.controls.observed_image[i]=(char)128;}
  for(size_t i=0;i<sizeof(r.controls.original);i++){r.controls.original[i]=(char)(i%256);r.controls.last[i]=(char)(255-i%256);}
 }
 if(strcmp(mode,"cap")==0)cap=1;
 if(strcmp(mode,"prefix")==0)r.original_prefix=1;
 if(strcmp(mode,"golden")==0||strcmp(mode,"extremes")==0) {
  if(nv_co_wire_encode(&r,cap,&encoded)||fwrite(encoded.bytes,1,encoded.length,stdout)!=encoded.length)return 91;
  return 0;
 }
 if(strcmp(mode,"short")&&strcmp(mode,"zero")&&strcmp(mode,"overcount")&&strcmp(mode,"eintr")&&strcmp(mode,"cap")&&strcmp(mode,"prefix"))return 92;
 nv_co_wire_publish(&r,cap,wire_write,&m,&published);
 if(published.complete)return 93;
 if(strcmp(mode,"cap")==0||strcmp(mode,"prefix")==0) {
  if(m.writes||published.attempted||published.error!=EINVAL)return 94;
 } else if(m.writes!=1||published.attempted!=1||published.expected==0||published.error!=EINTR)return 95;
 printf("WIRE_FAULT\t%u\t%d\t%d\t%d\t%" PRIu64 "\t%" PRId64 "\n",m.writes,published.attempted,published.complete,published.error,published.expected,published.result);
 return 0;
}
