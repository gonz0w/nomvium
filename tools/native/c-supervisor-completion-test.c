/* SPDX-License-Identifier: BSD-3-Clause */
/* Shared owner/completion models. Native authority, inner operations, hashes,
 * clocks and publication encoding remain synthetic. Host outer stop is separate. */
#define main nv_existing_owner_model_main
#include "c-supervisor-owner-test.c"
#undef main
#include <signal.h>
#include "portable-test-guardian.h"
#include "c-supervisor-completion.h"
struct completion_model {
 struct model engine; /* Existing independent fixed inner model. */
 const char *mode;char *history;size_t length;
 struct nv_co_input binding;struct nv_boot_capsule capsule;
 struct nv_boot_control_report controls;struct nv_co_completion_record published;
 const struct nv_co_completion_record *exposed;struct nv_co_publication *exposed_publication;
 struct nv_co_completion_ops *original_ops;
 uint64_t clock;unsigned guards,publishes,writes,stops;
};
static ssize_t history_write(void *ctx,const char *b,size_t n) {
 struct completion_model *m=ctx;
 if(n>NV_CO_BYTES-m->length)return -1;
 memcpy(m->history+m->length,b,n);m->length+=n;return (ssize_t)n;
}
static uint64_t completion_now(void *ctx) {
 struct completion_model *m=ctx;
 if(strcmp(m->mode,"clock-zero")==0)return 0;
 return m->clock;
}
static int completion_guard(void *ctx) {
 struct completion_model *m=ctx;m->guards++;
 if(m->guards==1&&strcmp(m->mode,"mutate-inputs")==0){m->binding.ordinal++;m->capsule.ordinal++;m->controls.failed=1;m->original_ops->stop=NULL;}
 if(m->guards==1&&strcmp(m->mode,"guard-denied")==0){errno=EACCES;return -1;}
 if(m->publishes&&strcmp(m->mode,"publish-repair")==0){m->exposed_publication->expected=1;}
 if(m->publishes&&strcmp(m->mode,"late-guard-denied")==0){errno=EACCES;return -1;}
 if(m->publishes&&strcmp(m->mode,"late-mutation")==0)((struct nv_co_completion_record *)(void *)m->exposed)->controls.used=0;
 errno=99;return 0;
}
static void completion_publish(void *ctx,const struct nv_co_completion_record *r,size_t cap,struct nv_co_publication *out) {
 struct completion_model *m=ctx;m->publishes++;m->published=*r;m->exposed=r;m->exposed_publication=out;
 out->attempted=out->complete=1;out->expected=1;out->result=1;out->error=77;
 if(strcmp(m->mode,"publish-mutation")==0)((struct nv_co_completion_record *)(void *)r)->owner.observe.status=0;
 if(strcmp(m->mode,"publish-short")==0||strcmp(m->mode,"publish-repair")==0){out->expected=2;return;}
 if(strcmp(m->mode,"publish-empty")==0){out->expected=out->result=0;return;}
 if(strcmp(m->mode,"publish-error")==0){out->error=EINTR;out->result=-1;out->complete=0;return;}
 if(strcmp(m->mode,"publish-overflow")==0){out->expected=cap+1;out->result=(int64_t)cap+1;return;}
 if(strcmp(m->mode,"publish-late")==0)m->clock=UINT64_C(10001000000);
 if(strcmp(m->mode,"publish-rollback")==0)m->clock--;
 if(strcmp(m->mode,"actual-stop")==0){static const char marker[]="PUBLICATION_MODEL\t1\n";out->expected=sizeof(marker)-1;out->result=write(1,marker,sizeof(marker)-1);out->error=errno;out->complete=out->result==(int64_t)out->expected;return;}
 return; /* Model acknowledgment, NOT a native serialization. */
}
static ssize_t completion_write(void *ctx,const char *b,size_t n) {
 struct completion_model *m=ctx;m->writes++;
 if(strcmp(m->mode,"write-short")==0)return (ssize_t)n-1;
 if(strcmp(m->mode,"write-error")==0){errno=EIO;return -1;}
 if(strcmp(m->mode,"write-late")==0)m->clock=UINT64_C(10001000000);
 if(strcmp(m->mode,"write-mutation")==0)((struct nv_co_completion_record *)(void *)m->exposed)->controls.failed=1;
 if(strcmp(m->mode,"actual-stop")==0)return write(1,b,n);
 errno=66;return (ssize_t)n;
}
static int completion_stop(void *ctx) {
 struct completion_model *m=ctx;m->stops++;
 if(strcmp(m->mode,"actual-stop")==0){if(nv_test_guardian_start()!=0)return -1;return kill(getpid(),SIGSTOP);}
 if(strcmp(m->mode,"stop-error")==0){errno=EPERM;return -1;}
 errno=55;return 0; /* Returning models unexpected resume, never success. */
}
#ifndef NV_COMPLETION_TEST_ENTRY
#define NV_COMPLETION_TEST_ENTRY main
#endif
int NV_COMPLETION_TEST_ENTRY(int argc,char **argv) {
 struct completion_model m;struct nv_co_report owner;struct nv_boot_controls control={0};
 struct nv_co_ops inner={now,guard,call,history_write,pause_model};
 struct nv_co_completion_ops ops={completion_now,completion_guard,completion_publish,completion_write,completion_stop};
 struct nv_co_completion_report out={0};char data[NV_BOOT_CAPSULE_MAX+1],source[65];size_t n;int result,diagnostic;
 if(argc!=3)return 99;
 memset(&m,0,sizeof(m));m.mode=argv[1];m.original_ops=&ops;
 #ifdef NV_COMPLETION_TEST_CAPSULE
 {static const unsigned char embedded[]=NV_COMPLETION_TEST_CAPSULE;n=sizeof(embedded);if(n>sizeof(data))return 98;memcpy(data,embedded,n);}
#else
 n=fread(data,1,sizeof(data),stdin);if(ferror(stdin))return 98;
#endif
 if(nv_boot_capsule_parse(data,n,&m.capsule))return 98;
 diagnostic=strcmp(argv[2],"diagnostic")==0;
 if(!diagnostic&&strcmp(argv[2],"ordinary")!=0)return 97;
 m.history=malloc(NV_CO_BYTES);if(m.history==NULL)return 96;
 m.binding.outer=456;m.binding.ordinal=m.capsule.ordinal;m.binding.job=m.capsule.job;
 m.binding.kind=m.binding.job==4||m.binding.job==11||m.binding.job==12?2:1;
 m.binding.uid=m.capsule.child_euid;m.binding.version=2;m.binding.start_ns=1000000;m.binding.exec_end_ns=m.capsule.exec_end;
 m.binding.chld=20;m.binding.exited=1;m.binding.killed=2;m.binding.dumped=3;m.binding.stop_signal=19;
 m.binding.eintr=4;m.binding.eagain=35;m.binding.echild=10;m.binding.esrch=3;m.binding.filter=-5;
 m.binding.receipt_flags=16384;m.binding.event_flags=3;m.binding.exec_note=1;m.binding.exit_note=2;
 memcpy(m.binding.artifact,m.capsule.image,65);memcpy(m.binding.vector,m.capsule.vector,65);memcpy(m.binding.input,m.capsule.source,65);
 memset(source,'d',64);source[64]='\0';
 m.engine.qualification=m.binding.job!=4&&m.binding.job!=12;m.engine.job=m.binding.job;
 result=nv_co_run(&m.binding,&inner,&m,&owner);m.clock=owner.last;
 if(m.length!=owner.bytes||m.length==0)return 95;
 control.used=control.live=control.original_set=control.read_attempted=control.guard_attempted=control.digest_attempted=control.hash_attempted=control.hash_complete=1;
 control.original_length=control.last_length=n;control.read_result=(int64_t)n;
 control.digest_fd=control.hash_fd=12;control.hash_reads=1;control.hash_bytes=control.hash_wanted=control.hash_result=12;
 memcpy(control.original,data,n);memcpy(control.last,data,n);
 memcpy(control.observed_image,m.binding.artifact,65);memcpy(control.observed_source,source,65);
 if(strcmp(m.mode,"oversize-control")==0)control.original_length=SIZE_MAX;
 nv_boot_controls_report(&control,&m.controls);
 if(strcmp(m.mode,"oversize-control")==0&&(!m.controls.truncated||m.controls.original_length!=SIZE_MAX||m.controls.original_retained!=sizeof(m.controls.original)))return 94;
 if(strcmp(m.mode,"changed-capsule")==0)m.controls.last[0]='X';
 if(strcmp(m.mode,"control-failed")==0)m.controls.failed=1;
 if(strcmp(m.mode,"bad-raw-prefix")==0)m.controls.original_retained=SIZE_MAX;
 if(strcmp(m.mode,"bad-hash")==0)m.controls.hash_complete=0;
 if(strcmp(m.mode,"wrong-image")==0)m.controls.observed_image[0]^=1;
 if(strcmp(m.mode,"lost")==0)owner.lost=1;
 if(strcmp(m.mode,"history-failed")==0)owner.history_failed=1;
 if(strcmp(m.mode,"kill-failed")==0)owner.kill.result=-1;
 if(strcmp(m.mode,"invented-summary")==0){owner.summary=1;owner.observe.pid=owner.observe.signo=0;}
 if(strcmp(m.mode,"bad-count")==0)owner.calls=owner.seq+1;
 if(strcmp(m.mode,"native-disagrees")==0)result=!result;
 if(strcmp(m.mode,"expired")==0)m.clock=m.capsule.stage_end;
 if(strcmp(m.mode,"short-stage")==0)m.capsule.stage_end=m.clock;
 if(strcmp(m.mode,"overflow-start")==0)m.binding.start_ns=UINT64_MAX-1;
 if(strcmp(m.mode,"missing-publisher")==0)ops.publish=NULL;
 errno=123;
 if(nv_co_complete(&m.binding,&m.capsule,source,&owner,&m.controls,result,diagnostic,&ops,&m,&out)!=1||errno!=123)return 93;
 if(strcmp(m.mode,"actual-stop")==0)return 92; /* Unexpected resume/stop error. */
 {unsigned calls=m.guards+m.publishes+m.writes+m.stops;
  if(nv_co_complete(&m.binding,&m.capsule,source,&owner,&m.controls,result,diagnostic,&ops,&m,&out)!=1||calls!=m.guards+m.publishes+m.writes+m.stops)return 91;}
 if(m.publishes&&(m.published.binding.ordinal!=1||m.published.owner.failed!=owner.failed))return 90;
 if(strcmp(m.mode,"invented-summary")==0&&m.published.summary_length!=0)return 89;
 if(strcmp(m.mode,"publish-repair")==0&&(!out.changed||out.publication.expected!=2||out.publication.result!=1))return 89;
 if(out.guard_steps>5)return 89;
 if(m.stops) {
  unsigned expected=m.writes?5:3;
  if(out.guard_steps!=expected||out.steps[0].point!=1||out.steps[expected-1].point!=5||!out.stop_returned)return 88;
  for(unsigned i=0;i<expected;i++)if(!out.steps[i].before_attempted||!out.steps[i].guard_attempted||!out.steps[i].after_attempted||out.steps[i].guard_result!=0)return 87;
 }
 if(strcmp(m.mode,"clock-zero")==0&&(out.steps[0].before!=0||!out.steps[0].before_attempted||out.steps[0].guard_attempted))return 86;
 if(strcmp(m.mode,"guard-denied")==0&&(out.steps[0].guard_result!=-1||out.steps[0].guard_errno!=EACCES||!out.steps[0].after_attempted))return 85;
 if(strcmp(m.mode,"publish-rollback")==0&&(out.steps[1].before!=m.clock||out.steps[1].guard_attempted||!out.steps[1].before_attempted))return 84;
 if(strcmp(m.mode,"stop-error")==0&&(out.stop_result!=-1||out.stop_errno!=EPERM))return 83;
 if(strcmp(m.mode,"publish-short")==0&&(m.publishes!=1||out.publication.expected!=2||out.published!=1))return 82;

 printf("COMPLETION_MODEL\t%d\t%d\t%u\t%u\t%u\t%d\t%d\t%d\t%d\t%" PRId64 "\t%" PRId64 "\t%d\t%d\t%zu\n",
 out.used,out.failed,m.publishes,m.writes,m.stops,out.changed,out.clock_failed,out.stop_returned,out.publish_errno,out.published,out.summary_result,owner.failed,owner.observe.status,m.published.original_prefix);
 free(m.history);return 0;
}
