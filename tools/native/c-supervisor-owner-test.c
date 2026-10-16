/* SPDX-License-Identifier: BSD-3-Clause */
/* All inner calls, constants, time, identity and authority here are synthetic. */
#include <stdlib.h>
#include "c-supervisor-owner.h"
struct model { unsigned tick, count[14]; int mode, fail_op, fail_after, reservation, mutations, resumes, qualification, job; };
static uint32_t qualification_raw(int job){return job==2?4352:job==5||job==7?UINT32_MAX-255:job==9||job==10||job==11?9:0;}
static int qualification_status(int job){return job==2?17:job==3?256:job==5?-1:job==6?INT_MIN:job==7?INT_MAX:job==9?9:0;}
static uint64_t now(void *ctx){struct model *m=ctx;m->tick++;if(m->mode==13&&m->tick==5)return 1;return UINT64_C(1000000)*m->tick*(m->qualification&&(m->job==10||m->job==11)&&m->mode!=40?10:1);}
static int guard(void *ctx,enum nv_co_op op,int after,int reserve,int pid){
 struct model *m=ctx;(void)pid;
 if(reserve&&m->reservation)return -1;
 if(!reserve&&(int)op==m->fail_op&&after==m->fail_after){errno=13;return -1;}
 errno=99;return 0;
}
static void call(void *ctx,enum nv_co_op op,int pid,struct nv_co_value *v){
 struct model *m=ctx;m->count[op]++;v->result=0;v->error=99;
 switch(op){
 case NV_CO_PREFLIGHT:break;
 case NV_CO_FORK:v->result=m->mode==1?-1:m->mode==24?456:m->mode==25?1:123;v->error=m->mode==1?11:99;break;
 case NV_CO_STOP:v->result=123;v->raw_present=1;v->raw=4991;v->status=19;if(m->mode==12){v->terminal=1;v->raw=0;}break;
 case NV_CO_IDENTITY:v->parent=456;v->group=v->session=123;v->uid=0;break;
 case NV_CO_REGISTER:v->result=1;v->events=1;v->event[0]=(struct nv_co_event){123,-5,16384,0,0,1};break;
 case NV_CO_RESUME:m->resumes++;break;
 case NV_CO_EVENT:
  if(m->count[op]==1){v->result=1;v->events=1;v->event[0]=(struct nv_co_event){123,-5,0,3,0,1};}
  if(m->count[op]==1&&m->mode>=26&&m->mode<=30)v->event[0].data=m->mode==26?-256:m->mode==27?INT32_MIN:m->mode==28?(int64_t)UINT32_MAX:m->mode==29?(int64_t)INT32_MIN-1:(int64_t)UINT32_MAX+1;
  if(m->count[op]==1&&m->mode==8)v->event[0].fflags=2;
  if(m->count[op]==1&&m->mode==9)v->event[0].token=0;
  if(m->count[op]==1&&m->mode==21){v->result=2;v->events=2;v->event[0].fflags=1;v->event[1]=v->event[0];v->event[1].fflags=2;}
  break;
 case NV_CO_CHANNEL:if(m->mode==5){v->result=4;v->raw_present=1;v->raw=2;}break;
 case NV_CO_OBSERVE:v->info_present=1;v->pid=pid;v->signo=20;v->code=1;
  if(m->mode==2)v->status=256;
  if(m->mode==3){v->result=-1;v->error=10;v->info_present=0;}
  if(m->mode==4)v->pid++;
  if(m->mode==6)v->pid=v->signo=0;
  if(m->mode==10)v->uid=1;
  if(m->mode==16&&m->count[op]==1){v->result=-1;v->error=4;v->info_present=0;}
  if(m->mode==23)v->status=INT_MIN;
  if(m->mode==26)v->status=-1;
  if(m->mode==27)v->status=8388608;
  if(m->mode==28)v->status=INT_MAX;
  if(m->mode==31)v->uid=77;
  break;
 case NV_CO_KILL:m->mutations++;if(m->mode==7){v->result=-1;v->error=1;}break;
 case NV_CO_REAP:if(m->mode==26)v->raw=UINT32_MAX-255;if(m->mode==27)v->raw=UINT32_C(2147483648);if(m->mode==28)v->raw=UINT32_MAX;v->result=pid;v->raw_present=1;v->terminal=1;if(m->mode==17&&m->count[op]<4){v->result=0;v->raw_present=0;}if(m->mode==18){v->result=-1;v->error=10;v->raw_present=0;}break;
 case NV_CO_PID:case NV_CO_GROUP:v->result=-1;v->error=3;if(m->mode==19&&op==NV_CO_PID&&m->count[op]==1)v->result=0;if(m->mode==20&&op==NV_CO_GROUP)v->error=1;break;
 }
 if(m->qualification){
  if(op==NV_CO_EVENT&&m->count[op]==1){v->event[0].fflags=m->job>=10?1:3;v->event[0].data=m->job>=10?0:(m->job==5||m->job==7)?-256:(int64_t)qualification_raw(m->job);}
  if(op==NV_CO_OBSERVE){v->uid=m->job==8?77:0;v->code=m->job==9?2:1;v->status=qualification_status(m->job);if(m->job>=10)v->pid=v->signo=0;}
  if(op==NV_CO_REAP)v->raw=qualification_raw(m->job);
 }
}
static ssize_t sink(void *ctx,const char *s,size_t n){struct model *m=ctx;if(m->mode==6)return (ssize_t)n;return fwrite(s,1,n,stdout)==n?(ssize_t)n:-1;}
static void pause_model(void *ctx){(void)ctx;}
static void summary(const struct nv_co_report *r){char line[4096];int n=nv_co_summary(line,sizeof(line),r);if(n>0)(void)fwrite(line,1,(size_t)n,stderr);}
int main(int argc,char **argv){
 struct nv_co_input in={0};struct nv_co_ops ops={now,guard,call,sink,pause_model};struct nv_co_report r;struct model m={0};
 int expected=0,result;
 if(argc!=2&&argc!=3)return 99;
 in.outer=456;in.ordinal=1;in.job=NV_CO_ZERO;in.kind=1;in.chld=20;in.exited=1;in.killed=2;in.dumped=3;
 in.stop_signal=19;in.eintr=4;in.eagain=35;in.echild=10;in.esrch=3;in.filter=-5;in.receipt_flags=16384;in.event_flags=3;in.exec_note=1;in.exit_note=2;
 memset(in.artifact,'a',64);memset(in.vector,'b',64);memset(in.input,'c',64);
 if(argc==3){if(strlen(argv[2])!=64)return 99;memcpy(in.vector,argv[2],65);if(!nv_co_hex(in.vector))return 99;}
 if(strncmp(argv[1],"qual-",5)==0){
  static const char *const modes[10]={"qual-zero","qual-17","qual-alias","qual-negative","qual-minimum","qual-maximum","qual-uid","qual-signal","qual-pending","qual-compile-pending"};
  static const int jobs[10]={1,2,3,5,6,7,8,9,10,11};int found=0;
  for(unsigned i=0;i<10;i++)if(strcmp(argv[1],modes[i])==0){in.job=jobs[i];found=1;}
  if(strcmp(argv[1],"qual-pending-early")==0){in.job=10;m.mode=40;found=1;}
  if(!found||argc!=3)return 99;
  m.qualification=1;m.job=in.job;in.version=2;in.start_ns=1000000;in.kind=in.job==11?2:1;in.exec_end_ns=in.kind==2?UINT64_C(30001000000):UINT64_C(1001000000);in.uid=in.job==8?77:0;expected=in.job==1||in.job==8?0:1;
 }
 else if(strcmp(argv[1],"normal")==0){}
 else if(strcmp(argv[1],"fork-fail")==0){m.mode=1;expected=1;}
 else if(strcmp(argv[1],"alias")==0){m.mode=2;expected=1;}
 else if(strcmp(argv[1],"echild")==0){m.mode=3;expected=1;}
 else if(strcmp(argv[1],"foreign")==0){m.mode=4;expected=1;}
 else if(strcmp(argv[1],"exec-error")==0){m.mode=5;expected=1;}
 else if(strcmp(argv[1],"pending-cap")==0){m.mode=6;expected=1;}
 else if(strcmp(argv[1],"kill-error")==0){m.mode=7;expected=1;}
 else if(strcmp(argv[1],"compile-normal")==0){in.job=NV_CO_COMPILE;in.kind=2;}
 else if(strcmp(argv[1],"compile-cap")==0){in.job=NV_CO_COMPILE;in.kind=2;m.mode=6;expected=1;}
 else if(strcmp(argv[1],"missing-exec")==0){m.mode=8;expected=1;}
 else if(strcmp(argv[1],"foreign-event")==0){m.mode=9;expected=1;}
 else if(strcmp(argv[1],"wrong-uid")==0){m.mode=10;expected=1;}
 else if(strcmp(argv[1],"early-reap")==0){m.mode=12;expected=1;}
 else if(strcmp(argv[1],"clock-backward")==0){m.mode=13;expected=1;}
 else if(strcmp(argv[1],"eintr")==0){m.mode=16;expected=0;}
 else if(strcmp(argv[1],"late-reap")==0){m.mode=17;expected=0;}
 else if(strcmp(argv[1],"reap-echild")==0){m.mode=18;expected=1;}
 else if(strcmp(argv[1],"pid-pending")==0){m.mode=19;expected=0;}
 else if(strcmp(argv[1],"group-eperm")==0){m.mode=20;expected=1;}
 else if(strcmp(argv[1],"two-events")==0){m.mode=21;expected=0;}
 else if(strcmp(argv[1],"exit-min")==0){m.mode=23;expected=1;}
 else if(strcmp(argv[1],"self-pid")==0){m.mode=24;expected=1;}
 else if(strcmp(argv[1],"pid-one")==0){m.mode=25;expected=1;}
 else if(strcmp(argv[1],"reject-root-euid")==0){m.mode=32;in.version=2;in.start_ns=1000000;in.exec_end_ns=900000000;in.job=NV_CO_UID;in.uid=0;expected=1;}
 else if(strcmp(argv[1],"reject-nonroot-euid")==0){m.mode=33;in.version=2;in.start_ns=1000000;in.exec_end_ns=900000000;in.uid=77;expected=1;}
 else if(strcmp(argv[1],"v2-normal")==0){in.version=2;in.start_ns=1000000;in.exec_end_ns=900000000;}
 else if(strcmp(argv[1],"v2-late")==0){in.version=2;in.start_ns=1000000;in.exec_end_ns=2000000;expected=1;}
 else if(strcmp(argv[1],"negative-event")==0){m.mode=26;expected=1;}
 else if(strcmp(argv[1],"signed-min-event")==0){m.mode=27;expected=1;}
 else if(strcmp(argv[1],"unsigned-max-event")==0){m.mode=28;expected=1;}
 else if(strcmp(argv[1],"too-negative-event")==0){m.mode=29;expected=1;}
 else if(strcmp(argv[1],"too-wide-event")==0){m.mode=30;expected=1;}
 else if(strcmp(argv[1],"distinct-uid")==0){m.mode=31;in.version=2;in.start_ns=1000000;in.exec_end_ns=900000000;in.job=NV_CO_UID;in.uid=77;}
 else if(strcmp(argv[1],"reservation")==0){m.reservation=1;expected=1;}
 else if(strncmp(argv[1],"guard-",6)==0){m.fail_op=atoi(argv[1]+6);m.fail_after=0;expected=1;}
 else if(strncmp(argv[1],"after-",6)==0){m.fail_op=atoi(argv[1]+6);m.fail_after=1;expected=1;}
 else return 99;
 errno=88;result=nv_co_run(&in,&ops,&m,&r);
 if(m.mode==32||m.mode==33){if(result!=1||r.pid||r.calls||r.seq||r.bytes||m.resumes||m.mutations)return 91;return 1;}
 if(errno!=88||result!=expected||m.resumes>1||m.mutations>1)return 98;
 if((m.mode==3||m.mode==4||m.mode==10||m.mode==12||m.mode==13||m.reservation)&&m.mutations!=0)return 97;
 if(m.mode==6&&r.polls!=(in.kind==1?100U:3000U))return 96;
 if(m.mode>=26&&m.mode<=28&&(!r.observed||!r.clean||r.lost))return 93;
 if(m.mode>=29&&m.mode<=30&&r.observed)return 92;
 if(m.mode==2&&(!r.clean||r.observe.status!=256||r.reap.raw!=0))return 95;
 if(!result&&(!r.clean||r.lost||r.polls>(in.kind==1?100U:3000U)||!r.summary))return 94;
 if(m.mode!=6)summary(&r);
 return result;
}
