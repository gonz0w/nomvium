/* SPDX-License-Identifier: BSD-3-Clause */
/* Private research capability. Native admission is an independent prerequisite. */
#ifndef NOMVIUM_C_SUPERVISOR_OWNER_H
#define NOMVIUM_C_SUPERVISOR_OWNER_H
#include <sys/types.h>
#include <stdint.h>
#include <inttypes.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#define NV_CO_ROWS 16000U
#define NV_CO_BYTES 8200192U
#define NV_CO_NS UINT64_C(1000000000)
enum nv_co_op { NV_CO_PREFLIGHT=1, NV_CO_FORK, NV_CO_STOP, NV_CO_IDENTITY,
 NV_CO_REGISTER, NV_CO_RESUME, NV_CO_EVENT, NV_CO_CHANNEL, NV_CO_OBSERVE,
 NV_CO_KILL, NV_CO_REAP, NV_CO_PID, NV_CO_GROUP };
enum nv_co_job { NV_CO_ZERO=1, NV_CO_NONZERO, NV_CO_ALIAS, NV_CO_COMPILE,
 NV_CO_NEGATIVE, NV_CO_MINIMUM, NV_CO_MAXIMUM, NV_CO_UID, NV_CO_SIGNAL,
 NV_CO_PENDING, NV_CO_COMPILE_PENDING, NV_CO_PROBE };
struct nv_co_event { uint64_t ident; int filter; unsigned flags, fflags; int64_t data; int token; };
struct nv_co_value {
 int attempted, result, error, raw_present, terminal, info_present, pid, signo, code, status;
 uint32_t raw, uid;
 int parent, group, session, channel_eof;
 unsigned events;
 struct nv_co_event event[2];
};
struct nv_co_input {
 int outer, ordinal, job, kind;
 uint32_t uid;
 int version; /* Zero/1: historical exact-span models; 2: sealed absolute end. */
 uint64_t exec_end_ns;
 uint64_t start_ns; /* Native entry captures actual job start before setup. */
 int chld, exited, killed, dumped, stop_signal, eintr, eagain, echild, esrch;
 int filter; unsigned receipt_flags, event_flags, exec_flags, exit_flags, exec_note, exit_note;
 char artifact[65], vector[65], input[65];
};
struct nv_co_report {
 int pid, failed, lost, reaped, clean, history_failed, summary;
 unsigned polls, seq, calls, rows, bytes;
 uint64_t last, deadline;
 struct nv_co_value observe, kill, reap, pid_probe, group_probe;
 int observed, kill_attempted, reap_attempted, pid_attempted, group_attempted;
};
/* Calls are fixed operations. The copied engine PID is always actual fork output.
 * Guards/clock/source and reservation callbacks are trusted qualified code, not
 * evidence parsed from a header or supplied by an operator. */
struct nv_co_ops {
 uint64_t (*now)(void *);
 int (*guard)(void *, enum nv_co_op, int, int, int);
 void (*call)(void *, enum nv_co_op, int, struct nv_co_value *);
 ssize_t (*write)(void *, const char *, size_t);
 void (*pause)(void *);
};
struct nv_co_step {
 unsigned seq; enum nv_co_op op; int attempted, before_guard, after_guard;
 int gb, ge, ga, ae, target; uint64_t before, after;
 struct nv_co_value value;
};
static int nv_co_hex(const char *p) {
 unsigned i; if (p[64]!='\0') return 0;
 for(i=0;i<64;i++) if (!((p[i]>='0'&&p[i]<='9')||(p[i]>='a'&&p[i]<='f'))) return 0;
 return 1;
}
static int nv_co_write(const struct nv_co_ops *o, void *ctx, struct nv_co_report *r,
 const char *b, int n) {
 if (r->history_failed) return 1;
 if (n<1 || (unsigned)n>NV_CO_BYTES-r->bytes || o->write(ctx,b,(size_t)n)!=n) {
  r->history_failed=r->failed=1; return 1;
 }
 r->bytes+=(unsigned)n; return 0;
}
static void nv_co_num(char *s, int present, int64_t value) {
 if(present) (void)snprintf(s,32,"%" PRId64,value); else (void)snprintf(s,32,"-");
}
static void nv_co_unum(char *s, int present, uint64_t value) {
 if(present) (void)snprintf(s,32,"%" PRIu64,value); else (void)snprintf(s,32,"-");
}
/* <=512-byte STEP; optional values retain absence, raw errno retains ambient
 * successful values. Multiple queue events share sequence with distinct indices. */
static void nv_co_step_write(const struct nv_co_ops *o,void *ctx,struct nv_co_report *r,
 const struct nv_co_step *s) {
 char b[513],f[24][32]; unsigned i,j,count=s->value.events;
 if(count>2) count=0; /* Invalid count is failed by the owner, never array-indexed. */
 for(i=0;i<(count?count:1);i++) {
  const struct nv_co_value *v=&s->value; const struct nv_co_event *e=&v->event[i];
  nv_co_unum(f[0],s->before!=0,s->before);
  nv_co_num(f[1],s->before_guard,s->gb); nv_co_num(f[2],s->before_guard,s->ge);
  nv_co_num(f[3],s->attempted,v->result); nv_co_num(f[4],s->attempted,v->error);
  nv_co_unum(f[5],s->after!=0,s->after);
  nv_co_num(f[6],s->after_guard,s->ga); nv_co_num(f[7],s->after_guard,s->ae);
  nv_co_num(f[8],s->target>0||s->target<0,s->target);
  nv_co_unum(f[9],s->attempted&&v->raw_present,v->raw);
  nv_co_num(f[10],s->attempted&&(s->op==NV_CO_STOP||s->op==NV_CO_REAP)&&v->result>0,v->terminal);
  nv_co_num(f[11],s->attempted&&v->info_present,v->pid);
  nv_co_num(f[12],s->attempted&&v->info_present,v->signo);
  nv_co_unum(f[13],s->attempted&&v->info_present&&v->pid>0,v->uid);
  nv_co_num(f[14],s->attempted&&v->info_present&&v->pid>0,v->code);
  nv_co_num(f[15],s->attempted&&v->info_present&&v->pid>0,v->status);
  nv_co_num(f[16],count!=0,i); nv_co_unum(f[17],count!=0,e->ident);
  nv_co_num(f[18],count!=0,e->filter); nv_co_unum(f[19],count!=0,e->flags);
  nv_co_unum(f[20],count!=0,e->fflags); nv_co_num(f[21],count!=0,e->data);
  nv_co_num(f[22],count!=0,e->token);
  j=(unsigned)snprintf(b,sizeof(b),"NV_C_OWNER_STEP\t1\t%u\t%d\t%d",s->seq,s->op,s->attempted);
  for(unsigned k=0;k<23&&j<sizeof(b);k++) j+=(unsigned)snprintf(b+j,sizeof(b)-j,"\t%s",f[k]);
  if(j+1>=sizeof(b)||r->rows>=NV_CO_ROWS) {r->history_failed=r->failed=1;return;}
  b[j++]='\n';b[j]='\0';r->rows++;
  (void)nv_co_write(o,ctx,r,b,(int)j);
 }
}
static int nv_co_clock(const struct nv_co_ops *o,void *ctx,struct nv_co_report *r,uint64_t *t) {
 *t=o->now(ctx);
 if(*t==0||*t<r->last) {r->lost=r->failed=1;return 1;}
 r->last=*t;
 if(*t>=r->deadline){r->failed=1;return 1;}return 0;
}
static int nv_co_do(const struct nv_co_ops *o,void *ctx,struct nv_co_report *r,
 enum nv_co_op op,int reserve,struct nv_co_value *v) {
 struct nv_co_step s; int bad=0;
 memset(&s,0,sizeof(s));s.seq=++r->seq;s.op=op;s.target=r->pid;
 if(op==NV_CO_KILL||op==NV_CO_GROUP)s.target=-r->pid;
 memset(v,0,sizeof(*v));
 if(nv_co_clock(o,ctx,r,&s.before))bad=1;
 else {s.before_guard=1;s.gb=o->guard(ctx,op,0,reserve,r->pid);s.ge=errno;if(s.gb!=0)bad=1;}
 if(!bad) {
  s.attempted=1;r->calls++;o->call(ctx,op,r->pid,v);v->attempted=1;s.value=*v;
  if(op==NV_CO_FORK&&v->result>1)r->pid=v->result;
  if(nv_co_clock(o,ctx,r,&s.after))bad=1;
  else {s.after_guard=1;s.ga=o->guard(ctx,op,1,reserve,r->pid);s.ae=errno;if(s.ga!=0)bad=1;}
 }
 nv_co_step_write(o,ctx,r,&s);
 if(bad||r->history_failed){r->failed=1;return 1;}return 0;
}
static int nv_co_poll(const struct nv_co_ops *o,void *ctx,struct nv_co_report *r,
 enum nv_co_op op,unsigned cap,struct nv_co_value *v) {
 memset(v,0,sizeof(*v));
 if(r->polls>=cap){r->failed=1;return 1;}r->polls++;
 return nv_co_do(o,ctx,r,op,0,v);
}
static int nv_co_deadline(const struct nv_co_ops *o,void *ctx,struct nv_co_report *r,unsigned seconds) {
 uint64_t n=o->now(ctx);
 if(n==0||n<r->last||n>UINT64_MAX-seconds*NV_CO_NS){r->lost=r->failed=1;return 1;}
 r->last=n;r->deadline=n+seconds*NV_CO_NS;return 0;
}
/* Cleanup has independently positive reservation, not the ordinary failed guard.
 * 500 terminal attempts/5 seconds; 200 total PID/group probes/2 seconds. */
static void nv_co_cleanup(const struct nv_co_input *in,const struct nv_co_ops *o,
 void *ctx,struct nv_co_report *r) {
 struct nv_co_value v; unsigned i; int pid_absent=0,group_absent=0,bad;
 if(r->pid<2||r->lost||r->reaped)return;
 if(nv_co_deadline(o,ctx,r,5))return;
 bad=nv_co_do(o,ctx,r,NV_CO_KILL,1,&v);r->kill=v;r->kill_attempted=v.attempted;
 /* Actual failed signal must stay failed, but sole reap is still permitted by
  * independent reservation. No second signal, and no later success repair. */
 if(bad){r->lost=1;return;}r->kill_attempted=1;if(v.result!=0)r->failed=1;
 for(i=0;i<500;i++) {
  bad=nv_co_do(o,ctx,r,NV_CO_REAP,1,&v);r->reap=v;r->reap_attempted=v.attempted;
  if(v.result>0)r->reaped=1;
  if(bad||(v.result<0&&(v.result!=-1||v.error!=in->eintr))) {r->lost=r->failed=1;return;}
  if(v.result>0){if(v.result!=r->pid||v.terminal!=1||!v.raw_present){r->lost=r->failed=1;return;}break;}
  o->pause(ctx);
 }
 if(!r->reaped){r->lost=r->failed=1;return;}
 if(nv_co_deadline(o,ctx,r,2))return;
 for(i=0;i<200&&(!pid_absent||!group_absent);i++) {
  enum nv_co_op op=pid_absent?NV_CO_GROUP:NV_CO_PID;
  bad=nv_co_do(o,ctx,r,op,1,&v);
  if(op==NV_CO_PID){r->pid_probe=v;r->pid_attempted=v.attempted;}else{r->group_probe=v;r->group_attempted=v.attempted;}
  if(bad||v.result < -1 || (v.result==-1&&v.error!=in->esrch&&v.error!=in->eintr)) {r->lost=r->failed=1;return;}
  if(v.result==-1&&v.error==in->esrch){if(op==NV_CO_PID)pid_absent=1;else group_absent=1;}
  else o->pause(ctx);
 }
 r->clean=pid_absent&&group_absent;
 if(!r->clean)r->lost=r->failed=1;
}
static int nv_co_run(const struct nv_co_input *input,const struct nv_co_ops *ops,
 void *ctx,struct nv_co_report *r) {
 struct nv_co_input in;struct nv_co_ops o;struct nv_co_value v;
 unsigned cap;int version;uint64_t span;int ambient=errno,exec_seen=0,exit_seen=0,eof=0,terminal=0,bad;uint32_t exit_raw=0;
 char b[4097],child[32];int n;
 if(r==NULL)return 1;memset(r,0,sizeof(*r));r->failed=1;
 if(input==NULL||ops==NULL)goto done;in=*input;o=*ops;
 if(in.outer<2||in.ordinal<1||in.ordinal>32||in.job<1||in.job>12||
  in.kind!=((in.job==NV_CO_COMPILE||in.job==NV_CO_COMPILE_PENDING||in.job==NV_CO_PROBE)?2:1)||in.chld<1||in.stop_signal<1||
  in.exited<1||in.killed<1||in.dumped<1||in.exited==in.killed||in.exited==in.dumped||in.killed==in.dumped||
  in.eintr<1||in.eagain<1||in.echild<1||in.esrch<1||in.filter>=0||in.exec_note==0||in.exit_note==0||(in.exec_note&in.exit_note)!=0||
  !nv_co_hex(in.artifact)||!nv_co_hex(in.vector)||!nv_co_hex(in.input)||
  o.now==NULL||o.guard==NULL||o.call==NULL||o.write==NULL||o.pause==NULL)goto done;
 version=in.version?in.version:1;
 if((version!=1&&version!=2)||(version==1&&(in.job>4||in.exec_end_ns!=0)))goto done;
 if(version==2&&(in.job==NV_CO_UID?in.uid==0:in.uid!=0))goto done;
 r->failed=0;cap=in.kind==1?100:3000;
 r->last=in.start_ns?in.start_ns:o.now(ctx);
 span=in.kind==1?NV_CO_NS:30*NV_CO_NS;
 if(r->last==0||(version==1&&r->last>UINT64_MAX-span)||
  (version==2&&(in.exec_end_ns<=r->last||in.exec_end_ns-r->last>span))){r->lost=r->failed=1;goto done;}
 r->deadline=version==2?in.exec_end_ns:r->last+span;
 n=snprintf(b,sizeof(b),"NV_C_OWNER_BEGIN\t%d\t%d\t%d\t%d\t%d\t%" PRIu32 "\t%s\t%s\t%s\t%" PRIu64 "\t%" PRIu64 "\n",version,in.outer,in.ordinal,in.job,in.kind,in.uid,in.artifact,in.vector,in.input,r->last,r->deadline);
 if(nv_co_write(&o,ctx,r,b,n))goto done;
 if(nv_co_do(&o,ctx,r,NV_CO_PREFLIGHT,0,&v)||v.result!=0){r->failed=1;goto end;}
 bad=nv_co_do(&o,ctx,r,NV_CO_FORK,0,&v);
 if(v.result>1&&v.result!=in.outer)r->pid=v.result;
 else {r->pid=0;r->failed=1;goto end;}
 if(bad)goto cleanup;
 for(;;) {
  bad=nv_co_poll(&o,ctx,r,NV_CO_STOP,cap,&v);
  if(v.result>0&&v.terminal==1){r->reaped=r->lost=r->failed=1;goto cleanup;}
  if(bad)goto cleanup;
  if(v.result==r->pid&&v.terminal==0&&v.raw_present&&v.status==in.stop_signal)break;
  if(v.result!=0&&!(v.result==-1&&v.error==in.eintr)){r->lost=r->failed=1;goto cleanup;}
  o.pause(ctx);
 }
 if(nv_co_do(&o,ctx,r,NV_CO_IDENTITY,0,&v)||v.result!=0||v.parent!=in.outer||v.group!=r->pid||v.session!=r->pid||(v.uid!=in.uid&&!(in.job==NV_CO_UID&&v.uid==0))){r->failed=1;goto cleanup;}
 if(nv_co_poll(&o,ctx,r,NV_CO_REGISTER,cap,&v)||v.result!=1||v.events!=1||v.event[0].ident!=(uint64_t)r->pid||v.event[0].filter!=in.filter||v.event[0].flags!=in.receipt_flags||v.event[0].fflags!=0||v.event[0].data!=0||v.event[0].token!=1){r->failed=1;goto cleanup;}
 if(nv_co_do(&o,ctx,r,NV_CO_RESUME,0,&v)||v.result!=0){r->failed=1;goto cleanup;}
 while(!terminal||!exit_seen||!eof) {
  if(nv_co_poll(&o,ctx,r,NV_CO_EVENT,cap,&v))goto cleanup;
  if(v.result==-1&&v.error==in.eintr)continue;
  if(v.result<0||v.result>2||v.events!=(unsigned)v.result){r->failed=1;goto cleanup;}
  for(unsigned j=0;j<v.events;j++) {
   struct nv_co_event *e=&v.event[j];
   if(e->ident!=(uint64_t)r->pid||e->filter!=in.filter||e->token!=1||
    (e->flags&~in.event_flags)!=0||e->flags!=((e->fflags&in.exit_note)?in.exit_flags:in.exec_flags)||e->fflags==0||(e->fflags&~(in.exec_note|in.exit_note))!=0){r->failed=1;goto cleanup;}
   if(e->fflags&in.exec_note){if(exec_seen){r->failed=1;goto cleanup;}exec_seen=1;}
   if(e->fflags&in.exit_note){if(!exec_seen||exit_seen||e->data<INT32_MIN||e->data>(int64_t)UINT32_MAX){r->failed=1;goto cleanup;}exit_seen=1;exit_raw=(uint32_t)e->data;}
  }
  if(!eof) {
   if(nv_co_poll(&o,ctx,r,NV_CO_CHANNEL,cap,&v))goto cleanup;
   if(v.result==0)eof=1;
   else if(v.result!=-1||(v.error!=in.eagain&&v.error!=in.eintr)){r->failed=1;goto cleanup;}
  }
  if(!terminal) {
   bad=nv_co_poll(&o,ctx,r,NV_CO_OBSERVE,cap,&v);
   if(v.attempted){r->observe=v;r->observed=1;}
   if(v.result==-1&&v.error==in.echild)r->lost=1;
   if(v.result==0&&v.info_present&&v.pid>0&&(v.pid!=r->pid||v.signo!=in.chld||v.uid!=in.uid))r->lost=1;
   if(bad)goto cleanup;
   if(v.result==-1&&v.error==in.eintr)continue;
   if(v.result!=0||!v.info_present){r->failed=1;goto cleanup;}
   if(v.pid==0&&v.signo==0){o.pause(ctx);continue;}
   if(v.pid!=r->pid||v.signo!=in.chld||v.uid!=in.uid||
    (v.code!=in.exited&&v.code!=in.killed&&v.code!=in.dumped)){r->lost=r->failed=1;goto cleanup;}
   terminal=1;
   if(v.code!=in.exited||v.status!=0)r->failed=1;
  }
  o.pause(ctx);
 }
 if(!exec_seen){r->failed=1;}
cleanup:
 nv_co_cleanup(&in,&o,ctx,r);
 if(!terminal||!exec_seen||!exit_seen||!eof||!r->clean||!r->observed||r->observe.code!=in.exited||r->observe.status!=0||r->reap.raw!=exit_raw||r->reap.raw!=0)r->failed=1;
 /* A pending waitid is original diagnostic evidence, not a terminal command
  * summary. Dedicated qualification completion uses the complete failed history. */
 r->summary=r->pid>0&&r->observed&&terminal;
end:
 nv_co_num(child,r->pid>0,r->pid);
 n=snprintf(b,sizeof(b),"NV_C_OWNER_END\t1\t%d\t%d\t%u\t%u\t%u\t%s\t%d\t%d\t%d\t%d\n",in.outer,in.ordinal,r->seq,r->calls,r->rows,child,r->summary,r->failed,r->lost,r->clean);
 (void)nv_co_write(&o,ctx,r,b,n);
done:
 errno=ambient;return r->failed?1:0;
}
static int nv_co_summary(char *out,size_t capacity,const struct nv_co_report *r) {
 char f[16][32];unsigned j=0;int n;
 if(!r->summary||!r->observed||!r->observe.attempted||capacity<4096)return -1;
 nv_co_num(f[0],1,r->observe.result);nv_co_num(f[1],1,r->observe.result<0?r->observe.error:0);
 nv_co_num(f[2],r->observe.result==0&&r->observe.info_present,r->observe.pid);
 nv_co_num(f[3],r->observe.result==0&&r->observe.info_present,r->observe.signo);
 nv_co_unum(f[4],r->observe.result==0&&r->observe.info_present&&r->observe.pid>0,r->observe.uid);
 nv_co_num(f[5],r->observe.result==0&&r->observe.info_present&&r->observe.pid>0,r->observe.code);
 nv_co_num(f[6],r->observe.result==0&&r->observe.info_present&&r->observe.pid>0,r->observe.status);
 nv_co_num(f[7],r->kill_attempted,r->kill.result);nv_co_num(f[8],r->kill_attempted,r->kill.result<0?r->kill.error:0);
 nv_co_num(f[9],r->reap_attempted,r->reap.result);nv_co_num(f[10],r->reap_attempted,r->reap.result<0?r->reap.error:0);
 nv_co_unum(f[11],r->reap_attempted&&r->reap.raw_present,r->reap.raw);
 nv_co_num(f[12],r->pid_attempted,r->pid_probe.result);nv_co_num(f[13],r->pid_attempted,r->pid_probe.result<0?r->pid_probe.error:0);
 nv_co_num(f[14],r->group_attempted,r->group_probe.result);nv_co_num(f[15],r->group_attempted,r->group_probe.result<0?r->group_probe.error:0);
 n=snprintf(out,capacity,"NV_STOP_OWNER\t1\t%d",r->pid);if(n<0)return -1;j=(unsigned)n;
 for(unsigned i=0;i<16&&j<capacity;i++){n=snprintf(out+j,capacity-j,"\t%s",f[i]);if(n<0)return -1;j+=(unsigned)n;}
 if(j+1>=capacity)return -1;out[j++]='\n';out[j]='\0';return (int)j;
}
#endif
