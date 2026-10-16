/* SPDX-License-Identifier: BSD-3-Clause */
/* Private completion policy. Typed publication is not a wire format or native
 * authority. A qualified native producer/transport is still required. */
#ifndef NOMVIUM_C_SUPERVISOR_COMPLETION_H
#define NOMVIUM_C_SUPERVISOR_COMPLETION_H
#include "c-supervisor-owner.h"
#include "bootstrap-controls.h"
#define NV_CO_METADATA_MAX 65536U
struct nv_co_completion_record {
 int diagnostic,native_result;
 struct nv_co_input binding;
 struct nv_boot_capsule capsule;
 char source_file[65];
 struct nv_co_report owner;
 struct nv_boot_control_report controls;
 size_t original_prefix,last_prefix; /* Safe bounds for the original buffers below. */
 int snapshot_truncated;
 size_t summary_length;
 char summary[4096];
};
/* Pointer-free bounded values ONLY. Never fwrite this structure/padding as a
 * native wire record. Publication must retain every original/failed value in a
 * reviewed encoding and count actual bytes within the supplied remaining cap. */
struct nv_co_publication {
 int attempted,complete,error;
 uint64_t expected; /* Complete encoded size, determined before any write. */
 int64_t result; /* Original actual write result, including positive short writes. */
};
struct nv_co_completion_ops {
 uint64_t (*now)(void *);
 int (*qualified)(void *); /* Completion phase, not an expired execution guard. */
 void (*publish)(void *,const struct nv_co_completion_record *,size_t,struct nv_co_publication *);
 ssize_t (*write)(void *,const char *,size_t);
 int (*stop)(void *); /* Native binding is only kill(getpid(),SIGSTOP). */
};
typedef char nv_co_completion_record_bounded[sizeof(struct nv_co_completion_record)<=NV_CO_METADATA_MAX?1:-1];
struct nv_co_completion_guard_step {
 int point,before_attempted,guard_attempted,after_attempted;
 int before_errno,guard_result,guard_errno,after_errno;
 uint64_t before,after;
};
struct nv_co_completion_report {
 int used,failed,changed,clock_failed;
 int guard_attempted,guard_result,guard_errno;
 int publish_attempted,publish_errno,summary_attempted,summary_errno;
 int stop_attempted,stop_returned,stop_result,stop_errno;
 int64_t published,summary_result;
 struct nv_co_publication publication;
 uint64_t last,deadline;
 unsigned guard_steps;
 struct nv_co_completion_guard_step steps[5];
};
static inline int nv_co_completion_clock(const struct nv_co_completion_ops *o,
 void *ctx,struct nv_co_completion_report *r,uint64_t *sample,int *saved_errno) {
 uint64_t now=o->now(ctx);*saved_errno=errno;*sample=now;
 if(now==0||now<r->last){r->clock_failed=1;return 1;}
 r->last=now;
 if(now>=r->deadline){r->clock_failed=1;return 1;}
 return 0;
}
static inline int nv_co_completion_guard(const struct nv_co_completion_ops *o,
 void *ctx,struct nv_co_completion_report *r,const struct nv_co_completion_record *record,
 const struct nv_co_completion_record *original,int point,
 const struct nv_co_publication *publication,const struct nv_co_publication *published) {
 int after;struct nv_co_completion_guard_step *step;
 if(r->guard_steps>=5)return 1;step=&r->steps[r->guard_steps++];step->point=point;
 if(memcmp(record,original,sizeof(*record))!=0||(publication!=NULL&&memcmp(publication,published,sizeof(*publication))!=0)){r->changed=1;return 1;}
 step->before_attempted=1;if(nv_co_completion_clock(o,ctx,r,&step->before,&step->before_errno))return 1;
 r->guard_attempted=step->guard_attempted=1;r->guard_result=step->guard_result=o->qualified(ctx);r->guard_errno=step->guard_errno=errno;
 step->after_attempted=1;after=nv_co_completion_clock(o,ctx,r,&step->after,&step->after_errno);
 if(memcmp(record,original,sizeof(*record))!=0||(publication!=NULL&&memcmp(publication,published,sizeof(*publication))!=0)){r->changed=1;return 1;}
 return r->guard_result!=0||after;
}
/* This is completion eligibility only. The Go qualifier must still validate the
 * complete original history and expected cause/status; an END or typed report
 * does not qualify an outcome or grant command/constructor authority. */
static inline int nv_co_completion_eligible(const struct nv_co_completion_record *v) {
 const struct nv_co_report *r=&v->owner;
 const struct nv_boot_control_report *c=&v->controls;
 const struct nv_co_input *b=&v->binding;struct nv_boot_capsule parsed;
 if(v->snapshot_truncated||v->original_prefix!=c->original_length||v->last_prefix!=c->last_length||v->native_result!=r->failed||(r->failed!=0&&r->failed!=1)||
  r->pid<2||r->pid==b->outer||r->clean!=1||r->lost||r->history_failed||r->reaped!=1||
  !r->kill_attempted||!r->kill.attempted||r->kill.result!=0||!r->reap_attempted||!r->reap.attempted||
  r->reap.result!=r->pid||!r->reap.raw_present||r->reap.terminal!=1||
  !r->pid_attempted||!r->pid_probe.attempted||r->pid_probe.result!=-1||r->pid_probe.error!=b->esrch||
  !r->group_attempted||!r->group_probe.attempted||r->group_probe.result!=-1||r->group_probe.error!=b->esrch||
  r->seq==0||r->seq>NV_CO_ROWS||r->calls>r->seq||r->rows<r->seq||r->rows>NV_CO_ROWS||r->bytes==0||r->bytes>NV_CO_BYTES||
  (r->summary!=0&&r->summary!=1)||c->used!=1||c->live!=1||c->failed||c->truncated||c->original_set!=1||
  !c->read_attempted||c->read_result<1||(uint64_t)c->read_result!=c->last_length||
  c->original_length==0||c->original_length>NV_BOOT_CAPSULE_MAX||c->last_length!=c->original_length||
  c->original_retained!=c->original_length||c->last_retained!=c->last_length||
  memcmp(c->original,c->last,c->original_length)!=0||
  !c->guard_attempted||c->guard_result!=0||!c->digest_attempted||c->digest_fd!=12||c->digest_result!=0||
  !c->hash_attempted||c->hash_fd!=12||!c->hash_complete||c->hash_offset<0||c->hash_wanted<1||c->hash_wanted>128*1024||
  c->hash_result!=c->hash_wanted||c->hash_reads==0||c->hash_bytes<(uint64_t)c->hash_result||
  !nv_boot_control_hex(c->observed_image)||!nv_boot_control_hex(c->observed_source)||
  strcmp(c->observed_image,b->artifact)!=0||strcmp(c->observed_source,v->source_file)!=0||
  nv_boot_capsule_parse(c->original,c->original_length,&parsed)||nv_boot_control_match(&parsed,&v->capsule))return 0;
 if(!v->diagnostic) {
  if(r->failed||!r->summary||!r->observed||!r->observe.attempted||r->observe.result!=0||
   !r->observe.info_present||r->observe.pid!=r->pid||r->observe.signo!=b->chld||r->observe.uid!=b->uid||
   r->observe.code!=b->exited||r->observe.status!=0||r->reap.raw!=0)return 0;
 } else if(b->job==NV_CO_COMPILE||b->job==NV_CO_PROBE)return 0;
 if(!r->summary)return v->diagnostic&&r->failed&&(b->job==NV_CO_PENDING||b->job==NV_CO_COMPILE_PENDING)&&v->summary_length==0;
 return v->summary_length>0;
}
static inline int nv_co_complete(const struct nv_co_input *binding,
 const struct nv_boot_capsule *capsule,const char source_file[65],
 const struct nv_co_report *owner,const struct nv_boot_control_report *controls,
 int native_result,int diagnostic,const struct nv_co_completion_ops *operations,
 void *ctx,struct nv_co_completion_report *out) {
 struct nv_co_completion_record record,original;struct nv_co_completion_ops o;
 struct nv_co_publication publication,published;
 uint64_t allowance;int n,after,ambient=errno;
 if(out==NULL||out->used)return 1;
 memset(out,0,sizeof(*out));out->used=out->failed=1;
 if(binding==NULL||capsule==NULL||source_file==NULL||owner==NULL||controls==NULL||operations==NULL)goto done;
 o=*operations;
 if(o.now==NULL||o.qualified==NULL||o.publish==NULL||o.write==NULL||o.stop==NULL)goto done;
 memset(&record,0,sizeof(record));
 record.binding=*binding;record.capsule=*capsule;memcpy(record.source_file,source_file,65);
 record.owner=*owner;record.controls=*controls;record.native_result=native_result;record.diagnostic=diagnostic;
 record.original_prefix=controls->original_retained<sizeof(controls->original)?controls->original_retained:sizeof(controls->original);
 if(controls->original_length<record.original_prefix)record.original_prefix=controls->original_length;
 record.last_prefix=controls->last_retained<sizeof(controls->last)?controls->last_retained:sizeof(controls->last);
 if(controls->last_length<record.last_prefix)record.last_prefix=controls->last_length;
 record.snapshot_truncated=controls->original_length>sizeof(controls->original)||controls->last_length>sizeof(controls->last)||
 controls->original_retained>sizeof(controls->original)||controls->last_retained>sizeof(controls->last);

 if((diagnostic!=0&&diagnostic!=1)||binding->outer<2||binding->outer>INT32_MAX||
  binding->version!=2||binding->ordinal<1||binding->ordinal>32||binding->job<1||binding->job>12||
  binding->kind!=((binding->job==4||binding->job==11||binding->job==12)?2:1)||
  capsule->role!=3||capsule->job!=binding->job||capsule->ordinal!=binding->ordinal||
  !capsule->child_present||capsule->child_euid!=binding->uid||capsule->exec_end!=binding->exec_end_ns||
  !nv_co_hex(binding->artifact)||!nv_co_hex(binding->vector)||!nv_co_hex(binding->input)||!nv_boot_control_hex(source_file)||
  strcmp(capsule->image,binding->artifact)!=0||strcmp(capsule->source,binding->input)!=0||strcmp(capsule->vector,binding->vector)!=0)goto done;
 allowance=binding->kind==1?10*NV_CO_NS:40*NV_CO_NS;
 if(binding->start_ns==0||binding->start_ns>UINT64_MAX-allowance||capsule->stage_end<=binding->start_ns)goto done;
 out->deadline=binding->start_ns+allowance;
 if(capsule->stage_end<out->deadline)out->deadline=capsule->stage_end;
 out->last=owner->last>binding->start_ns?owner->last:binding->start_ns;
 if(owner->summary==1&&owner->observed&&owner->observe.attempted&&owner->observe.result==0&&owner->observe.info_present&&
 owner->observe.pid==owner->pid&&owner->pid>1&&owner->observe.signo==binding->chld&&owner->observe.uid==binding->uid&&
 (owner->observe.code==binding->exited||owner->observe.code==binding->killed||owner->observe.code==binding->dumped)) {
 n=nv_co_summary(record.summary,sizeof(record.summary),owner);if(n<1)goto done;record.summary_length=(size_t)n;
 }
 memcpy(&original,&record,sizeof(original));
 if(nv_co_completion_guard(&o,ctx,out,&record,&original,1,NULL,NULL))goto done;
 /* Publish original bounded values even when eligibility will reject them.
  * No retry for short/EINTR/oversized or later failed publication. */
 out->publish_attempted=1;
 memset(&publication,0,sizeof(publication));
 o.publish(ctx,&record,NV_CO_METADATA_MAX-record.summary_length,&publication);
 memcpy(&published,&publication,sizeof(published));out->publication=published;
 out->published=published.result;out->publish_errno=published.error;
 after=nv_co_completion_guard(&o,ctx,out,&record,&original,2,&publication,&published);
 if(after||out->publication.attempted!=1||out->publication.complete!=1||out->publication.expected<1||
 out->publication.expected>NV_CO_METADATA_MAX-record.summary_length||out->published<1||
 (uint64_t)out->published!=out->publication.expected)goto done;
 if(!nv_co_completion_eligible(&record))goto done;
 if(record.summary_length) {
  if(nv_co_completion_guard(&o,ctx,out,&record,&original,3,&publication,&published))goto done;
  out->summary_attempted=1;out->summary_result=o.write(ctx,record.summary,record.summary_length);out->summary_errno=errno;
  after=nv_co_completion_guard(&o,ctx,out,&record,&original,4,&publication,&published);
  if(after||out->summary_result!=(int64_t)record.summary_length)goto done;
 }
 if(nv_co_completion_guard(&o,ctx,out,&record,&original,5,&publication,&published))goto done;
 out->stop_attempted=1;out->stop_result=o.stop(ctx);out->stop_errno=errno;out->stop_returned=1;
 /* SIGSTOP must not return in an admitted job. The independent outer owner kills
  * and reaps it. Unexpected resume/failure never becomes success or a retry. */
done:errno=ambient;return 1;
}
#endif
