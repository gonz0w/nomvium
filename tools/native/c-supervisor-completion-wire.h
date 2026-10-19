/* SPDX-License-Identifier: BSD-3-Clause */
/* COMMAND/v2 transport only. This does not authenticate a native producer. */
#ifndef NOMVIUM_C_SUPERVISOR_COMPLETION_WIRE_H
#define NOMVIUM_C_SUPERVISOR_COMPLETION_WIRE_H
#include "c-supervisor-completion.h"
#define NV_CO_WIRE_BODY_MAX 32768U
#define NV_CO_WIRE_HEADER_MAX 64U
typedef char nv_cw_native_widths[(sizeof(int)==4 && sizeof(unsigned)==4 &&
 sizeof(size_t)<=8 && sizeof(ssize_t)<=8)?1:-1];
struct nv_cw_encoding { char bytes[NV_CO_WIRE_HEADER_MAX+NV_CO_WIRE_BODY_MAX];size_t length; };
struct nv_cw_buffer { char *data;size_t length; };
static inline int nv_cw_append(struct nv_cw_buffer *w,const char *data,size_t length) {
 if(length>NV_CO_WIRE_BODY_MAX-w->length)return 1;
 memcpy(w->data+w->length,data,length);w->length+=length;return 0;
}
static inline int nv_cw_key(struct nv_cw_buffer *w,const char *key) {
 return nv_cw_append(w,key,strlen(key));
}
static inline int nv_cw_number(struct nv_cw_buffer *w,uint64_t value,int is_signed) {
 char b[32];int n;
 n=is_signed?snprintf(b,sizeof(b),"\t%" PRId64,(int64_t)value):snprintf(b,sizeof(b),"\t%" PRIu64,value);
 return n<1||(size_t)n>=sizeof(b)||nv_cw_append(w,b,(size_t)n);
}
static inline int nv_cw_hex(struct nv_cw_buffer *w,const char *data,size_t length,int prefix) {
 static const char hex[]="0123456789abcdef";size_t i;
 if(nv_cw_append(w,"\t",1))return 1;
 if(prefix&&length==0)return nv_cw_append(w,"-",1);
 if(length>(NV_CO_WIRE_BODY_MAX-w->length)/2)return 1;
 for(i=0;i<length;i++) {
  unsigned char c=(unsigned char)data[i];
  w->data[w->length++]=hex[c>>4];w->data[w->length++]=hex[c&15];
 }
 return 0;
}
#define NV_CW_I(v) do { if(nv_cw_number(w,(uint64_t)(int64_t)(v),1))return 1; } while(0)
#define NV_CW_U(v) do { if(nv_cw_number(w,(uint64_t)(v),0))return 1; } while(0)
#define NV_CW_H(v) do { if(nv_cw_hex(w,(v),65,0))return 1; } while(0)
#define NV_CW_KEY(v) do { if(nv_cw_key(w,(v)))return 1; } while(0)
#define NV_CW_END() do { if(nv_cw_append(w,"\n",1))return 1; } while(0)
static inline int nv_cw_value(struct nv_cw_buffer *w,const char *name,const struct nv_co_value *v) {
 unsigned i;
 NV_CW_KEY(name);
 NV_CW_I(v->attempted);NV_CW_I(v->result);NV_CW_I(v->error);NV_CW_I(v->raw_present);
 NV_CW_I(v->terminal);NV_CW_I(v->info_present);NV_CW_I(v->pid);NV_CW_I(v->signo);
 NV_CW_I(v->code);NV_CW_I(v->status);NV_CW_U(v->raw);NV_CW_U(v->uid);
 NV_CW_I(v->parent);NV_CW_I(v->group);NV_CW_I(v->session);NV_CW_I(v->channel_eof);NV_CW_U(v->events);
 /* Both fixed slots are copied even when events is an invalid failed value. */
 for(i=0;i<2;i++) {
  NV_CW_U(v->event[i].ident);NV_CW_I(v->event[i].filter);
  NV_CW_U(v->event[i].flags);NV_CW_U(v->event[i].fflags);
  NV_CW_I(v->event[i].data);NV_CW_I(v->event[i].token);
 }
 NV_CW_END();return 0;
}
static inline int nv_cw_body(const struct nv_co_completion_record *r,struct nv_cw_buffer *w) {
 const struct nv_co_input *b=&r->binding;
 const struct nv_boot_capsule *c=&r->capsule;
 const struct nv_co_report *o=&r->owner;
 const struct nv_boot_control_report *k=&r->controls;
 if(r->summary_length>4095||r->original_prefix>sizeof(k->original)||r->last_prefix>sizeof(k->last)||
  r->original_prefix>k->original_length||r->original_prefix>k->original_retained||
  r->last_prefix>k->last_length||r->last_prefix>k->last_retained)return 1;
 NV_CW_KEY("record");NV_CW_I(r->diagnostic);NV_CW_I(r->native_result);
 NV_CW_U(r->original_prefix);NV_CW_U(r->last_prefix);NV_CW_I(r->snapshot_truncated);NV_CW_U(r->summary_length);NV_CW_END();
 NV_CW_KEY("binding");NV_CW_I(b->outer);NV_CW_I(b->ordinal);NV_CW_I(b->job);NV_CW_I(b->kind);
 NV_CW_U(b->uid);NV_CW_I(b->version);NV_CW_U(b->exec_end_ns);NV_CW_U(b->start_ns);
 NV_CW_I(b->chld);NV_CW_I(b->exited);NV_CW_I(b->killed);NV_CW_I(b->dumped);NV_CW_I(b->stop_signal);
 NV_CW_I(b->eintr);NV_CW_I(b->eagain);NV_CW_I(b->echild);NV_CW_I(b->esrch);NV_CW_I(b->filter);
 NV_CW_U(b->receipt_flags);NV_CW_U(b->event_flags);NV_CW_U(b->exec_flags);NV_CW_U(b->exit_flags);NV_CW_U(b->exec_note);NV_CW_U(b->exit_note);
 NV_CW_H(b->artifact);NV_CW_H(b->vector);NV_CW_H(b->input);NV_CW_END();
 NV_CW_KEY("capsule");NV_CW_I(c->role);NV_CW_I(c->job);NV_CW_I(c->ordinal);NV_CW_I(c->parent);
 NV_CW_I(c->target);NV_CW_I(c->phase);NV_CW_I(c->child_present);NV_CW_U(c->child_euid);
 NV_CW_U(c->exec_end);NV_CW_U(c->stage_end);NV_CW_H(c->image);NV_CW_H(c->source);NV_CW_H(c->vector);
 NV_CW_H(c->inputs);NV_CW_H(c->namespace_id);NV_CW_H(c->abi);NV_CW_H(c->vm);NV_CW_END();
 NV_CW_KEY("source-file");NV_CW_H(r->source_file);NV_CW_END();
 NV_CW_KEY("owner");NV_CW_I(o->pid);NV_CW_I(o->failed);NV_CW_I(o->lost);NV_CW_I(o->reaped);
 NV_CW_I(o->clean);NV_CW_I(o->history_failed);NV_CW_I(o->summary);
 NV_CW_U(o->polls);NV_CW_U(o->seq);NV_CW_U(o->calls);NV_CW_U(o->rows);NV_CW_U(o->bytes);
 NV_CW_U(o->last);NV_CW_U(o->deadline);NV_CW_I(o->observed);NV_CW_I(o->kill_attempted);
 NV_CW_I(o->reap_attempted);NV_CW_I(o->pid_attempted);NV_CW_I(o->group_attempted);NV_CW_END();
 if(nv_cw_value(w,"observe",&o->observe)||nv_cw_value(w,"kill",&o->kill)||
  nv_cw_value(w,"reap",&o->reap)||nv_cw_value(w,"pid-probe",&o->pid_probe)||nv_cw_value(w,"group-probe",&o->group_probe))return 1;
 NV_CW_KEY("controls");NV_CW_I(k->used);NV_CW_I(k->live);NV_CW_I(k->failed);NV_CW_I(k->truncated);
 NV_CW_I(k->original_set);NV_CW_I(k->read_attempted);NV_CW_I(k->read_errno);
 NV_CW_I(k->guard_attempted);NV_CW_I(k->guard_result);NV_CW_I(k->guard_errno);
 NV_CW_I(k->hash_attempted);NV_CW_I(k->hash_fd);NV_CW_I(k->hash_errno);NV_CW_I(k->hash_complete);
 NV_CW_I(k->digest_attempted);NV_CW_I(k->digest_fd);NV_CW_I(k->digest_result);NV_CW_I(k->digest_errno);
 NV_CW_I(k->hash_offset);NV_CW_I(k->hash_wanted);NV_CW_I(k->hash_result);
 NV_CW_U(k->hash_reads);NV_CW_U(k->hash_bytes);NV_CW_I(k->read_result);
 NV_CW_U(k->original_length);NV_CW_U(k->last_length);NV_CW_U(k->original_retained);NV_CW_U(k->last_retained);NV_CW_END();
 NV_CW_KEY("original");if(nv_cw_hex(w,k->original,r->original_prefix,1))return 1;NV_CW_END();
 NV_CW_KEY("last");if(nv_cw_hex(w,k->last,r->last_prefix,1))return 1;NV_CW_END();
 NV_CW_KEY("observed-image");NV_CW_H(k->observed_image);NV_CW_END();
 NV_CW_KEY("observed-source");NV_CW_H(k->observed_source);NV_CW_END();
 NV_CW_KEY("NV_BOOT_COMPLETION_END");NV_CW_U(1);NV_CW_END();return 0;
}
#undef NV_CW_I
#undef NV_CW_U
#undef NV_CW_H
#undef NV_CW_KEY
#undef NV_CW_END
static inline int nv_co_wire_encode(const struct nv_co_completion_record *record,size_t cap,struct nv_cw_encoding *out) {
 struct nv_cw_buffer body;char header[NV_CO_WIRE_HEADER_MAX+1];int n;
 if(out==NULL)return 1;
 memset(out,0,sizeof(*out));
 if(record==NULL||cap>NV_CO_METADATA_MAX)return 1;
 body.data=out->bytes+NV_CO_WIRE_HEADER_MAX;body.length=0;
 if(nv_cw_body(record,&body))return 1;
 n=snprintf(header,sizeof(header),"NV_BOOT_COMPLETION\t1\t%zu\t%zu\n",body.length,record->summary_length);
 if(n<1||(size_t)n>NV_CO_WIRE_HEADER_MAX||(size_t)n+body.length>cap)return 1;
 memmove(out->bytes+n,body.data,body.length);memcpy(out->bytes,header,(size_t)n);
 out->length=(size_t)n+body.length;return 0;
}
/* Trusted callback adapter. It writes only the frozen header/body once; the
 * shared completion policy owns summary, guards and stop chronology separately.
 * The writer must bind the original held FD1, never a packet-supplied route. */
static inline void nv_co_wire_publish(const struct nv_co_completion_record *record,size_t cap,
 ssize_t (*writer)(void *,const char *,size_t),void *context,struct nv_co_publication *out) {
 struct nv_cw_encoding encoding;ssize_t n;int saved;
 if(out==NULL)return;
 memset(out,0,sizeof(*out));out->result=-1;
 if(writer==NULL||nv_co_wire_encode(record,cap,&encoding)) {
  out->error=EINVAL;errno=EINVAL;return;
 }
 out->expected=encoding.length;out->attempted=1;
 n=writer(context,encoding.bytes,encoding.length);saved=errno;
 out->result=n;out->error=saved;out->complete=n>0&&(uint64_t)n==out->expected;
 errno=saved;
}
#endif
