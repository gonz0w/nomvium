/* SPDX-License-Identifier: BSD-3-Clause */
/* Actual patched constructor/ID/port/send/queue/timer bodies; no real sockets. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#define REQUIRE(v) do { if (!(v)) { fprintf(stderr,"line %d: %s\n",__LINE__,#v);exit(1); } } while(0)
static unsigned int clocks,traces,opens,closes,starts,fetches,returns,sends,adds,dels,id_calls,inserts,callbacks;
static int clock_fail,trace_fail,send_result=1,fail_socket,id_collisions,copy_fail,fault_at_send;
static unsigned int chosen_id;
static size_t requested;
static unsigned char records[128][128];
static int test_clock(struct timespec *t) { clocks++;t->tv_sec=0;t->tv_nsec=clocks;errno=EBUSY;return clock_fail?-1:0; }
static int test_trace(const unsigned char *b) { REQUIRE(traces<128);memcpy(records[traces++],b,128);errno=EACCES;return trace_fail?-1:0; }
#define NV_UDP_CLOCK(t) test_clock(t)
#define NV_UDP_TRACE(b) test_trace(b)
#include "callback-types.inc"
#include "callback-implementation.inc"

typedef struct rbnode { void *key; } rbnode_type;
struct comm_point;struct comm_reply;
typedef int comm_point_callback_type(struct comm_point *,void *,int,struct comm_reply *);
struct sldns_buffer;
struct comm_point { struct nv_udp_record nv_socket;int fd;struct sldns_buffer *buffer; };
struct comm_reply { struct sockaddr_storage remote_addr;socklen_t remote_addrlen; };
struct ub_event { int unused; } event;
struct event_base { void *base; } eb;
struct comm_base { struct event_base *eb; } base={&eb};
struct comm_timer;struct pending;struct port_comm;struct port_if;
typedef struct sldns_buffer { unsigned char bytes[65536];size_t limit,position; } sldns_buffer;
struct rbtree { unsigned int count;void *keys[2]; };
struct region { void *owned[4];unsigned int count; };
struct service_callback;
struct outside_network {
 struct comm_base *base;struct port_comm *unused_fds;struct port_if *ip4_ifs,*ip6_ifs;
 int num_ip4,num_ip6,udp_connect,ip_dscp,want_to_quit;
 void *rnd,*shared_ports;struct rbtree tree,*pending,service_tree,*serviced;void *infra;struct timeval *now_tv;
 int use_caps_for_id;size_t svcd_overhead;
 unsigned int unwanted_replies,unwanted_threshold,unwanted_total;void (*unwanted_action)(void*);void *unwanted_param;size_t num_udp_outgoing;
 struct pending *udp_wait_first,*udp_wait_last;sldns_buffer *udp_buff;
};
struct serviced_query {
 struct outside_network *outnet;struct sockaddr_storage addr;socklen_t addrlen;int busy;uint64_t nv_service;uint32_t nv_case,nv_attempt;
 void *pending;int status,retry,last_rtt,edns_lame_known,want_dnssec,nocaps,qtype,to_be_deleted;
 unsigned char *qbuf,*zone;size_t qbuflen,zonelen;struct timeval last_sent_time;
 struct service_callback *cblist;struct region *region;
};
static struct serviced_query *service_arg;
static struct pending *retry_pending;
static unsigned int searches,workers,udp_calls,tcp_calls,rtt_calls,edns_calls,backup_calls;
static unsigned int parser_calls;
static int udp_fail,fragment=1,malformed,caps_good=1,backup_fail,remove_next,overwrite,worker_error,edns_value,last_roundtime;
static struct timeval current_time;
int pending_cmp(const void*,const void*);
static int selected_fd=41,reuse_port;
void comm_timer_callback(int,short,void*);
void pending_udp_timer_cb(void*);
static int randomize_and_send_udp(struct pending*,sldns_buffer*,int);
void pending_delete(struct outside_network*,struct pending*);
static void outnet_send_wait_udp(struct outside_network*);
static struct ub_event *ub_event_new(void *b,int fd,int bits,void (*cb)(int,short,void*),void *arg) { (void)b;(void)fd;(void)bits;(void)cb;(void)arg;return &event; }
static int ub_timer_add(struct ub_event *e,void *b,void (*cb)(int,short,void*),void *arg,struct timeval *tv) { (void)e;(void)b;(void)cb;(void)arg;REQUIRE(tv->tv_sec==0&&tv->tv_usec==376000&&errno==EINTR);adds++;errno=ERANGE;return 0; }
static int ub_timer_del(struct ub_event *e) { (void)e;dels++;errno=ECANCELED;return 0; }
static void ub_event_free(struct ub_event *e) { (void)e; }
static void ub_comm_base_now(struct comm_base *b) { (void)b;REQUIRE(0); }
static void comm_point_start_listening(struct comm_point *c,int fd,int timeout) { REQUIRE(timeout==-1);starts++;c->fd=fd;errno=EADDRINUSE; }
static void comm_point_close(struct comm_point *c) { REQUIRE(c->fd>=0);closes++;c->fd=-1;errno=ENOENT; }
static int ub_random_max(void *r,int max) { (void)r;REQUIRE(max>0);return 0; }
#ifndef DISABLE_EXPLICIT_PORT_RANDOMISATION
static int shared_ports_fetch_random(void *s,void *i,void *r,int connected,int used,int *port,int *reused) { (void)s;(void)i;(void)r;(void)connected;(void)used;fetches++;*port=reuse_port?0:5353;*reused=reuse_port;return 1; }
static void shared_ports_return_port(void *s,void *i,int port) { (void)s;(void)i;(void)port;returns++; }
#endif
static int udp_sockport(struct sockaddr_storage *a,socklen_t n,int pfx,int port,int *used,void *r,int dscp) { (void)a;(void)n;(void)pfx;(void)port;(void)r;(void)dscp;opens++;*used=0;errno=EADDRINUSE;return fail_socket?-1:selected_fd; }
static int test_connect(int fd,const struct sockaddr *a,socklen_t n) { (void)fd;(void)a;(void)n;return 0; }
static int udp_connect_needs_log(int e,struct sockaddr_storage *a,socklen_t n) { (void)e;(void)a;(void)n;return 0; }
static void sock_close(int fd) { (void)fd;REQUIRE(0); }
static unsigned int random_id(void *r) { (void)r;id_calls++;return chosen_id; }
static int sockaddr_cmp(const struct sockaddr_storage *a,socklen_t n,const struct sockaddr_storage *b,socklen_t m) { if(n!=m)return n<m?-1:1;REQUIRE(n<=sizeof(*a));return memcmp(a,b,n); }
static int rbtree_insert(void *tree,rbnode_type *node) {
 struct rbtree *t=tree;unsigned int i;REQUIRE(node->key&&t);inserts++;
 if(id_collisions){if(id_collisions>0){id_collisions--;chosen_id++;}return 0;}
 for(i=0;i<t->count;i++)if(pending_cmp(t->keys[i],node->key)==0)return 0;
 REQUIRE(t->count<2);t->keys[t->count++]=node->key;return 1;
}
static void *rbtree_delete(void *tree,void *key) {
 struct rbtree *t=tree;unsigned int i;REQUIRE(key&&t);
 for(i=0;i<t->count;i++)if(t->keys[i]==key){t->keys[i]=t->keys[--t->count];return key;}
 return NULL;
}
static void *rbtree_search(struct rbtree *t,void *key) {
 unsigned int i;searches++;for(i=0;i<t->count;i++)if(pending_cmp(t->keys[i],key)==0)return t->keys[i];return NULL;
}
static unsigned char *sldns_buffer_begin(sldns_buffer *b) { return b->bytes; }
static size_t sldns_buffer_limit(sldns_buffer *b) { return b->limit; }
static size_t sldns_buffer_remaining(sldns_buffer *b) { REQUIRE(b->position<=b->limit);return b->limit-b->position; }
static void sldns_buffer_clear(sldns_buffer *b) { b->position=0;b->limit=sizeof(b->bytes); }
static void sldns_buffer_write(sldns_buffer *b,void *p,size_t n) { REQUIRE(n<=sizeof(b->bytes));memcpy(b->bytes,p,n);b->position=n; }
static void sldns_buffer_flip(sldns_buffer *b) { b->limit=b->position;b->position=0; }
static void *memdup(const void *p,size_t n) { void *b;if(copy_fail)return NULL;b=malloc(n);REQUIRE(b);memcpy(b,p,n);return b; }
static int addr_is_ip6(struct sockaddr_storage *a,socklen_t n) { (void)n;return a->ss_family==AF_INET6; }
static int comm_point_send_udp_msg(struct comm_point *c,sldns_buffer *b,struct sockaddr *a,socklen_t n,int connected) {
 (void)a;(void)n;(void)connected;REQUIRE(c->fd==selected_fd);sends++;requested=sldns_buffer_remaining(b);
 if(fault_at_send==1)clock_fail=1;if(fault_at_send==2)trace_fail=1;
 errno=send_result?EINTR:EIO;return send_result;
}
#define connect test_connect
#define GET_RANDOM_ID(r) random_id(r)
#define LDNS_ID_SET(b,id) do { (b)[0]=(unsigned char)((id)>>8);(b)[1]=(unsigned char)(id); } while(0)
#define MAX_ID_RETRY 3
#define MAX_PORT_RETRY 3
#define VERB_ALGO 2
#define VERB_QUERY 1
#define NETEVENT_NOERROR 0
#define LDNS_HEADER_SIZE 12
#define LDNS_ID_WIRE(b) (((unsigned int)(b)[0]<<8)|(b)[1])
#define NETEVENT_CLOSED -1
#define NETEVENT_TIMEOUT -2
#define UB_EV_TIMEOUT 1
#define ATTR_UNUSED(x) x __attribute__((unused))
#define verbose(...) ((void)0)
#define log_err(...) ((void)0)
#define log_addr(...) ((void)0)
#define log_buf(...) ((void)0)
#define log_warn(...) ((void)0)
#define fptr_whitelist_alloc_cleanup(x) ((x)!=NULL)
#define log_err_addr(...) ((void)0)
#define log_assert(x) REQUIRE(x)
#define fptr_ok(x) REQUIRE(x)
#define fptr_whitelist_comm_timer(x) ((x)!=NULL)
#define fptr_whitelist_pending_udp(x) ((x)!=NULL)
static void serviced_callbacks(struct serviced_query*,int,struct comm_point*,struct comm_reply*);
static void serviced_delete(struct serviced_query*);
static int serviced_udp_send(struct serviced_query*,sldns_buffer*);
int serviced_udp_callback(struct comm_point*,void*,int,struct comm_reply*);
static void serviced_tcp_initiate(struct serviced_query*,sldns_buffer*);
static int serviced_query_udp_size(struct serviced_query*,int);
static int packet_edns_malformed(sldns_buffer*,int);
static int serviced_check_qname(sldns_buffer*,unsigned char*,size_t);
static void *regional_alloc_init(struct region*,const void*,size_t);
static void pkt_dname_tolower(sldns_buffer*,unsigned char*);
static int infra_rtt_update(void*,struct sockaddr_storage*,socklen_t,unsigned char*,size_t,int,int,int,time_t);
static int infra_edns_update(void*,struct sockaddr_storage*,socklen_t,unsigned char*,size_t,int,time_t);
static unsigned char *sldns_buffer_at(sldns_buffer*b,size_t n) { REQUIRE(n<sizeof(b->bytes));return b->bytes+n; }
static unsigned int sldns_buffer_read_u16_at(sldns_buffer*b,size_t n) { REQUIRE(n+2<=b->limit);return ((unsigned int)b->bytes[n]<<8)|b->bytes[n+1]; }
#define UNBOUND_DEBUG 1
#define OUTBOUND_UDP_RETRY 2
#define VERB_CLIENT 1
#define VERB_DETAIL 1
#define LDNS_RR_TYPE_PTR 12
#define LDNS_RCODE_WIRE(b) ((b)[3]&15)
#define LDNS_TC_WIRE(b) ((b)[2]&2)
#define LDNS_RCODE_NOERROR 0
#define LDNS_RCODE_FORMERR 1
#define LDNS_RCODE_NXDOMAIN 3
#define LDNS_RCODE_NOTIMPL 4
#define LDNS_RCODE_YXDOMAIN 6
#define NETEVENT_CAPSFAIL -3
#define log_name_addr(...) ((void)0)
#define fptr_whitelist_serviced_query(x) ((x)!=NULL)
#include "udp-callback-context.h"
#undef connect
void pending_udp_timer_cb(void *arg) { (void)arg;REQUIRE(0); }
static void reset(const char *mode) {
 memset(&nv_udp_state,0,sizeof(nv_udp_state));memset(records,0,sizeof(records));
 clocks=traces=opens=closes=starts=fetches=returns=sends=adds=dels=id_calls=inserts=callbacks=0;
 clock_fail=trace_fail=fail_socket=id_collisions=copy_fail=fault_at_send=0;send_result=1;chosen_id=0;selected_fd=41;reuse_port=0;
 parser_calls=0;searches=workers=udp_calls=tcp_calls=rtt_calls=edns_calls=backup_calls=0;udp_fail=malformed=backup_fail=remove_next=overwrite=worker_error=edns_value=last_roundtime=0;fragment=caps_good=1;retry_pending=NULL;current_time.tv_sec=1;current_time.tv_usec=0;
 REQUIRE(nv_research_start(mode)==0);
}
static struct outside_network *network(int ipv6) {
 struct outside_network *o=calloc(1,sizeof(*o));struct port_if *pif=calloc(1,sizeof(*pif));unsigned int i;REQUIRE(o&&pif);o->base=&base;o->pending=&o->tree;o->serviced=&o->service_tree;o->now_tv=&current_time;
 pif->out=calloc(2,sizeof(*pif->out));REQUIRE(pif->out);pif->maxout=2;
 for(i=0;i<2;i++){struct port_comm *pc=calloc(1,sizeof(*pc));REQUIRE(pc);pc->cp=calloc(1,sizeof(*pc->cp));REQUIRE(pc->cp);pc->cp->fd=-1;pc->next=o->unused_fds;o->unused_fds=pc;}
 if(ipv6){o->num_ip6=1;o->ip6_ifs=pif;}else{o->num_ip4=1;o->ip4_ifs=pif;}
 o->udp_buff=calloc(1,sizeof(*o->udp_buff));REQUIRE(o->udp_buff);return o;
}
static void destroy(struct outside_network *o) {
 struct port_if *pif=o->ip4_ifs?o->ip4_ifs:o->ip6_ifs;struct port_comm *pc,*next;
 REQUIRE(pif->inuse==0&&!o->udp_wait_first&&o->tree.count==0);
 for(pc=o->unused_fds;pc;pc=next){next=pc->next;REQUIRE(pc->cp->fd==-1);free(pc->cp);free(pc);}
 free(pif->out);free(pif);free(o->udp_buff);REQUIRE(o->service_tree.count==0&&o->svcd_overhead==0);free(o);
}
static struct serviced_query *service(struct outside_network *o,int tagged) {
 static const unsigned char q[]="\000\000\000\001\000\000\000\000\000\000\010positive\005probe\004test\000\000\001\000\001";
 struct serviced_query *s=calloc(1,sizeof(*s));REQUIRE(s);s->outnet=o;s->addrlen=sizeof(s->addr);s->addr.ss_family=o->ip6_ifs?AF_INET6:AF_INET;
 s->qbuf=(unsigned char*)q;s->qbuflen=sizeof(q)-1;s->qtype=1;s->last_rtt=376;s->status=2;
 s->region=calloc(1,sizeof(*s->region));REQUIRE(s->region);o->service_tree.keys[o->service_tree.count++]=s;
 if(tagged)nv_research_service_begin(q,sizeof(q)-1,&s->nv_service,&s->nv_case);return s;
}
static void end_service(struct serviced_query *s) { unsigned int i;(void)rbtree_delete(s->outnet->serviced,s);for(i=0;i<s->region->count;i++)free(s->region->owned[i]);free(s->region); nv_research_service_end(&s->nv_service,&s->nv_case);memset(s,0xff,sizeof(*s));free(s); }
static void release_pending(struct outside_network *o,struct pending *p) { portcomm_loweruse(o,p->pc);pending_delete(o,p); }
static int serviced_query_udp_size(struct serviced_query *s,int status) { (void)s;return status==7&&fragment?1232:4096; }
static int packet_edns_malformed(sldns_buffer *b,int qt) { REQUIRE(b&&qt==1);parser_calls++;return malformed; }
static int serviced_check_qname(sldns_buffer *b,unsigned char *q,size_t n) { REQUIRE(b&&q&&n);return caps_good; }
static void pkt_dname_tolower(sldns_buffer *b,unsigned char *q) { REQUIRE(b&&q==b->bytes+12); }
static void *regional_alloc_init(struct region *r,const void *p,size_t n) {
 void *b;backup_calls++;if(backup_fail)return NULL;REQUIRE(r->count<4);b=malloc(n);REQUIRE(b);memcpy(b,p,n);r->owned[r->count++]=b;return b;
}
static int infra_rtt_update(void *i,struct sockaddr_storage *a,socklen_t n,unsigned char *z,size_t zn,int qt,int rt,int old,time_t now) { (void)i;(void)a;(void)n;(void)z;(void)zn;(void)qt;(void)old;(void)now;rtt_calls++;last_roundtime=rt;return 1; }
static int infra_edns_update(void *i,struct sockaddr_storage *a,socklen_t n,unsigned char *z,size_t zn,int value,time_t now) { (void)i;(void)a;(void)n;(void)z;(void)zn;(void)now;edns_calls++;edns_value=value;return 1; }
static void serviced_tcp_initiate(struct serviced_query *s,sldns_buffer *b) { REQUIRE(s&&b&&s->pending==NULL);tcp_calls++; }
static int serviced_udp_send(struct serviced_query *s,sldns_buffer *b) {
 REQUIRE(s->pending==NULL);udp_calls++;if(udp_fail)return 0;
 chosen_id=1;selected_fd=42;retry_pending=pending_udp_query(s,b,376,serviced_udp_callback,s);s->pending=retry_pending;return retry_pending!=NULL;
}
static void serviced_delete(struct serviced_query *s) { REQUIRE(!s->pending&&!s->cblist&&s->to_be_deleted&&s->outnet->service_tree.count==0);end_service(s); }
static int worker(struct comm_point *c,void *arg,int error,struct comm_reply *rep) {
 struct serviced_query *s=arg;REQUIRE(s==service_arg&&rep&&s->pending==NULL&&s->to_be_deleted&&s->outnet->service_tree.count==0);workers++;worker_error=error;
 if(workers==2&&overwrite&&c)REQUIRE(c->buffer->limit==39&&c->buffer->bytes[3]==0&&c->buffer->bytes[5]==1);
 nv_research_worker_outcome(error,error?8:0);
 if(remove_next)s->cblist=NULL;
 if(overwrite&&workers==1&&c){memset(c->buffer->bytes,0xcc,39);c->buffer->limit=19;}
 return 0;
}
static void interested(struct serviced_query *s,int count) {
 int i;for(i=0;i<count;i++){struct service_callback *p=calloc(1,sizeof(*p));REQUIRE(p&&s->region->count<4);s->region->owned[s->region->count++]=p;p->cb=worker;p->cb_arg=s;p->next=s->cblist;s->cblist=p;}
}
static void scenario(const char *mode,int variant) {
 struct outside_network *o;struct serviced_query *s;struct pending *p;struct comm_reply reply;struct comm_point *c;int error=0,retained=0,final_status=2;struct nv_udp_ticket outer;memset(&outer,0,sizeof(outer));
 reset(mode);o=network(0);s=service(o,mode&&strcmp(mode,"on")==0&&variant!=24);service_arg=s;interested(s,variant>=12&&variant<=14?2:1);
 if(variant==27)outer=nv_research_delivery_enter(s->nv_service,s->nv_case,0);
 o->udp_buff->limit=39;o->udp_buff->bytes[5]=1;p=pending_udp_query(s,o->udp_buff,376,serviced_udp_callback,s);REQUIRE(p);s->pending=p;c=p->pc->cp;c->buffer=o->udp_buff;memset(&reply,0,sizeof(reply));reply.remote_addr=s->addr;reply.remote_addrlen=s->addrlen;
 if(variant==1)error=-1;
 if(variant==2||variant==3||variant==4||variant==5||variant==6){error=-2;s->status=variant==4?7:(variant==5?2:1);fragment=variant==3||variant==5||variant==6?0:1;if(variant==6)s->retry=1;else retained=1;final_status=variant==2?7:(variant==5?2:1);}
 if(variant==7||variant==8||variant==9){s->status=1;o->udp_buff->bytes[3]=variant==7?1:(variant==8?4:0);malformed=variant==9;s->retry=1;retained=1;final_status=5;}
 if(variant==10||variant==11){s->status=variant==10?1:2;c->buffer->bytes[2]=2;retained=1;final_status=variant==10?3:4;}
 if(variant==12)overwrite=1;
 if(variant==13)backup_fail=1;
 if(variant==14)remove_next=1;
 if(variant==15||variant==16){o->use_caps_for_id=1;if(variant==15)c->buffer->bytes[5]=0;else caps_good=0;}
 if(variant==17||variant==18){s->status=5;s->want_dnssec=variant==18;}
 if(variant==19){s->status=1;fragment=0;error=-2;udp_fail=1;}
 if(variant==20){s->status=1;}
 if(variant==21)current_time.tv_sec=0;
 if(variant==22)current_time.tv_sec=60;
 if(variant==25)clock_fail=1;
 if(variant==26)trace_fail=1;
 errno=EDOM;
 if(error){REQUIRE(serviced_udp_callback(c,s,error,&reply)==0);release_pending(o,p);}
 else REQUIRE(outnet_udp_cb(c,o,0,&reply)==0);
 if(retained){REQUIRE(workers==0&&s->status==final_status);if(variant>=3&&variant<=5)REQUIRE(s->retry==1);if(variant>=7&&variant<=9)REQUIRE(s->retry==0);if(retry_pending){REQUIRE(s->pending==retry_pending&&s->nv_attempt==2);release_pending(o,retry_pending);s->pending=NULL;}end_service(s);}
 else{
  REQUIRE(workers==(variant==12||variant==13?2u:1u));
  REQUIRE(worker_error==(variant==1||variant==13||variant==15||variant==19?-1:(variant==6?-2:(variant==16?-3:0))));
 }
 if(variant==27)nv_research_delivery_leave(outer,0);
 REQUIRE(udp_calls==(variant>=2&&variant<=5||variant>=7&&variant<=9||variant==19?1u:0u));
 REQUIRE(tcp_calls==(variant==10||variant==11?1u:0u));
 REQUIRE(backup_calls==(variant>=12&&variant<=14?1u:0u));
 if(variant==9)REQUIRE(parser_calls==1);
 if(variant==17||variant==20)REQUIRE(edns_calls==1&&edns_value==(variant==17?-1:0));
 if(variant==18)REQUIRE(edns_calls==0);
 if(variant==21||variant==22)REQUIRE(rtt_calls==0);
 if(variant==25||variant==26)REQUIRE(nv_udp_state.faults&&nv_udp_summary().live_objects>0&&nv_udp_state.depth==0);
 else REQUIRE(nv_udp_state.faults==0&&nv_udp_summary().live_objects==0&&nv_udp_state.depth==0);
 REQUIRE(errno==ECANCELED);
 if(variant==13){REQUIRE(o->svcd_overhead==39);o->svcd_overhead=0;}
 destroy(o);
}
static void saved(void) {
 struct nv_udp_record *p;struct nv_udp_ticket t;reset("on");p=calloc(1,sizeof(*p));REQUIRE(p);p->service=1;p->pending=2;p->case_id=1;p->attempt=1;
 errno=EDOM;t=nv_research_serviced_udp_enter(1,1,p,0);REQUIRE(t.valid&&errno==EDOM);memset(p,0xff,sizeof(*p));free(p);
 errno=EIO;nv_research_service_action(t,9,2);nv_research_delivery_leave(t,0);REQUIRE(errno==EIO&&traces==3&&nv_udp_state.depth==0&&!nv_udp_state.faults);
}
static void regressions(void) {
 struct nv_udp_record p;struct nv_udp_ticket t;unsigned int i;const char *off[]={NULL,"off"};
 for(i=0;i<2;i++){scenario(off[i],0);REQUIRE(!clocks&&!traces&&!nv_udp_state.identity);}
 scenario("on",24);REQUIRE(!clocks&&!traces&&!nv_udp_state.identity);
 reset("off");errno=EDOM;t=nv_research_serviced_udp_enter(1,1,(void*)1,99);nv_research_service_action(t,99,99);nv_research_delivery_leave(t,0);REQUIRE(errno==EDOM&&!clocks&&!traces);
 for(i=0;i<10;i++){
  reset("on");memset(&p,0,sizeof(p));p.service=1;p.pending=2;p.attempt=1;p.case_id=1;
  if(i==0)p.service=2;if(i==1)p.pending=0;if(i==2)p.attempt=0;if(i==3)p.case_id=2;if(i==4)nv_udp_state.identity=UINT64_MAX;if(i==5)nv_udp_state.depth=16;
  errno=EDOM;t=nv_research_serviced_udp_enter(1,i==6?5:1,i==7?NULL:&p,i==8?1:(i==9?-6:0));REQUIRE(!t.valid&&errno==EDOM&&!traces&&nv_udp_state.faults);
 }
 for(i=0;i<4;i++){
  reset("on");p.service=1;p.pending=2;p.attempt=1;p.case_id=1;t=nv_research_serviced_udp_enter(1,1,&p,0);REQUIRE(t.valid);
  if(i==0)nv_udp_state.frames[0].service=2;
  nv_research_service_action(t,i==1?8:9,i==2?-1:(i==3?8:2));REQUIRE(nv_udp_state.faults&&traces==1);if(i==0)nv_udp_state.frames[0]=t.saved;nv_research_delivery_leave(t,0);REQUIRE(nv_udp_state.depth==0);
 }
 for(i=0;i<2;i++){
  reset("on");p.service=1;p.pending=2;p.attempt=1;p.case_id=1;t=nv_research_serviced_udp_enter(1,1,&p,0);REQUIRE(t.valid);
  REQUIRE(!nv_research_delivery_enter(i==0?2:1,i==1?2:1,0).valid&&nv_udp_state.faults);nv_research_delivery_leave(t,0);REQUIRE(nv_udp_state.depth==0);
 }
 scenario("on",25);scenario("on",26);
}
int main(int argc,char **argv) {
 int i;static const char *names[]={"--positive","--error","--fragment","--retry","--fragment-retry","--plain-retry","--exhausted","--formerr","--notimpl","--malformed","--tcp-edns","--tcp-plain","--multiple","--backup-failure","--deregister","--caps-missing","--caps-mismatch","--edns-negative","--dnssec-edns","--send-failure","--edns-positive","--clock-backward","--clock-long"};
 if(argc!=2)return 64;if(strcmp(argv[1],"--selftest")==0){regressions();puts("service callback regression checks passed");return 0;}if(strcmp(argv[1],"--saved")==0)saved();else if(strcmp(argv[1],"--nested")==0)scenario("on",27);
 else{for(i=0;i<(int)(sizeof(names)/sizeof(names[0]));i++)if(strcmp(argv[1],names[i])==0)break;if(i==(int)(sizeof(names)/sizeof(names[0])))return 64;scenario("on",i);}
 REQUIRE(fwrite(records,128,traces,stdout)==traces);return 0;
}
