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
#include "send-types.inc"
#include "send-implementation.inc"

typedef struct rbnode { void *key; } rbnode_type;
struct comm_point;struct comm_reply;
typedef int comm_point_callback_type(struct comm_point *,void *,int,struct comm_reply *);
struct comm_point { struct nv_udp_record nv_socket;int fd; };
struct comm_reply { int unused; };
struct ub_event { int unused; } event;
struct event_base { void *base; } eb;
struct comm_base { struct event_base *eb; } base={&eb};
struct comm_timer;struct pending;struct port_comm;struct port_if;
typedef struct sldns_buffer { unsigned char bytes[65536];size_t limit,position; } sldns_buffer;
struct outside_network {
 struct comm_base *base;struct port_comm *unused_fds;struct port_if *ip4_ifs,*ip6_ifs;
 int num_ip4,num_ip6,udp_connect,ip_dscp,want_to_quit;
 void *rnd,*shared_ports,*pending;size_t num_udp_outgoing;
 struct pending *udp_wait_first,*udp_wait_last;sldns_buffer *udp_buff;
};
struct serviced_query { struct outside_network *outnet;struct sockaddr_storage addr;socklen_t addrlen;int busy;uint64_t nv_service;uint32_t nv_case,nv_attempt; };
static struct serviced_query *service_arg;
static struct pending *waiting;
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
static int rbtree_insert(void *tree,rbnode_type *node) { (void)tree;REQUIRE(node->key);inserts++;if(id_collisions){if(id_collisions>0){id_collisions--;chosen_id++;}return 0;}return 1; }
static void *rbtree_delete(void *tree,void *key) { (void)tree;REQUIRE(key);return NULL; }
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
#define NETEVENT_CLOSED -1
#define NETEVENT_TIMEOUT -2
#define UB_EV_TIMEOUT 1
#define ATTR_UNUSED(x) x __attribute__((unused))
#define verbose(...) ((void)0)
#define log_err(...) ((void)0)
#define log_err_addr(...) ((void)0)
#define log_assert(x) REQUIRE(x)
#define fptr_ok(x) REQUIRE(x)
#define fptr_whitelist_comm_timer(x) ((x)!=NULL)
#define fptr_whitelist_pending_udp(x) ((x)!=NULL)
#include "udp-send-context.h"
#undef connect
void pending_udp_timer_cb(void *arg) { (void)arg;REQUIRE(0); }
static void reset(const char *mode) {
 memset(&nv_udp_state,0,sizeof(nv_udp_state));memset(records,0,sizeof(records));
 clocks=traces=opens=closes=starts=fetches=returns=sends=adds=dels=id_calls=inserts=callbacks=0;
 clock_fail=trace_fail=fail_socket=id_collisions=copy_fail=fault_at_send=0;send_result=1;chosen_id=0;selected_fd=41;reuse_port=0;
 REQUIRE(nv_research_start(mode)==0);
}
static struct outside_network *network(int ipv6) {
 struct outside_network *o=calloc(1,sizeof(*o));struct port_if *pif=calloc(1,sizeof(*pif));unsigned int i;REQUIRE(o&&pif);o->base=&base;
 pif->out=calloc(2,sizeof(*pif->out));REQUIRE(pif->out);pif->maxout=2;
 for(i=0;i<2;i++){struct port_comm *pc=calloc(1,sizeof(*pc));REQUIRE(pc);pc->cp=calloc(1,sizeof(*pc->cp));REQUIRE(pc->cp);pc->cp->fd=-1;pc->next=o->unused_fds;o->unused_fds=pc;}
 if(ipv6){o->num_ip6=1;o->ip6_ifs=pif;}else{o->num_ip4=1;o->ip4_ifs=pif;}
 o->udp_buff=calloc(1,sizeof(*o->udp_buff));REQUIRE(o->udp_buff);return o;
}
static void destroy(struct outside_network *o) {
 struct port_if *pif=o->ip4_ifs?o->ip4_ifs:o->ip6_ifs;struct port_comm *pc,*next;
 REQUIRE(pif->inuse==0&&!o->udp_wait_first);
 for(pc=o->unused_fds;pc;pc=next){next=pc->next;REQUIRE(pc->cp->fd==-1);free(pc->cp);free(pc);}
 free(pif->out);free(pif);free(o->udp_buff);free(o);
}
static struct serviced_query *service(struct outside_network *o,int tagged) {
 static const unsigned char q[]="\000\000\000\001\000\000\000\000\000\000\010positive\005probe\004test\000\000\001\000\001";
 struct serviced_query *s=calloc(1,sizeof(*s));REQUIRE(s);s->outnet=o;s->addrlen=sizeof(s->addr);s->addr.ss_family=o->ip6_ifs?AF_INET6:AF_INET;
 if(tagged)nv_research_service_begin(q,sizeof(q)-1,&s->nv_service,&s->nv_case);return s;
}
static void end_service(struct serviced_query *s) { nv_research_service_end(&s->nv_service,&s->nv_case);memset(s,0xff,sizeof(*s));free(s); }
static int failed_waiter(struct comm_point *c,void *a,int error,struct comm_reply *r) { REQUIRE(c&&a==service_arg&&error==NETEVENT_CLOSED&&!r);callbacks++;end_service(a);return 99; }
static void release_pending(struct outside_network *o,struct pending *p) { portcomm_loweruse(o,p->pc);pending_delete(o,p); }
static void scenario(int ipv6,int failed,int remaining,int collision,int shared,int queued,int fdzero,int maxid,int nested) {
 struct outside_network *o;struct serviced_query *s;struct pending *p,*q=NULL;struct port_comm *available;struct nv_udp_record frame;struct nv_udp_ticket ticket;
 reset("on");o=network(ipv6);s=service(o,1);chosen_id=maxid?65535:0;selected_fd=fdzero?0:41;id_collisions=collision;send_result=!failed;
 if(nested){memset(&frame,0,sizeof(frame));frame.fd=-1;frame.service=1;frame.case_id=1;frame.event=18;frame.reason=17;ticket=nv_udp_enter(&frame);REQUIRE(ticket.valid);}
 o->udp_buff->limit=39;o->udp_buff->position=remaining?7:0;
 if(queued){available=o->unused_fds;o->unused_fds=NULL;p=pending_udp_query(s,o->udp_buff,376,failed_waiter,s);REQUIRE(p&&p->timer->nv_timer.arm==0&&sends==0);waiting=p;o->unused_fds=available;service_arg=s;outnet_send_wait_udp(o);REQUIRE(!o->udp_wait_first);}
 else p=pending_udp_query(s,o->udp_buff,376,NULL,NULL);
 REQUIRE(sends==1&&requested==(remaining?32u:39u));
 if(failed){REQUIRE((queued||!p)&&adds==0&&closes==1&&o->num_udp_outgoing==0&&errno==ECANCELED);if(!queued)end_service(s);else REQUIRE(callbacks==1);}
 else {
  REQUIRE(p&&s->busy==0&&p->timer->nv_timer.arm==1&&adds==1&&o->num_udp_outgoing==1&&errno==ERANGE);
  if(shared){
#ifndef DISABLE_EXPLICIT_PORT_RANDOMISATION
   reuse_port=1;chosen_id=42;q=pending_udp_query(s,o->udp_buff,376,NULL,NULL);REQUIRE(q&&q->pc==p->pc&&p->pc->num_outstanding==2&&opens==1&&s->nv_attempt==2);
#else
   REQUIRE(0);
#endif
  }
  release_pending(o,p);if(q){REQUIRE(closes==0);release_pending(o,q);}end_service(s);
 }
 if(nested)nv_udp_leave(ticket,19);
 REQUIRE(nv_udp_state.faults==0&&nv_udp_summary().live_objects==0&&nv_udp_state.depth==0);destroy(o);
}
static void saved_return(void) {
 struct nv_udp_record *p,*s,r;unsigned char *wire;
 reset("on");p=calloc(1,sizeof(*p));s=calloc(1,sizeof(*s));wire=calloc(1,12);REQUIRE(p&&s&&wire);
 p->service=1;p->pending=2;p->attempt=1;p->case_id=1;s->socket=4;s->fd=41;s->case_id=1;
 errno=EDOM;r=nv_research_send_enter(p,s,41,0,wire,12);REQUIRE(errno==EDOM);
 memset(p,0xff,sizeof(*p));memset(s,0xff,sizeof(*s));memset(wire,0xff,12);free(p);free(s);free(wire);
 errno=EIO;nv_research_send_return(r,0);REQUIRE(errno==EIO&&traces==2&&nv_udp_state.faults==0);
}
static void helper_bounds(void) {
 struct nv_udp_record p,s,r;unsigned char wire[65535]={0};unsigned int i;
 for(i=0;i<12;i++){
  reset("on");memset(&p,0,sizeof(p));memset(&s,0,sizeof(s));p.service=1;p.pending=2;p.attempt=1;p.case_id=1;s.socket=4;s.fd=41;s.case_id=1;
  if(i==0)p.service=0;if(i==1)p.attempt=0;if(i==2)p.case_id=5;if(i==3)s.socket=0;if(i==4)s.case_id=2;if(i==5)s.fd=42;
  errno=EDOM;r=nv_research_send_enter(&p,&s,i==6?-1:41,i==7?65536:(i==8?1:0),i==11?NULL:wire,i==9?11:(i==10?65536:12));
  REQUIRE(r.pending==0&&errno==EDOM&&nv_udp_summary().identity_faults==1&&traces==0);
 }
 reset("on");memset(&p,0,sizeof(p));memset(&s,0,sizeof(s));p.service=1;p.pending=2;p.attempt=1;p.case_id=1;s.socket=4;s.fd=41;s.case_id=1;
 r=nv_research_send_enter(&p,&s,41,0,wire,65535);REQUIRE(r.wire_length==65535&&traces==1);nv_research_send_return(r,1);REQUIRE(traces==2);
 reset("on");r=nv_research_send_enter(&p,&s,41,0,wire,12);nv_research_send_return(r,2);REQUIRE(traces==1&&nv_udp_summary().identity_faults==1);
 reset("off");errno=EDOM;r=nv_research_send_enter((void*)1,(void*)1,-1,0,(void*)1,1);nv_research_send_return(r,2);REQUIRE(traces==0&&errno==EDOM);
}
static void regressions(void) {
 struct outside_network *o;struct serviced_query *s;struct pending *p;unsigned int i;const char *modes[]={NULL,"off","on"};
 for(i=0;i<3;i++){reset(modes[i]);o=network(0);s=service(o,0);o->udp_buff->limit=39;p=pending_udp_query(s,o->udp_buff,376,NULL,NULL);REQUIRE(p&&sends==1&&adds==1&&traces==0&&clocks==0);release_pending(o,p);end_service(s);destroy(o);}
 for(i=0;i<3;i++){reset("on");o=network(0);s=service(o,1);o->udp_buff->limit=39;if(i==0)id_collisions=-1;if(i==1)fail_socket=1;if(i==2)o->num_ip4=0;
  p=pending_udp_query(s,o->udp_buff,376,NULL,NULL);REQUIRE(!p&&sends==0&&adds==0&&nv_udp_state.faults==0);if(i==0)REQUIRE(inserts==3&&id_calls==4);end_service(s);REQUIRE(nv_udp_summary().live_objects==0);destroy(o);
 }
 for(i=0;i<6;i++){reset("on");o=network(0);s=service(o,1);o->udp_buff->limit=i==3?11:(i==4?65536:39);fault_at_send=i<3?(int)i+1:0;
  if(i==5)chosen_id=65536;
  if(i==2)send_result=2;p=pending_udp_query(s,o->udp_buff,376,NULL,NULL);REQUIRE(p&&sends==1&&adds==1&&o->num_udp_outgoing==1&&errno==ERANGE&&nv_udp_state.faults);
  release_pending(o,p);end_service(s);REQUIRE(nv_udp_summary().live_objects>0);destroy(o);
 }
 helper_bounds();
}
int main(int argc,char **argv) {
 if(argc!=2)return 64;
 if(strcmp(argv[1],"--selftest")==0){regressions();puts("send boundary regression checks passed");return 0;}
 if(strcmp(argv[1],"--success")==0)scenario(0,0,0,0,0,0,0,0,0);
 else if(strcmp(argv[1],"--failure")==0)scenario(0,1,0,0,0,0,0,0,0);
 else if(strcmp(argv[1],"--remaining")==0)scenario(0,0,1,0,0,0,0,0,0);
 else if(strcmp(argv[1],"--collision")==0)scenario(0,0,0,1,0,0,0,0,0);
 else if(strcmp(argv[1],"--ipv6")==0)scenario(1,0,0,0,0,0,0,0,0);
 else if(strcmp(argv[1],"--shared")==0)scenario(0,0,0,0,1,0,0,0,0);
 else if(strcmp(argv[1],"--queued")==0)scenario(0,0,0,0,0,1,0,0,0);
 else if(strcmp(argv[1],"--queued-failure")==0)scenario(0,1,0,0,0,1,0,0,0);
 else if(strcmp(argv[1],"--fd-zero")==0)scenario(0,0,0,0,0,0,1,0,0);
 else if(strcmp(argv[1],"--max-id")==0)scenario(0,0,0,0,0,0,0,1,0);
 else if(strcmp(argv[1],"--nested")==0)scenario(0,0,0,0,0,0,0,0,1);
 else if(strcmp(argv[1],"--saved")==0)saved_return();
 else return 64;
 REQUIRE(fwrite(records,128,traces,stdout)==traces);return 0;
}
