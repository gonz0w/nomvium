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
#include "reply-types.inc"
#include "reply-implementation.inc"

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
struct outside_network {
 struct comm_base *base;struct port_comm *unused_fds;struct port_if *ip4_ifs,*ip6_ifs;
 int num_ip4,num_ip6,udp_connect,ip_dscp,want_to_quit;
 void *rnd,*shared_ports;struct rbtree tree,*pending;
 unsigned int unwanted_replies,unwanted_threshold,unwanted_total;void (*unwanted_action)(void*);void *unwanted_param;size_t num_udp_outgoing;
 struct pending *udp_wait_first,*udp_wait_last;sldns_buffer *udp_buff;
};
struct serviced_query { struct outside_network *outnet;struct sockaddr_storage addr;socklen_t addrlen;int busy;uint64_t nv_service;uint32_t nv_case,nv_attempt; };
static struct serviced_query *service_arg;
static struct pending *retry_pending;
static unsigned int searches,actions;static int callback_free,callback_retry;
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
#include "udp-reply-context.h"
#undef connect
void pending_udp_timer_cb(void *arg) { (void)arg;REQUIRE(0); }
static void reset(const char *mode) {
 memset(&nv_udp_state,0,sizeof(nv_udp_state));memset(records,0,sizeof(records));
 clocks=traces=opens=closes=starts=fetches=returns=sends=adds=dels=id_calls=inserts=callbacks=0;
 clock_fail=trace_fail=fail_socket=id_collisions=copy_fail=fault_at_send=0;send_result=1;chosen_id=0;selected_fd=41;reuse_port=0;
 searches=actions=0;callback_free=callback_retry=0;retry_pending=NULL;
 REQUIRE(nv_research_start(mode)==0);
}
static struct outside_network *network(int ipv6) {
 struct outside_network *o=calloc(1,sizeof(*o));struct port_if *pif=calloc(1,sizeof(*pif));unsigned int i;REQUIRE(o&&pif);o->base=&base;o->pending=&o->tree;
 pif->out=calloc(2,sizeof(*pif->out));REQUIRE(pif->out);pif->maxout=2;
 for(i=0;i<2;i++){struct port_comm *pc=calloc(1,sizeof(*pc));REQUIRE(pc);pc->cp=calloc(1,sizeof(*pc->cp));REQUIRE(pc->cp);pc->cp->fd=-1;pc->next=o->unused_fds;o->unused_fds=pc;}
 if(ipv6){o->num_ip6=1;o->ip6_ifs=pif;}else{o->num_ip4=1;o->ip4_ifs=pif;}
 o->udp_buff=calloc(1,sizeof(*o->udp_buff));REQUIRE(o->udp_buff);return o;
}
static void destroy(struct outside_network *o) {
 struct port_if *pif=o->ip4_ifs?o->ip4_ifs:o->ip6_ifs;struct port_comm *pc,*next;
 REQUIRE(pif->inuse==0&&!o->udp_wait_first&&o->tree.count==0);
 for(pc=o->unused_fds;pc;pc=next){next=pc->next;REQUIRE(pc->cp->fd==-1);free(pc->cp);free(pc);}
 free(pif->out);free(pif);free(o->udp_buff);free(o);
}
static struct serviced_query *service(struct outside_network *o,int tagged) {
 static const unsigned char q[]="\000\000\000\001\000\000\000\000\000\000\010positive\005probe\004test\000\000\001\000\001";
 struct serviced_query *s=calloc(1,sizeof(*s));REQUIRE(s);s->outnet=o;s->addrlen=sizeof(s->addr);s->addr.ss_family=o->ip6_ifs?AF_INET6:AF_INET;
 if(tagged)nv_research_service_begin(q,sizeof(q)-1,&s->nv_service,&s->nv_case);return s;
}
static void end_service(struct serviced_query *s) { nv_research_service_end(&s->nv_service,&s->nv_case);memset(s,0xff,sizeof(*s));free(s); }
static void release_pending(struct outside_network *o,struct pending *p) { portcomm_loweruse(o,p->pc);pending_delete(o,p); }
static void unwanted(void *arg) { REQUIRE(arg==&actions);actions++;errno=E2BIG; }
static int delivered(struct comm_point *c,void *arg,int error,struct comm_reply *reply) {
 struct serviced_query *s=arg;REQUIRE(c&&s==service_arg&&error==0&&reply);callbacks++;REQUIRE(s->outnet->tree.count==0&&dels==1);
 if(callback_retry){
#ifndef DISABLE_EXPLICIT_PORT_RANDOMISATION
  reuse_port=1;
#else
  selected_fd=42;
#endif
  retry_pending=pending_udp_query(s,s->outnet->udp_buff,376,NULL,NULL);REQUIRE(retry_pending&&s->nv_attempt==2&&sends==2&&adds==2);
 }
 if(callback_free)end_service(s);
 errno=EINPROGRESS;return 99;
}
static void reply_scenario(const char *mode,int variant) {
 struct outside_network *o;struct serviced_query *s;struct pending *p,*q=NULL;struct comm_point *c;struct comm_reply reply;
 struct nv_udp_record frame;struct nv_udp_ticket ticket;unsigned int before_del;
 reset(mode);o=network(variant==7);s=service(o,mode&&strcmp(mode,"on")==0&&variant!=18);service_arg=s;o->udp_buff->limit=39;
 if(variant==8){memset(&frame,0,sizeof(frame));frame.fd=-1;frame.service=s->nv_service;frame.case_id=1;frame.event=18;frame.reason=17;ticket=nv_udp_enter(&frame);REQUIRE(ticket.valid);}
 if(variant==20)selected_fd=0;
 p=pending_udp_query(s,o->udp_buff,376,variant==9?NULL:delivered,s);REQUIRE(p);c=p->pc->cp;c->buffer=o->udp_buff;
 memset(&reply,0,sizeof(reply));reply.remote_addr=s->addr;reply.remote_addrlen=s->addrlen;
 if(variant==1||variant==17||variant==22||variant==23)o->udp_buff->bytes[1]=1;
 if(variant==2)reply.remote_addr.ss_family=AF_UNSPEC;
 if(variant==3)o->udp_buff->limit=0;
 if(variant==4)o->udp_buff->limit=11;
 if(variant==10)callback_free=1;
 if(variant==11)callback_retry=1;
 if(variant==12){selected_fd=42;chosen_id=42;q=pending_udp_query(s,o->udp_buff,376,NULL,NULL);REQUIRE(q&&q->pc!=p->pc);c=q->pc->cp;c->buffer=o->udp_buff;o->udp_buff->bytes[1]=0;}
 if(variant==13)o->udp_buff->limit=65535;
 if(variant==14)o->udp_buff->limit=65536;
 if(variant==15||variant==22)clock_fail=1;
 if(variant==16||variant==23)trace_fail=1;
 if(variant==24)nv_udp_state.identity=UINT64_MAX;
 if(variant==5||variant==6||variant==19)c->buffer=NULL;
 if(variant==17)o->unwanted_threshold=1;
 o->unwanted_action=unwanted;o->unwanted_param=&actions;before_del=dels;
 if(variant==21){o->udp_buff->bytes[1]=1;errno=EDOM;REQUIRE(outnet_udp_cb(c,o,0,&reply)==0&&errno==EDOM&&callbacks==0&&dels==before_del&&o->unwanted_replies==1);o->udp_buff->bytes[1]=0;}
 errno=EDOM;REQUIRE(outnet_udp_cb(c,o,variant==5?-1:(variant==6?-5:(variant==19?7:0)),variant==5||variant==6||variant==19?NULL:&reply)==0);
 if(variant==1||variant==2||variant==3||variant==4||variant==5||variant==6||variant==12||variant==17||variant==19||variant==22||variant==23){
  REQUIRE(callbacks==0&&dels==before_del&&p->timer->ev_timer->enabled&&o->tree.count==(q?2u:1u));
  REQUIRE(o->unwanted_replies==(variant==1||variant==2||variant==12||variant==17||variant==22||variant==23?1u:0u));
  REQUIRE(errno==(variant==17?E2BIG:EDOM));release_pending(o,p);if(q)release_pending(o,q);end_service(s);
 }else{
  REQUIRE(callbacks==(variant==9?0u:1u)&&dels==before_del+2&&o->tree.count==(callback_retry?1u:0u));
  REQUIRE(errno==ECANCELED);if(retry_pending)release_pending(o,retry_pending);if(!callback_free)end_service(s);
 }
 if(variant==8)nv_udp_leave(ticket,19);
 if((variant>=14&&variant<=16)||variant==19||(variant>=22&&variant<=24))REQUIRE(nv_udp_state.faults&&nv_udp_summary().live_objects>0);
 else REQUIRE(nv_udp_state.faults==0&&nv_udp_summary().live_objects==0&&nv_udp_state.depth==0);
 REQUIRE(actions==(variant==17?1u:0u)&&o->unwanted_total==0);
 REQUIRE(searches==(variant==3||variant==4||variant==5||variant==6||variant==19?0u:(variant==21?2u:1u)));
 REQUIRE(o->num_udp_outgoing==(q||callback_retry?2u:1u));destroy(o);
}
static void snapshot(void) {
 struct nv_udp_record *socket,r;reset("on");socket=calloc(1,sizeof(*socket));REQUIRE(socket);socket->socket=4;socket->case_id=1;socket->fd=0;
 errno=EDOM;r=nv_research_receive_begin(socket,0);REQUIRE(errno==EDOM&&r.receive==1&&traces==0);
 memset(socket,0xff,sizeof(*socket));free(socket);errno=EIO;nv_research_reply_lookup(r,NULL,4,65535,65535,0);REQUIRE(errno==EIO&&traces==1&&!nv_udp_state.faults);
}
static void regressions(void) {
 struct nv_udp_record s,p,r;unsigned int i;const char *off[]={NULL,"off"};
 for(i=0;i<2;i++){reply_scenario(off[i],0);REQUIRE(clocks==0&&traces==0&&nv_udp_state.identity==0);}
 reset("on");memset(&s,0,sizeof(s));r=nv_research_receive_begin(&s,-1);nv_research_reply_lookup(r,NULL,4,0,12,0);REQUIRE(!clocks&&!traces&&!nv_udp_state.identity);
 reset("off");errno=EDOM;r=nv_research_receive_begin((void*)1,-1);nv_research_reply_lookup(r,(void*)1,99,99999,99999,99);REQUIRE(errno==EDOM&&!clocks&&!traces);
 for(i=0;i<15;i++){
  reset("on");memset(&s,0,sizeof(s));memset(&p,0,sizeof(p));s.socket=4;s.fd=41;s.case_id=1;p.pending=2;p.service=1;p.attempt=1;p.case_id=1;
  if(i==0)s.fd=42;if(i==1)s.case_id=5;if(i==2)nv_udp_state.identity=UINT64_MAX;
  r=nv_research_receive_begin(&s,41);
  if(i==14)r.receive=0;
  if(i==3)p.pending=0;if(i==4)p.service=0;if(i==5)p.attempt=0;if(i==6)p.case_id=2;
  errno=EDOM;nv_research_reply_lookup(r,i<=6||i==14?&p:NULL,i<=6||i==14?6:(i==7?99:(i>=8&&i<=10?2:(i==11?3:4))),i==12?65536:0,i==8?12:(i>=8&&i<=10?0:(i==13?65536:12)),i==9?1:(i==10?-6:0));
  REQUIRE(errno==EDOM&&traces==0&&nv_udp_state.faults);
 }
 reply_scenario("on",18);REQUIRE(clocks==0&&traces==0&&nv_udp_state.identity==0);
 for(i=14;i<=16;i++)reply_scenario("on",(int)i);
 reply_scenario("on",19);for(i=22;i<=24;i++)reply_scenario("on",(int)i);
}
int main(int argc,char **argv) {
 if(argc!=2)return 64;
 if(strcmp(argv[1],"--selftest")==0){regressions();puts("reply lookup regression checks passed");return 0;}
 if(strcmp(argv[1],"--saved")==0)snapshot();
 else if(strcmp(argv[1],"--accepted")==0)reply_scenario("on",0);
 else if(strcmp(argv[1],"--wrong-id")==0)reply_scenario("on",1);
 else if(strcmp(argv[1],"--wrong-address")==0)reply_scenario("on",2);
 else if(strcmp(argv[1],"--empty")==0)reply_scenario("on",3);
 else if(strcmp(argv[1],"--short")==0)reply_scenario("on",4);
 else if(strcmp(argv[1],"--error")==0)reply_scenario("on",5);
 else if(strcmp(argv[1],"--error-min")==0)reply_scenario("on",6);
 else if(strcmp(argv[1],"--ipv6")==0)reply_scenario("on",7);
 else if(strcmp(argv[1],"--nested")==0)reply_scenario("on",8);
 else if(strcmp(argv[1],"--no-interest")==0)reply_scenario("on",9);
 else if(strcmp(argv[1],"--freed-service")==0)reply_scenario("on",10);
 else if(strcmp(argv[1],"--retry")==0)reply_scenario("on",11);
 else if(strcmp(argv[1],"--wrong-point")==0)reply_scenario("on",12);
 else if(strcmp(argv[1],"--max-length")==0)reply_scenario("on",13);
 else if(strcmp(argv[1],"--fd-zero")==0)reply_scenario("on",20);
 else if(strcmp(argv[1],"--wrong-then-accepted")==0)reply_scenario("on",21);
 else if(strcmp(argv[1],"--threshold")==0)reply_scenario("on",17);
 else return 64;
 REQUIRE(fwrite(records,128,traces,stdout)==traces);return 0;
}
