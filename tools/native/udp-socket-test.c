/* SPDX-License-Identifier: BSD-3-Clause */
/* Actual patched port-selection/last-use/shutdown bodies with portable hooks. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <sys/time.h>
#define REQUIRE(v) do { if (!(v)) { fprintf(stderr,"line %d: %s\n",__LINE__,#v); exit(1); } } while (0)
static unsigned int clocks,traces,opens,closes,starts,deletes,fetches,returns,connects;
static int clock_fail,trace_fail,fetch_fail,socket_fail,socket_inuse,connect_fail,event_fail,reuse_port,socket_retry;
static unsigned char records[128][128];
static int test_clock(struct timespec *t) { clocks++;t->tv_sec=0;t->tv_nsec=clocks;errno=EBUSY;return clock_fail?-1:0; }
static int test_trace(const unsigned char *b) { REQUIRE(traces<128);memcpy(records[traces++],b,128);errno=EACCES;return trace_fail?-1:0; }
#define NV_UDP_CLOCK(t) test_clock(t)
#define NV_UDP_TRACE(b) test_trace(b)
#include "socket-types.inc"
#include "socket-implementation.inc"

typedef struct rbnode { void *key; } rbnode_type;
struct comm_point;
struct comm_reply;
typedef int comm_point_callback_type(struct comm_point *,void *,int,struct comm_reply *);
struct comm_point { struct nv_udp_record nv_socket;int fd,event_added; };
struct comm_reply;
struct pending;
struct serviced_query { uint64_t nv_service; };
struct comm_timer;
struct port_comm;
struct port_if;
struct pending_tcp { struct {int item_on_lru_list;char *tls_auth_name;} reuse;struct comm_point *c; };
struct waiting_tcp { struct waiting_tcp *next_waiting; };
struct outside_network {
 struct port_comm *unused_fds;
 struct port_if *ip4_ifs,*ip6_ifs;
 int num_ip4,num_ip6,udp_connect,ip_dscp,want_to_quit;
 void *rnd,*shared_ports,*pending,*serviced,*udp_buff;
 struct pending_tcp **tcp_conns;
 size_t num_tcp;
 struct waiting_tcp *tcp_wait_first;
 int tcp_reuse;
 void *tcp_reuse_first,*tcp_reuse_last;
 struct pending *udp_wait_first;
};
static int selected_fd=41;
static void comm_point_start_listening(struct comm_point *c,int fd,int timeout) { REQUIRE(timeout==-1);starts++;c->fd=fd;c->event_added=!event_fail;errno=ERANGE; }
static void comm_point_close(struct comm_point *c) { REQUIRE(c->fd>=0);closes++;c->fd=-1;c->event_added=0;errno=ENOENT; }
static void comm_point_delete(struct comm_point *c) { deletes++;if(c->fd>=0)comm_point_close(c);free(c); }
static int ub_random_max(void *r,int max) { (void)r;REQUIRE(max>0);return 0; }
#ifndef DISABLE_EXPLICIT_PORT_RANDOMISATION
static int shared_ports_fetch_random(void *s,void *i,void *r,int connect,int used,int *port,int *reused) { (void)s;(void)i;(void)r;(void)connect;(void)used;fetches++;*port=reuse_port?0:5353;*reused=reuse_port;errno=EAGAIN;return !fetch_fail; }
static void shared_ports_return_port(void *s,void *i,int port) { (void)s;(void)i;(void)port;returns++; }
#endif
static int udp_sockport(struct sockaddr_storage *a,socklen_t n,int pfx,int port,int *used,void *r,int dscp) { (void)a;(void)n;(void)pfx;(void)port;(void)r;(void)dscp;opens++;if(socket_retry){socket_retry--;*used=1;errno=EADDRINUSE;return -1;}*used=socket_inuse;errno=EADDRINUSE;return socket_fail?-1:selected_fd; }
static int test_connect(int fd,const struct sockaddr *a,socklen_t n) { (void)a;(void)n;REQUIRE(fd==selected_fd);connects++;errno=ECONNREFUSED;return connect_fail?-1:0; }
static int udp_connect_needs_log(int e,struct sockaddr_storage *a,socklen_t n) { (void)a;(void)n;REQUIRE(e==ECONNREFUSED);return 1; }
static void sock_close(int fd) { REQUIRE(fd==selected_fd);closes++;errno=ENOENT; }
static void traverse_postorder(void *t,void (*cb)(rbnode_type *,void *),void *a) { (void)t;(void)cb;(void)a;REQUIRE(0); }
static void pending_node_del(rbnode_type *n,void *a) { (void)n;(void)a;REQUIRE(0); }
static void serviced_node_del(rbnode_type *n,void *a) { (void)n;(void)a;REQUIRE(0); }
static void sldns_buffer_free(void *b) { free(b); }
static void decommission_pending_tcp(struct outside_network *o,struct pending_tcp *p) { (void)o;(void)p;REQUIRE(0); }
static void waiting_tcp_delete(struct waiting_tcp *p) { free(p); }
static int reuse_cmp(const void *a,const void *b) { (void)a;(void)b;return 0; }
static void rbtree_init(int *tree,int (*cmp)(const void *,const void *)) { (void)cmp;*tree=0; }
static void pending_delete(struct outside_network *o,struct pending *p) { (void)o;(void)p;REQUIRE(0); }
#define connect test_connect
#define MAX_PORT_RETRY 3
#define VERB_QUERY 1
#define VERB_ALGO 2
#define log_assert(x) REQUIRE(x)
#define verbose(...) ((void)0)
#define log_err(...) ((void)0)
#define log_err_addr(...) ((void)0)
#include "udp-socket-context.h"
#undef connect

static void reset(const char *mode) {
 memset(&nv_udp_state,0,sizeof(nv_udp_state));memset(records,0,sizeof(records));
 clocks=traces=opens=closes=starts=deletes=fetches=returns=connects=0;
 clock_fail=trace_fail=fetch_fail=socket_fail=socket_inuse=connect_fail=event_fail=reuse_port=socket_retry=0;selected_fd=41;
 REQUIRE(nv_research_start(mode)==0);
}
static struct outside_network *network(int ipv6) {
 struct outside_network *o=calloc(1,sizeof(*o));struct port_comm *pc=calloc(1,sizeof(*pc));struct port_if *pif=calloc(1,sizeof(*pif));REQUIRE(o&&pc&&pif);
 pc->cp=calloc(1,sizeof(*pc->cp));REQUIRE(pc->cp);pc->cp->fd=-1;
 pif->out=calloc(2,sizeof(*pif->out));REQUIRE(pif->out);pif->maxout=2;
 if(ipv6){o->ip6_ifs=pif;o->num_ip6=1;}else{o->ip4_ifs=pif;o->num_ip4=1;}
 pc->next=calloc(1,sizeof(*pc));REQUIRE(pc->next);pc->next->cp=calloc(1,sizeof(*pc->cp));REQUIRE(pc->next->cp);pc->next->cp->fd=-1;
 o->unused_fds=pc;return o;
}
static struct port_if *interface(struct outside_network *o) { return o->ip4_ifs?o->ip4_ifs:o->ip6_ifs; }
static struct pending request(unsigned int case_id,int tagged) {
 struct pending p;memset(&p,0,sizeof(p));if(tagged){p.nv_pending.pending=nv_udp_object_begin();p.nv_pending.service=77;p.nv_pending.attempt=1;p.nv_pending.case_id=case_id;}return p;
}
static void end_request(struct pending *p) { nv_udp_object_end(p->nv_pending.pending); }
static int select_port(struct outside_network *o,struct pending *p) { return select_ifport(o,p,1,interface(o)); }
static void single(int reuse,int after_service,int event_error,int fd) {
 struct outside_network *o;struct pending p;struct port_comm *pc;
 reset("on");selected_fd=fd;o=network(0);p=request(1,1);event_fail=event_error;REQUIRE(select_port(o,&p)==1);pc=p.pc;
 REQUIRE(pc->cp->nv_socket.socket==2&&pc->num_outstanding==1&&pc->cp->fd==fd&&starts==1&&errno==ERANGE);
 REQUIRE(pc->cp->event_added==!event_error);
 if(after_service){ /* Keep a dangling modeled service pointer; probes must not read it. */
  p.sq=calloc(1,sizeof(*p.sq));REQUIRE(p.sq);p.sq->nv_service=p.nv_pending.service;memset(p.sq,0xff,sizeof(*p.sq));free(p.sq);
 }
 portcomm_loweruse(o,pc);REQUIRE(pc->num_outstanding==0&&pc->cp->nv_socket.socket==0&&pc->cp->fd==-1&&o->unused_fds==pc&&errno==ENOENT);
 if(reuse){REQUIRE(select_port(o,&p)==1&&p.pc==pc&&pc->cp->nv_socket.socket==3);portcomm_loweruse(o,pc);}
 end_request(&p);outside_network_delete(o);REQUIRE(nv_udp_summary().live_objects==0&&nv_udp_state.faults==0&&closes==(reuse?2u:1u));
}
static void shared(int ambiguous) {
#ifndef DISABLE_EXPLICIT_PORT_RANDOMISATION
 struct outside_network *o;struct pending p,q;struct port_comm *pc;
 reset("on");o=network(0);p=request(1,1);REQUIRE(select_port(o,&p));pc=p.pc;
 q=request(ambiguous?2:1,1);reuse_port=1;REQUIRE(select_port(o,&q)==1&&q.pc==pc&&pc->num_outstanding==2&&opens==1);
 if(ambiguous)REQUIRE(nv_udp_summary().identity_faults==1);
 portcomm_loweruse(o,pc);REQUIRE(closes==0&&pc->num_outstanding==1);
 portcomm_loweruse(o,pc);REQUIRE(closes==1&&pc->num_outstanding==0);
 end_request(&p);end_request(&q);outside_network_delete(o);
 if(!ambiguous)REQUIRE(nv_udp_summary().live_objects==0&&traces==2);
#else
 (void)ambiguous;REQUIRE(0);
#endif
}
static void shutdown_fixture(void) {
 struct outside_network *a,*b;struct pending p,q;
 reset("on");a=network(0);b=network(1);p=request(2,1);q=request(2,1);REQUIRE(select_port(a,&p));selected_fd=42;REQUIRE(select_port(b,&q));selected_fd=41;
 end_request(&p);end_request(&q);outside_network_delete(a);outside_network_delete(b);
 REQUIRE(closes==2&&deletes==4&&nv_udp_summary().live_objects==0&&nv_udp_state.faults==0&&traces==4);
}
static void retry_fixture(void) {
 struct outside_network *o;struct pending p;reset("on");o=network(0);p=request(1,1);socket_retry=2;
 REQUIRE(select_port(o,&p)==1&&opens==3&&starts==1&&errno==ERANGE);portcomm_loweruse(o,p.pc);end_request(&p);outside_network_delete(o);
 REQUIRE(nv_udp_state.faults==0&&nv_udp_summary().live_objects==0&&traces==2);
}
static void nested(void) {
 struct nv_udp_record r;struct nv_udp_ticket ticket;struct outside_network *o;struct pending p;
 reset("on");p=request(3,1);memset(&r,0,sizeof(r));r.fd=-1;r.service=77;r.case_id=3;r.event=18;r.reason=17;ticket=nv_udp_enter(&r);REQUIRE(ticket.valid);
 o=network(0);REQUIRE(select_port(o,&p));portcomm_loweruse(o,p.pc);outside_network_delete(o);end_request(&p);nv_udp_leave(ticket,19);
 REQUIRE(nv_udp_state.depth==0&&nv_udp_summary().live_objects==0&&traces==4);
}
static void regressions(void) {
 struct outside_network *o;struct pending p,q;struct nv_udp_record tag;unsigned int i;const char *modes[]={NULL,"off","on"};
 for(i=0;i<3;i++){reset(modes[i]);o=network(0);p=request(1,0);REQUIRE(select_port(o,&p));portcomm_loweruse(o,p.pc);outside_network_delete(o);REQUIRE(traces==0&&clocks==0&&nv_udp_state.identity==0);}
 reset("off");errno=EDOM;nv_research_socket_begin((void*)1,(void*)1,41);nv_research_socket_use((void*)1,(void*)1,41);nv_research_socket_end((void*)1,41);REQUIRE(errno==EDOM&&traces==0);
 reset("on");o=network(0);p=request(1,1);REQUIRE(select_ifport(o,&p,0,interface(o))==0&&opens==0&&starts==0&&traces==0);end_request(&p);outside_network_delete(o);
#ifndef DISABLE_EXPLICIT_PORT_RANDOMISATION
 reset("on");o=network(0);p=request(1,1);fetch_fail=1;REQUIRE(select_port(o,&p)==0&&fetches==3&&opens==0&&traces==0);end_request(&p);outside_network_delete(o);
#endif
 for(i=0;i<2;i++){reset("on");o=network(0);p=request(1,1);socket_fail=1;socket_inuse=(int)i;REQUIRE(select_port(o,&p)==0&&opens==(i?3u:1u)&&starts==0&&traces==0);end_request(&p);outside_network_delete(o);REQUIRE(nv_udp_summary().live_objects==0);}
 reset("on");o=network(0);p=request(1,1);o->udp_connect=connect_fail=1;REQUIRE(select_port(o,&p)==0&&connects==1&&closes==1&&starts==0&&traces==0&&errno==ENOENT);end_request(&p);outside_network_delete(o);
 for(i=0;i<8;i++){
  reset("on");o=network(0);p=request(1,1);
  if(i==0)clock_fail=1;
  if(i==1)trace_fail=1;
  if(i==2)nv_udp_state.identity=UINT64_MAX;
  if(i==3)selected_fd=-2;
  if(i==4)o->unused_fds->cp->nv_socket.socket=9;
  REQUIRE(select_port(o,&p)==1&&p.pc->num_outstanding==1&&starts==1&&errno==ERANGE);
  if(i==5)p.pc->cp->fd++;
  if(i==6)p.pc->cp->nv_socket.fd++;
  if(i==7){q=request(2,0);nv_research_socket_use(&p.pc->cp->nv_socket,&q.nv_pending,41);}
  if(i==3)p.pc->cp->fd=41;
  portcomm_loweruse(o,p.pc);REQUIRE(closes==1&&errno==ENOENT&&nv_udp_state.faults&&nv_udp_summary().live_objects>0);
  end_request(&p);outside_network_delete(o);selected_fd=41;
 }
#ifndef DISABLE_EXPLICIT_PORT_RANDOMISATION
 shared(1);
 reset("on");o=network(0);p=request(1,0);REQUIRE(select_port(o,&p));q=request(1,1);reuse_port=1;REQUIRE(select_port(o,&q)&&nv_udp_summary().identity_faults==1);portcomm_loweruse(o,p.pc);portcomm_loweruse(o,p.pc);end_request(&q);outside_network_delete(o);
#endif
 reset("on");memset(&tag,0,sizeof(tag));p=request(1,1);errno=EDOM;nv_research_socket_begin(&tag,&p.nv_pending,-1);REQUIRE(errno==EDOM&&nv_udp_summary().identity_faults==1);
}
int main(int argc,char **argv) {
 if(argc!=2)return 64;
 if(strcmp(argv[1],"--selftest")==0){regressions();puts("socket binding regression checks passed");return 0;}
 if(strcmp(argv[1],"--single")==0)single(0,0,0,41);
 else if(strcmp(argv[1],"--reuse")==0)single(1,0,0,41);
 else if(strcmp(argv[1],"--retired")==0)single(0,1,0,41);
 else if(strcmp(argv[1],"--event-failure")==0)single(0,0,1,41);
 else if(strcmp(argv[1],"--zero")==0)single(0,0,0,0);
 else if(strcmp(argv[1],"--retry")==0)retry_fixture();
 else if(strcmp(argv[1],"--shared")==0)shared(0);
 else if(strcmp(argv[1],"--shutdown")==0)shutdown_fixture();
 else if(strcmp(argv[1],"--nested")==0)nested();
 else return 64;
 REQUIRE(fwrite(records,128,traces,stdout)==traces);return 0;
}
