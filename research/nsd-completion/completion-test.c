/* SPDX-License-Identifier: BSD-3-Clause */
/* Portable source test: no daemon, socket, fork, signal or target binary runs.
 * Only this test's newly created inode gets a synthetic uid=0 fstat projection.
 * Build the production module separately with -Dfstat=nv_fixture_fstat. */
#include "nomvium-completion.h"
#include <sys/stat.h>
#include <sys/wait.h>
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/sha.h>
#include <zone.h>

static dev_t fixture_dev;
static ino_t fixture_ino;
static unsigned fixture_number;
static const char *directory;
static const char zone_text[] =
    "$ORIGIN home.arpa.\n$TTL 60\n"
    "@ IN SOA ns.home.arpa. hostmaster.home.arpa. 42 60 60 3600 60\n"
    "@ IN NS ns.home.arpa.\nns IN A 192.0.2.1\nhost IN A 192.0.2.42\n";
static const char attempt[] =
    "7777777777777777777777777777777777777777777777777777777777777777";

int nv_fixture_fstat(int fd,struct stat *s)
{
    int rc=fstat(fd,s);
    if(rc==0 && s->st_dev==fixture_dev && s->st_ino==fixture_ino) s->st_uid=0;
    return rc;
}
static void digest(const char *text,char out[65])
{
    unsigned char sum[32]; size_t i;
    assert(SHA256((const unsigned char *)text,strlen(text),sum));
    for(i=0;i<32;i++) sprintf(out+i*2,"%02x",sum[i]);
}
static void fixture(const char *text,char path[1024],char hash[65])
{
    struct stat s; int fd;
    assert(snprintf(path,1024,"%s/zone-%u",directory,++fixture_number)<1024);
    fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0644); assert(fd>=0);
    assert(write(fd,text,strlen(text))==(ssize_t)strlen(text));
    assert(fchmod(fd,0644)==0 && fstat(fd,&s)==0 && close(fd)==0);
    fixture_dev=s.st_dev; fixture_ino=s.st_ino; digest(text,hash);
}
struct parsed { unsigned soa; uint32_t serial; };
static int32_t accept_rr(zone_parser_t *p,const zone_name_t *name,
    uint16_t type,uint16_t klass,uint32_t ttl,uint16_t len,
    const uint8_t *data,void *user)
{
    struct parsed *r=user; (void)p;(void)name;(void)klass;(void)ttl;
    if(type==ZONE_TYPE_SOA) {
        assert(len>=20); data+=len-20; r->soa++;
        r->serial=(uint32_t)data[0]<<24|(uint32_t)data[1]<<16|
            (uint32_t)data[2]<<8|data[3];
    }
    return ZONE_SUCCESS;
}
static void quiet_log(zone_parser_t *p,uint32_t priority,const char *file,
    size_t line,const char *message,void *user)
{ (void)p;(void)priority;(void)file;(void)line;(void)message;(void)user; }
static int parse_actual(struct nv_completion *c,uint64_t *generation)
{
    char data[NV_ZONE_BYTES+NV_PARSE_PADDING]; size_t bytes;
    uint32_t serial; struct parsed parsed={0};
    zone_parser_t parser; zone_name_buffer_t owner;
    zone_rdata_buffer_t rdata;
    zone_buffers_t buffers={1,&owner,&rdata};
    zone_options_t options={0}; int32_t rc;
    static const uint8_t origin[]={4,'h','o','m','e',4,'a','r','p','a',0};
    assert(nv_take_parse(c,"home.arpa.",data,sizeof(data),&bytes,generation,&serial));
    options.origin.octets=origin;options.origin.length=sizeof(origin);
    options.default_class=1;options.default_ttl=60;options.no_includes=1;
    options.accept.callback=accept_rr;options.log.callback=quiet_log;
    rc=zone_parse_string(&parser,&options,&buffers,data,bytes,&parsed);
    return nv_parsed(c,*generation,parsed.serial,rc!=0 || parsed.soa!=1);
}
static struct nv_completion *queue_only(const char *text,uint32_t serial)
{
    char path[1024],hash[65]; struct nv_completion *c=nv_create();
    assert(c);fixture(text,path,hash);
    assert(nv_begin(c,"home.arpa.",serial,hash,attempt,path));
    assert(nv_allow_reload(c)); return c;
}
static struct nv_completion *queued(const char *text,uint32_t serial)
{
    struct nv_completion *c=queue_only(text,serial);uint64_t dispatched=0;
    assert(nv_dispatch(c,&dispatched));return c;
}
static struct nv_completion *parsed(uint64_t *gen)
{
    struct nv_completion *c=queued(zone_text,42);
    assert(parse_actual(c,gen));
    assert(nv_bind_old(c,*gen,getpid(),111,222));
    assert(nv_start_worker(c,*gen,333));return c;
}
static void failed(struct nv_completion *c)
{
    struct nv_snapshot s;
    assert(!nv_snapshot(c,&s));assert(!nv_complete(c,1,1));
    assert(nv_detach(c));
}
int main(int argc,char **argv)
{
    struct nv_completion *c; struct nv_snapshot s;
    char path[1024],hash[65]; uint64_t gen;
    assert(argc==2);directory=argv[1];
    /* Actual local nonblocking frame I/O, without another process or socket. */
    int pair[2];char frame[4];
    assert(pipe(pair)==0);
    assert(fcntl(pair[0],F_SETFL,O_NONBLOCK)==0 && fcntl(pair[1],F_SETFL,O_NONBLOCK)==0);
    assert(nv_send_frame(pair[1],"tag!",4));
    assert(nv_read_frame(pair[0],frame,4) && !memcmp(frame,"tag!",4));
    assert(!nv_send_frame(pair[1],frame,33));
    assert(nv_send_frame(pair[1],"x",1));assert(close(pair[1])==0);
    assert(!nv_read_frame(pair[0],frame,4));assert(close(pair[0])==0);
    /* Two real dispatch admissions before parsing: one frame only. */
    c=queue_only(zone_text,42);uint64_t dispatched=0;
    assert(pipe(pair)==0);
    assert(fcntl(pair[0],F_SETFL,O_NONBLOCK)==0 && fcntl(pair[1],F_SETFL,O_NONBLOCK)==0);
    assert(nv_dispatch(c,&dispatched) && nv_send_frame(pair[1],"tag!",4));
    assert(!nv_dispatch(c,&dispatched));
    assert(nv_read_frame(pair[0],frame,4));assert(read(pair[0],frame,1)==-1);
    assert(close(pair[0])==0 && close(pair[1])==0);failed(c);
    /* Frozen admission/input cases; refuse without pretending a queued task. */
    c=nv_create();assert(c);fixture(zone_text,path,hash);hash[0]=hash[0]=='a'?'b':'a';
    assert(!nv_begin(c,"home.arpa.",42,hash,attempt,path));failed(c);
    c=queued(zone_text,41);assert(!parse_actual(c,&gen));failed(c);
    c=queued("$ORIGIN home.arpa.\n$INCLUDE /definitely-not-opened\n",42);
    assert(!parse_actual(c,&gen));failed(c);
    c=queued("$ORIGIN home.arpa.\n@ IN SOA broken\n",42);
    assert(!parse_actual(c,&gen));failed(c);
    /* The library parses captured bytes even if the owned fixture changes. */
    c=queued(zone_text,42);
    assert(snprintf(path,sizeof(path),"%s/zone-%u",directory,fixture_number)<(int)sizeof(path));
    int fd=open(path,O_WRONLY|O_TRUNC);assert(fd>=0);
    assert(write(fd,"changed\n",8)==8 && close(fd)==0);
    assert(parse_actual(c,&gen));assert(nv_detach(c));
    /* No point DNS answer or partial receipt can grant completion. */
    c=parsed(&gen);assert(nv_ready(c,gen,333));assert(!nv_retired(c,gen));
    assert(nv_reaped(c,gen,111,0));assert(!nv_retired(c,gen));
    assert(nv_snapshot(c,&s) && s.phase==NV_PARSED);
    assert(nv_reaped(c,gen,222,15));assert(nv_retired(c,gen));
    assert(nv_complete(c,gen,1));
    assert(nv_snapshot(c,&s) && s.phase==NV_DONE && s.serial==42 &&
        !strcmp(s.zone,"home.arpa.") && !strcmp(s.attempt,attempt));
    /* A repeated begin cannot issue another generation. */
    fixture(zone_text,path,hash);assert(!nv_begin(c,"home.arpa.",42,hash,attempt,path));
    assert(nv_snapshot(c,&s) && s.generation==gen);assert(nv_detach(c));
    c=parsed(&gen);assert(!nv_reaped(c,gen,333,0));failed(c);
    c=parsed(&gen);assert(!nv_reaped(c,gen,0,0));failed(c);
    c=parsed(&gen);assert(!nv_reaped(c,gen,111,(19<<8)|0x7f));failed(c);
    c=parsed(&gen);nv_fail(c);assert(!nv_reaped(c,gen,111,0));failed(c);
    c=parsed(&gen);assert(!nv_allow_reload(c));failed(c);
    c=parsed(&gen);assert(!nv_ready(c,gen+1,333));failed(c);
    c=parsed(&gen);c->owner=getpid()+1;assert(!nv_ready(c,gen,333));failed(c);
    c=parsed(&gen);assert(!nv_complete(c,gen,0));failed(c);
    c=parsed(&gen);atomic_store(&c->lock,1);assert(!nv_snapshot(c,&s));
    nv_fail(c);atomic_store(&c->lock,0);failed(c);
    printf("completion/parser source cases passed; no native lifecycle proof\n");
    return 0;
}
