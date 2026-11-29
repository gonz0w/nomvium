/* SPDX-License-Identifier: BSD-3-Clause */
#include "nomvium-completion.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <limits.h>
#include <openssl/sha.h>

/* One bounded record, no process-shared pthread state or blocking spin lock.
 * Death with the lock held is uncertainty: no actor can repair or steal it.
 * The independent poison bit makes failed producer admission sticky. */
static int enter(struct nv_completion *c) {
	unsigned expected=0;
	return c && !atomic_load_explicit(&c->poisoned,memory_order_acquire) &&
	    atomic_compare_exchange_strong_explicit(&c->lock,&expected,1,
	    memory_order_acquire,memory_order_relaxed);
}
static void leave(struct nv_completion *c) {
	atomic_store_explicit(&c->lock,0,memory_order_release);
}
void nv_fail(struct nv_completion *c) {
	if(c) atomic_store_explicit(&c->poisoned,1,memory_order_release);
}
int nv_active(struct nv_completion *c) {
	return c && atomic_load_explicit(&c->mode,memory_order_acquire)!=0;
}
struct nv_completion *nv_create(void) {
	struct nv_completion *c=mmap(NULL,sizeof(*c),PROT_READ|PROT_WRITE,
	    MAP_ANON|MAP_SHARED,-1,0);
	if(c==MAP_FAILED) return NULL;
	atomic_init(&c->lock,0); atomic_init(&c->poisoned,0); atomic_init(&c->mode,0);
	if(!atomic_is_lock_free(&c->lock) || !atomic_is_lock_free(&c->poisoned) ||
	    !atomic_is_lock_free(&c->mode)) {
		(void)munmap(c,sizeof(*c)); return NULL;
	}
	return c;
}
int nv_detach(struct nv_completion *c) {
	return c && munmap(c,sizeof(*c))==0;
}
static int hex64(const char *s) {
	size_t i;
	if(!s || strlen(s)!=64) return 0;
	for(i=0;i<64;i++) if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f'))) return 0;
	return 1;
}
static int zone_name(const char *s) {
	size_t i,n=s?strlen(s):0;
	if(n<2 || n>255 || s[n-1]!='.') return 0;
	for(i=0;i<n;i++) if(!((s[i]>='a'&&s[i]<='z')||(s[i]>='0'&&s[i]<='9')||s[i]=='-'||s[i]=='.')) return 0;
	return 1;
}
static int capture(struct nv_completion *c,const char *file) {
	struct stat before,after;
	unsigned char hash[SHA256_DIGEST_LENGTH];
	char text[65], extra;
	size_t used=0,i;
	ssize_t n;
	int ok=0,fd=open(file,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
	if(fd<0) return 0;
	if(fstat(fd,&before)!=0 || !S_ISREG(before.st_mode) || before.st_uid!=0 ||
	    (before.st_mode&07777)!=0644 || before.st_nlink!=1 ||
	    before.st_size<1 || before.st_size>NV_ZONE_BYTES) goto out;
	while(used<(size_t)before.st_size) {
		n=read(fd,c->data+used,(size_t)before.st_size-used);
		if(n<=0) goto out;
		used+=(size_t)n;
	}
	if(read(fd,&extra,1)!=0 || fstat(fd,&after)!=0 ||
	    before.st_dev!=after.st_dev || before.st_ino!=after.st_ino ||
	    before.st_uid!=after.st_uid || before.st_gid!=after.st_gid ||
	    before.st_mode!=after.st_mode || before.st_nlink!=after.st_nlink ||
	    before.st_size!=after.st_size || before.st_mtime!=after.st_mtime ||
	    before.st_ctime!=after.st_ctime || memchr(c->data,0,used)!=NULL) goto out;
	if(!SHA256((unsigned char*)c->data,used,hash)) goto out;
	for(i=0;i<sizeof(hash);i++) {
		static const char digits[]="0123456789abcdef";
		text[i*2]=digits[hash[i]>>4]; text[i*2+1]=digits[hash[i]&15];
	}
	text[64]=0;
	if(strcmp(text,c->digest)!=0) goto out;
	c->bytes=used;
	memset(c->data+used,0,NV_PARSE_PADDING);
	ok=1;
out:
	if(close(fd)!=0) ok=0; /* Once, including every failure. */
	return ok;
}
int nv_begin(struct nv_completion *c,const char *zone,uint32_t serial,
    const char *digest,const char *attempt,const char *file) {
	int ok=0;
	if(!zone_name(zone)||!hex64(digest)||!hex64(attempt)||!file||!enter(c)) return 0;
	if((c->phase!=NV_OFF && c->phase!=NV_DONE) || c->generation==UINT64_MAX ||
	    strcmp(c->attempt,attempt)==0) goto out;
	if(c->requester && c->requester!=getpid()) { nv_fail(c); goto out; }
	c->phase=NV_PREPARING; c->mode=1; c->generation++;
	c->requester=getpid();
	c->events=0; c->allow_reload=0;c->dispatched=0;
	c->owner=c->old_worker=c->old_main=c->new_worker=0;
	strcpy(c->zone,zone); strcpy(c->digest,digest); strcpy(c->attempt,attempt);
	c->serial=serial;
	if(!capture(c,file)) { nv_fail(c); goto out; }
	c->allow_reload=1; c->phase=NV_QUEUED; ok=1;
out:
	leave(c); return ok;
}
int nv_snapshot(struct nv_completion *c,struct nv_snapshot *s) {
	if(!s || !enter(c)) return 0;
	memset(s,0,sizeof(*s));
	s->phase=c->phase; s->events=c->events; s->generation=c->generation;
	s->serial=c->serial; s->owner=c->owner;
	s->old_worker=c->old_worker;s->old_main=c->old_main;s->new_worker=c->new_worker;
	memcpy(s->zone,c->zone,sizeof(s->zone));
	memcpy(s->digest,c->digest,sizeof(s->digest));
	memcpy(s->attempt,c->attempt,sizeof(s->attempt));
	leave(c);
	return !atomic_load_explicit(&c->poisoned,memory_order_acquire);
}
int nv_allow_reload(struct nv_completion *c) {
	int ok=0;
	if(!enter(c)) return 0;
	if(!c->mode) ok=1;
	else if(c->requester==getpid() && c->phase==NV_QUEUED && c->allow_reload) { c->allow_reload=0;ok=1; }
	else nv_fail(c);
	leave(c);return ok;
}
int nv_take_parse(struct nv_completion *c,const char *zone,char *data,size_t cap,
    size_t *bytes,uint64_t *generation,uint32_t *serial) {
	int ok=0;
	if(!zone||!data||!bytes||!generation||!serial||!enter(c)) return 0;
	if(c->phase!=NV_QUEUED||c->allow_reload||c->dispatched!=c->generation||strcmp(zone,c->zone)!=0||
	    cap<c->bytes+NV_PARSE_PADDING) { nv_fail(c);goto out; }
	memcpy(data,c->data,c->bytes+NV_PARSE_PADDING);
	*bytes=c->bytes;*generation=c->generation;*serial=c->serial;
	c->owner=getpid();c->phase=NV_PARSING;ok=1;
out:
	leave(c);return ok;
}
int nv_dispatch(struct nv_completion *c,uint64_t *generation) {
	int ok=0;
	if(!generation || !enter(c)) { nv_fail(c);return 0; }
	if(c->requester!=getpid() || c->phase!=NV_QUEUED || c->allow_reload ||
	    c->dispatched || *generation) nv_fail(c);
	else { c->dispatched=c->generation;*generation=c->generation;ok=1; }
	leave(c);return ok;
}
int nv_parsed(struct nv_completion *c,uint64_t generation,uint32_t serial,unsigned errors) {
	int ok=0;
	if(!enter(c)) { nv_fail(c);return 0; }
	if(c->owner!=getpid()||c->generation!=generation||c->phase!=NV_PARSING||serial!=c->serial||errors) nv_fail(c);
	else { c->phase=NV_PARSED;ok=1; }
	leave(c);return ok;
}
int nv_bind_old(struct nv_completion *c,uint64_t generation,pid_t owner,pid_t worker,pid_t main) {
	int ok=0;
	if(!enter(c)) { nv_fail(c);return 0; }
	if(c->owner!=getpid()||owner!=getpid()||c->generation!=generation||c->phase!=NV_PARSED||worker<=0||main<=0||
	    owner==worker||owner==main||worker==main||c->old_worker||c->old_main) nv_fail(c);
	else { c->owner=owner;c->old_worker=worker;c->old_main=main;ok=1; }
	leave(c);return ok;
}
int nv_start_worker(struct nv_completion *c,uint64_t generation,pid_t pid) {
	int ok=0;
	if(!enter(c)) { nv_fail(c);return 0; }
	if(c->owner!=getpid()||c->generation!=generation||c->phase!=NV_PARSED||pid<=0||pid==c->old_worker||
	    pid==c->old_main||pid==c->owner||c->new_worker) nv_fail(c);
	else { c->new_worker=pid;ok=1; }
	leave(c);return ok;
}
int nv_ready(struct nv_completion *c,uint64_t generation,pid_t pid) {
	int ok=0;
	if(!enter(c)) { nv_fail(c);return 0; }
	if(c->owner!=getpid()||c->generation!=generation||c->phase!=NV_PARSED||pid<=0||pid!=c->new_worker||
	    (c->events&NV_READY)) nv_fail(c);
	else { c->events|=NV_READY;ok=1; }
	leave(c);return ok;
}
int nv_reaped(struct nv_completion *c,uint64_t generation,pid_t pid,int status) {
	unsigned bit=0;
	int ok=0;
	if(!enter(c)) { nv_fail(c);return 0; }
	if(pid==c->old_worker) bit=NV_OLD_WORKER;
	if(pid==c->old_main) bit=NV_OLD_MAIN;
	if(c->owner!=getpid()||c->generation!=generation||c->phase!=NV_PARSED||pid<=0||!bit||
	    (c->events&bit)||(!WIFEXITED(status)&&!WIFSIGNALED(status))) nv_fail(c);
	else { c->events|=bit;ok=1; }
	leave(c);return ok;
}
int nv_retired(struct nv_completion *c,uint64_t generation) {
	int ok=0;
	if(!enter(c)) { nv_fail(c);return 0; }
	if(c->owner!=getpid()) nv_fail(c);
	else if(c->generation==generation&&c->phase==NV_PARSED&&c->events==NV_ALL) {
		c->phase=NV_RETIRED;ok=1;
	}
	leave(c);return ok;
}
int nv_complete(struct nv_completion *c,uint64_t generation,int quiet) {
	int ok=0;
	if(!enter(c)) { nv_fail(c);return 0; }
	if(c->requester!=getpid()||c->generation!=generation||c->phase!=NV_RETIRED||!quiet) nv_fail(c);
	else { c->phase=NV_DONE;ok=1; }
	leave(c);return ok;
}

/* Owned protocol only: fixed tiny frames, already nonblocking private FD.
 * A partial send/read or deadline failure is uncertainty, never replayed. */
int nv_send_frame(int fd,const void *data,size_t bytes) {
	int flags=fcntl(fd,F_GETFL,0);
	return data && bytes>0 && bytes<=32 && flags>=0 && (flags&O_NONBLOCK) &&
	    write(fd,data,bytes)==(ssize_t)bytes;
}
int nv_read_frame(int fd,void *data,size_t bytes) {
	struct timespec start,now;
	struct pollfd p={fd,POLLIN,0};
	size_t used=0;
	int flags=fcntl(fd,F_GETFL,0),rc;
	if(!data || bytes<1 || bytes>32 || flags<0 || !(flags&O_NONBLOCK) ||
	    clock_gettime(CLOCK_MONOTONIC,&start)!=0) return 0;
	while(used<bytes) {
		ssize_t n;
		if(clock_gettime(CLOCK_MONOTONIC,&now)!=0 || now.tv_sec<start.tv_sec ||
		    now.tv_sec-start.tv_sec>2 ||
		    (now.tv_sec-start.tv_sec==2 && now.tv_nsec>=start.tv_nsec)) return 0;
		rc=poll(&p,1,10);
		if(rc<0) { if(errno==EINTR) continue;return 0; }
		if(!rc) continue;
		if(!(p.revents&POLLIN) || (p.revents&(POLLERR|POLLNVAL))) return 0;
		n=read(fd,(char*)data+used,bytes-used);
		if(n<0 && (errno==EINTR || errno==EAGAIN)) continue;
		if(n<=0) return 0;
		used+=(size_t)n;
	}
	return 1;
}
