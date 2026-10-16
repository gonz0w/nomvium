/* SPDX-License-Identifier: BSD-3-Clause */
/* Unwired fixed native entry. No main/CLI and no installed/native qualification. */
#if !defined(__OpenBSD__) || !defined(__amd64__)
#error Authenticated native OpenBSD amd64 headers and inputs are required
#endif
#include <sys/types.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include "c-supervisor-owner.h"
typedef char nv_co_pid_width[sizeof(pid_t)*CHAR_BIT==32&&(pid_t)-1<0?1:-1];
typedef char nv_co_uid_width[sizeof(uid_t)*CHAR_BIT==32&&(uid_t)-1>0?1:-1];
typedef char nv_co_int_width[sizeof(int)*CHAR_BIT==32?1:-1];
#define NV_CO_INFO_WIDTH(field) typedef char nv_co_##field[sizeof(((siginfo_t *)0)->field)*CHAR_BIT==32?1:-1]
NV_CO_INFO_WIDTH(si_pid);NV_CO_INFO_WIDTH(si_signo);NV_CO_INFO_WIDTH(si_uid);NV_CO_INFO_WIDTH(si_code);NV_CO_INFO_WIDTH(si_status);
#undef NV_CO_INFO_WIDTH
#define NV_CO_PROC_WIDTH(field) typedef char nv_co_##field[sizeof(((struct kinfo_proc *)0)->field)*CHAR_BIT==32?1:-1]
NV_CO_PROC_WIDTH(p_pid);NV_CO_PROC_WIDTH(p_ppid);NV_CO_PROC_WIDTH(p__pgid);NV_CO_PROC_WIDTH(p_sid);NV_CO_PROC_WIDTH(p_uid);
#undef NV_CO_PROC_WIDTH
/* Fixed private names and vectors in the exclusive held job directory. The
 * native driver must authenticate bytes/installed ABI/profile/namespace/phase
 * budgets independently before connecting this internal API. No supplied argv. */
#include "bootstrap-registry.h"
#include "c-supervisor-completion.h"
#include <sha2.h>
typedef char nv_co_offset_width[sizeof(off_t)*CHAR_BIT==64&&(off_t)-1<0?1:-1];
typedef char nv_co_sha_text[SHA256_DIGEST_STRING_LENGTH==65?1:-1];
struct nv_co_native_input {
 struct nv_co_input binding;
 struct nv_boot_capsule capsule; /* Independently authenticated expected command facts. */
 char source_file[65]; /* Held supervisor.c bytes, separate from closure binding.input. */
 /* root, empty input, command stdout/stderr, history, executable, source.
  * All descriptors >=4, distinct; parent routes remain CLOEXEC. */
 int files[7];
 int (*qualified)(void *,enum nv_co_op,int,int);
 int (*reserved)(void *,enum nv_co_op,int,int);
 /* Actual completion-phase profile/route/VM authority and reviewed bounded
  * metadata transport remain mandatory producer work, never zero-return stubs. */
 int (*completion_qualified)(void *);
 void (*publish_completion)(void *,const struct nv_co_completion_record *,size_t,struct nv_co_publication *);

 void *authority;
};
struct nv_co_native {
 struct nv_co_native_input in;struct stat initial[7],outer[3];
 struct nv_boot_controls controls;uint64_t control_last;
 int child,kq,channel,channel_write,reaped,identified,local_error;char token;
};
static uint64_t nv_co_native_now(void *ctx) {
 struct timespec t;(void)ctx;
 if(clock_gettime(CLOCK_MONOTONIC,&t)!=0||t.tv_sec<0||t.tv_nsec<0||t.tv_nsec>=1000000000||
  (uint64_t)t.tv_sec>(UINT64_MAX-(uint64_t)t.tv_nsec)/NV_CO_NS)return 0;
 return (uint64_t)t.tv_sec*NV_CO_NS+(uint64_t)t.tv_nsec;
}
/* These are actual native operations, never model success callbacks. The still
 * missing qualified producer must authenticate current kernel/profile/ABI/VM,
 * installation/aliases/runtime closure and actual text inode against held FD12. */
static int nv_co_control_guard(void *ctx) {
 struct nv_co_native *c=ctx;uint64_t now=nv_co_native_now(c);
 if(getpid()!=c->in.binding.outer||getppid()!=c->in.capsule.parent||getuid()!=0||geteuid()!=0||
  now==0||now<c->in.binding.start_ns||now<c->control_last||now>=c->in.capsule.exec_end||now>=c->in.capsule.stage_end){errno=EPERM;return -1;}
 c->control_last=now;
 return c->in.qualified(c->in.authority,NV_CO_PREFLIGHT,0,c->child);
}
static int nv_co_control_digest(void *ctx,int fd,off_t size,char out[65]) {
 struct nv_co_native *c=ctx;SHA2_CTX hash;unsigned char data[128*1024];off_t offset=0;
 c->controls.hash_complete=0;
 if((fd!=10&&fd!=12)||size<=0||(uint64_t)size>NV_BOOT_IMAGE_MAX){errno=EINVAL;return -1;}
 SHA256Init(&hash);
 while(offset<size) {
  size_t count=(uint64_t)(size-offset)>sizeof(data)?sizeof(data):(size_t)(size-offset);
  ssize_t n;int saved,after;
  if(nv_boot_control_guard(&c->controls)!=0)return -1;
  c->controls.hash_attempted=1;c->controls.hash_fd=fd;c->controls.hash_offset=offset;c->controls.hash_wanted=(int64_t)count;
  n=pread(fd,data,count,offset);saved=errno;
  c->controls.hash_result=n;c->controls.hash_errno=saved;
  if(c->controls.hash_reads==UINT64_MAX||(n>0&&c->controls.hash_bytes>UINT64_MAX-(uint64_t)n)){errno=EOVERFLOW;return -1;}
  c->controls.hash_reads++;if(n>0)c->controls.hash_bytes+=(uint64_t)n;
  after=nv_boot_control_guard(&c->controls);errno=saved;
  if(after||n<0||(size_t)n!=count)return -1;
  SHA256Update(&hash,data,count);offset+=(off_t)count;
 }
 if(SHA256End(&hash,out)!=out){errno=EIO;return -1;}
 c->controls.hash_complete=1;
 return nv_boot_control_guard(&c->controls);
}
static int nv_co_native_metadata(struct nv_co_native *c,struct nv_co_value *v) {
 struct kinfo_proc p;size_t n=sizeof(p);int mib[6]={CTL_KERN,KERN_PROC,KERN_PROC_PID,c->child,(int)sizeof(p),1};
 memset(&p,0,sizeof(p));
 if(sysctl(mib,6,&p,&n,NULL,0)!=0)return -1;
 if(n!=sizeof(p)||p.p_pid!=c->child||p.p_ppid!=c->in.binding.outer||(p.p_uid!=c->in.binding.uid&&!(c->in.binding.job==NV_CO_UID&&p.p_uid==0))){errno=ECHILD;return -1;}
 if(v!=NULL){v->parent=p.p_ppid;v->group=p.p__pgid;v->session=p.p_sid;v->uid=p.p_uid;}
 if(c->identified&&(p.p__pgid!=c->child||p.p_sid!=c->child)){errno=ECHILD;return -1;}
 return 0;
}
static int nv_co_native_routes(struct nv_co_native *c) {
 for(int fd=0;fd<3;fd++) {
  struct stat st;int access=fcntl(fd,F_GETFL);
  if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_uid!=0||st.st_nlink!=1||
   (st.st_mode&07777)!=0600||st.st_dev!=c->outer[fd].st_dev||st.st_ino!=c->outer[fd].st_ino||
   st.st_size<0||st.st_size>65536||fcntl(fd,F_GETFD)!=0||access<0||
   (access&O_ACCMODE)!=(fd==0?O_RDONLY:O_RDWR)||(fd==0&&st.st_size!=0)){errno=EPERM;return -1;}
 }

 static const char *const names[7]={NULL,"command-input","command-output","command-error","history",NULL,"supervisor.c"};
 for(unsigned i=0;i<7;i++) {
  struct stat st,path;int fd=c->in.files[i],flags,access;
  if(fstat(fd,&st)!=0)return -1;
  flags=fcntl(fd,F_GETFD);access=fcntl(fd,F_GETFL);
  if(flags!=FD_CLOEXEC||access<0||st.st_uid!=0||
   st.st_dev!=c->initial[i].st_dev||st.st_ino!=c->initial[i].st_ino||st.st_mode!=c->initial[i].st_mode||
   (i==0&&(!S_ISDIR(st.st_mode)||(st.st_mode&07777)!=0700))||
   (i!=0&&(!S_ISREG(st.st_mode)||st.st_nlink!=1||st.st_size<0))){errno=EPERM;return -1;}
  if(i==1&&(access&O_ACCMODE)!=O_RDONLY){errno=EPERM;return -1;}
  if(i>=2&&i<=4&&((access&O_ACCMODE)!=O_RDWR||(st.st_mode&07777)!=0600)){errno=EPERM;return -1;}
  if((i==1&&st.st_size!=0)||((i==2||i==3)&&st.st_size>65536)||(i==4&&st.st_size>=8*1024*1024)||(i>=5&&st.st_size>64*1024*1024)){errno=EFBIG;return -1;}
  if(i==5){const char *exe=(c->in.binding.job==NV_CO_COMPILE||c->in.binding.job==NV_CO_PROBE)?"/usr/bin/cc":"fixture";
   if(fstatat(c->in.files[0],exe,&path,AT_SYMLINK_NOFOLLOW)!=0||path.st_dev!=st.st_dev||path.st_ino!=st.st_ino){errno=EPERM;return -1;}
  }
  if(names[i]!=NULL&&(fstatat(c->in.files[0],names[i],&path,AT_SYMLINK_NOFOLLOW)!=0||path.st_dev!=st.st_dev||path.st_ino!=st.st_ino)){errno=EPERM;return -1;}
  if(i>=5&&(access&O_ACCMODE)!=O_RDONLY){errno=EPERM;return -1;}
 }
 return 0;
}
static int nv_co_native_guard(void *ctx,enum nv_co_op op,int after,int reserve,int pid) {
 struct nv_co_native *c=ctx;
 if(getpid()!=c->in.binding.outer||geteuid()!=0||getuid()!=0||pid!=c->child){errno=EPERM;return -1;}
 if(reserve) {
  /* After sole terminal reap: never query or mutate a recycled target. Only
   * positive PID/group signal-zero absence probes remain permitted. */
  if(c->reaped) {
   if(op!=NV_CO_REAP||!after)if(op!=NV_CO_PID&&op!=NV_CO_GROUP){errno=ECHILD;return -1;}
  } else {
   struct nv_co_value v;memset(&v,0,sizeof(v));
   if(nv_co_native_metadata(c,&v)!=0||v.group!=c->child||v.session!=c->child){errno=ECHILD;return -1;}
  }
  return c->in.reserved(c->in.authority,op,after,pid);
 }
 if(c->local_error){errno=c->local_error;return -1;}
 if(nv_boot_controls_verify(&c->controls)!=0){errno=EPERM;return -1;}
 if(nv_co_native_routes(c)!=0)return -1;
 if(c->child>0&&!c->reaped&&nv_co_native_metadata(c,NULL)!=0)return -1;
 return c->in.qualified(c->in.authority,op,after,pid);
}
static void nv_co_child(struct nv_co_native *c,int channel) {
 int saved;char *const env[]={"PATH=/bin:/usr/bin:/sbin:/usr/sbin","LC_ALL=C",NULL};
 if(fchdir(c->in.files[0])!=0||dup2(c->in.files[1],0)<0||dup2(c->in.files[2],1)<0||
  dup2(c->in.files[3],2)<0||dup2(channel,3)<0||fcntl(3,F_SETFD,FD_CLOEXEC)<0)goto failed;
 closefrom(4);
 if(setsid()<0||kill(getpid(),SIGSTOP)!=0)goto failed;
 execve(nv_boot_vectors[c->in.binding.job-1][0],(char *const *)nv_boot_vectors[c->in.binding.job-1],env);
failed:
 saved=errno;
 /* Atomic <=PIPE_BUF nonblocking write, exactly one attempt. EOF without
  * NOTE_EXEC is never exec proof, including when this error write itself fails. */
 (void)write(3,&saved,sizeof(saved));_exit(127);
}
static void nv_co_native_events(struct nv_co_native *c,struct nv_co_value *v,
 struct kevent *events,int n) {
 v->events=n>=0&&n<=2?(unsigned)n:0;
 for(unsigned i=0;i<v->events;i++) {
  v->event[i].ident=events[i].ident;v->event[i].filter=events[i].filter;
  v->event[i].flags=events[i].flags;v->event[i].fflags=events[i].fflags;
  v->event[i].data=events[i].data;v->event[i].token=events[i].udata==&c->token;
 }
}
static void nv_co_native_call(void *ctx,enum nv_co_op op,int pid,struct nv_co_value *v) {
 struct nv_co_native *c=ctx;int raw=0,saved;pid_t p;
 struct timespec zero={0,0};struct kevent events[2];siginfo_t info;
 v->result=-1;
 switch(op) {
 case NV_CO_PREFLIGHT: {
  struct sigaction action;sigset_t mask;
  if(sigaction(SIGCHLD,NULL,&action)!=0||sigprocmask(SIG_BLOCK,NULL,&mask)!=0)break;
  if(action.sa_handler!=SIG_DFL||(action.sa_flags&SA_NOCLDWAIT)!=0){errno=EPERM;break;}
  for(int sig=1;sig<NSIG;sig++)if(sigismember(&mask,sig)==1){errno=EPERM;goto finish;}
  v->result=0;break;
 }
 case NV_CO_FORK: {
  p=fork();saved=errno;
  if(p==0)nv_co_child(c,c->channel_write);
  if(p>0)c->child=p;
  if(close(c->channel_write)!=0)c->local_error=errno;
  c->channel_write=-1;
  errno=saved;v->result=p;break;
 }
 case NV_CO_STOP: case NV_CO_REAP:
  p=waitpid(pid,&raw,WNOHANG|(op==NV_CO_STOP?WUNTRACED:0));saved=errno;v->result=p;
  if(p>0){v->raw_present=1;v->raw=(uint32_t)(unsigned)raw;v->terminal=WIFEXITED(raw)||WIFSIGNALED(raw);if(WIFSTOPPED(raw))v->status=WSTOPSIG(raw);if(v->terminal)c->reaped=1;}
  errno=saved;break;
 case NV_CO_IDENTITY:
  v->result=nv_co_native_metadata(c,v);saved=errno;
  if(v->result==0&&v->group==pid&&v->session==pid)c->identified=1;
  errno=saved;break;
 case NV_CO_REGISTER:
  EV_SET(&events[0],pid,EVFILT_PROC,EV_ADD|EV_ENABLE|EV_CLEAR|EV_RECEIPT,NOTE_EXEC|NOTE_EXIT,0,&c->token);
  v->result=kevent(c->kq,events,1,&events[1],1,&zero);saved=errno;
  nv_co_native_events(c,v,&events[1],v->result);errno=saved;break;
 case NV_CO_EVENT:
  memset(events,0,sizeof(events));v->result=kevent(c->kq,NULL,0,events,2,&zero);saved=errno;
  nv_co_native_events(c,v,events,v->result);errno=saved;break;
 case NV_CO_RESUME:v->result=kill(pid,SIGCONT);break;
 case NV_CO_KILL:v->result=kill(-pid,SIGKILL);break;
 case NV_CO_PID:v->result=kill(pid,0);break;
 case NV_CO_GROUP:v->result=kill(-pid,0);break;
 case NV_CO_CHANNEL: {
  int payload=0;ssize_t count=read(c->channel,&payload,sizeof(payload));saved=errno;
  v->result=(int)count;
  if(count==(ssize_t)sizeof(payload)){v->raw_present=1;v->raw=(uint32_t)(unsigned)payload;}
  if(count>0){
   char b[128];unsigned n=(unsigned)snprintf(b,sizeof(b),"exec-error channel bytes=%zd:",count);
   const unsigned char *bytes=(const unsigned char *)&payload;
   for(ssize_t i=0;i<count&&n+3<sizeof(b);i++)n+=(unsigned)snprintf(b+n,sizeof(b)-n,"%02x",bytes[i]);
   if(n+1<sizeof(b)){b[n++]='\n';(void)write(2,b,n);}
  }
  errno=saved;break;
 }
 case NV_CO_OBSERVE:
  memset(&info,0,sizeof(info));v->result=waitid(P_PID,(id_t)pid,&info,WEXITED|WNOHANG|WNOWAIT);saved=errno;
  if(v->result==0){v->info_present=1;v->pid=info.si_pid;v->signo=info.si_signo;if(info.si_pid!=0||info.si_signo!=0){v->uid=info.si_uid;v->code=info.si_code;v->status=info.si_status;}}
  errno=saved;break;
 }
finish:v->error=errno;
}
static ssize_t nv_co_native_write(void *ctx,const char *b,size_t n) {
 struct nv_co_native *c=ctx;return write(c->in.files[4],b,n);
}
static void nv_co_native_pause(void *ctx) {struct timespec t={0,10000000};(void)ctx;(void)nanosleep(&t,NULL);}
static void nv_co_native_abi(struct nv_co_input *b) {
 b->chld=SIGCHLD;b->exited=CLD_EXITED;b->killed=CLD_KILLED;b->dumped=CLD_DUMPED;
 b->stop_signal=SIGSTOP;b->eintr=EINTR;b->eagain=EAGAIN;b->echild=ECHILD;b->esrch=ESRCH;
 b->filter=EVFILT_PROC;b->receipt_flags=EV_ERROR;b->exec_flags=EV_ADD|EV_ENABLE|EV_CLEAR|EV_RECEIPT;
 b->exit_flags=b->exec_flags|EV_EOF|EV_ONESHOT;
 b->event_flags=b->exit_flags;
 b->exec_note=NOTE_EXEC;b->exit_note=NOTE_EXIT;
}
/* Typed internal entry, no target/argv/duration/authority learned from receipts.
 * Native driver authentication of fixed executable/source/vector digests is
 * mandatory and deliberately external, not silently inferred from fstat. */
int nv_c_supervisor_native(const struct nv_co_native_input *input,struct nv_co_report *r,struct nv_boot_control_report *controls) {
 struct nv_co_native c;struct nv_co_ops ops={nv_co_native_now,nv_co_native_guard,nv_co_native_call,nv_co_native_write,nv_co_native_pause};
 int result=1,ambient=errno;
 if(controls==NULL)return 1;memset(controls,0,sizeof(*controls));
 if(input==NULL||r==NULL)return 1;
 memset(&c,0,sizeof(c));c.in=*input;c.kq=c.channel=c.channel_write=-1;
 memset(r,0,sizeof(*r));r->failed=1;
 /* Complete image main must capture actual start before capsule parsing; do
  * not renew the start here after authentication/preparation. */
 {uint64_t now=nv_co_native_now(&c);if(c.in.binding.start_ns==0||now==0||now<c.in.binding.start_ns)goto done;}
 if(c.in.binding.outer!=getpid()||(c.in.binding.job==NV_CO_UID?c.in.binding.uid==0:c.in.binding.uid!=0)||getuid()!=0||geteuid()!=0||c.in.binding.version!=2||c.in.binding.exec_end_ns==0||c.in.qualified==NULL||c.in.reserved==NULL)goto done;
 if(c.in.qualified(c.in.authority,NV_CO_PREFLIGHT,0,0)!=0)goto done;
 /* Refuse supplied ABI constants; actual compiled values are independently
  * authenticated by the native driver before this function can be connected. */
 nv_co_native_abi(&c.in.binding);
 for(int fd=0;fd<3;fd++){
  if(fstat(fd,&c.outer[fd])!=0||c.outer[fd].st_size!=0)goto done;
  for(int prior=0;prior<fd;prior++)if(c.outer[fd].st_dev==c.outer[prior].st_dev&&c.outer[fd].st_ino==c.outer[prior].st_ino)goto done;
 }
 for(unsigned i=0;i<7;i++) {
  if(c.in.files[i]!=(int)i+4||fcntl(c.in.files[i],F_GETFD)!=0||fcntl(c.in.files[i],F_SETFD,FD_CLOEXEC)!=0||fstat(c.in.files[i],&c.initial[i])!=0)goto done;
  for(unsigned j=0;j<i;j++)if(c.in.files[i]==c.in.files[j]||(c.initial[i].st_dev==c.initial[j].st_dev&&c.initial[i].st_ino==c.initial[j].st_ino))goto done;
  if(i>=1&&i<=4&&c.initial[i].st_size!=0)goto done;
  for(int fd=0;fd<3;fd++)if(c.initial[i].st_dev==c.outer[fd].st_dev&&c.initial[i].st_ino==c.outer[fd].st_ino)goto done;
 }
 /* The parsed capsule cannot supply authority: compare the independent typed
  * binding before initializing fixed FD11/12 and before any queue/pipe/fork. */
 if(c.in.capsule.role!=3||c.in.capsule.job!=c.in.binding.job||c.in.capsule.ordinal!=c.in.binding.ordinal||
  !c.in.capsule.child_present||c.in.capsule.child_euid!=c.in.binding.uid||c.in.capsule.exec_end!=c.in.binding.exec_end_ns||
  !nv_boot_control_hex(c.in.capsule.image)||!nv_boot_control_hex(c.in.capsule.source)||!nv_boot_control_hex(c.in.capsule.vector)||
  strcmp(c.in.capsule.image,c.in.binding.artifact)!=0||strcmp(c.in.capsule.source,c.in.binding.input)!=0||strcmp(c.in.capsule.vector,c.in.binding.vector)!=0)goto done;
 {const struct nv_boot_control_ops control_ops={nv_co_control_guard,nv_co_control_digest};
  if(nv_boot_controls_init(&c.controls,&c.in.capsule,c.in.source_file,0,&control_ops,&c)!=0)goto done;}
 if(nv_co_native_routes(&c)!=0||c.in.qualified(c.in.authority,NV_CO_PREFLIGHT,0,0)!=0)goto done;
 c.kq=kqueue1(O_CLOEXEC);if(c.kq<0)goto done;
 {int p[2];if(pipe2(p,O_NONBLOCK|O_CLOEXEC)!=0)goto done;c.channel=p[0];c.channel_write=p[1];}
 result=nv_co_run(&c.in.binding,&ops,&c,r);
done:
 nv_boot_controls_report(&c.controls,controls);
 if(c.channel_write>=0&&close(c.channel_write)!=0){c.local_error=errno;result=1;}
 if(c.channel>=0&&close(c.channel)!=0){c.local_error=errno;result=1;}
 if(c.kq>=0&&close(c.kq)!=0){c.local_error=errno;result=1;}
 if(c.local_error){char b[128];int n=snprintf(b,sizeof(b),"native local descriptor failure errno=%d\n",c.local_error);(void)write(2,b,(size_t)n);r->failed=r->history_failed=1;}
 errno=ambient;return result;
}

/* Fixed native adapters for the shared completion policy. There is no raw
 * structure export, guessed metadata wire layout or new descriptor mapping. */
struct nv_co_native_completion {struct nv_co_native_input in;};
static int nv_co_native_completion_guard(void *ctx) {
 struct nv_co_native_completion *c=ctx;
 if(getpid()!=c->in.binding.outer||getppid()!=c->in.capsule.parent||getuid()!=0||geteuid()!=0){errno=EPERM;return -1;}
 return c->in.completion_qualified(c->in.authority);
}
static void nv_co_native_completion_publish(void *ctx,const struct nv_co_completion_record *record,size_t cap,struct nv_co_publication *out) {
 struct nv_co_native_completion *c=ctx;
 c->in.publish_completion(c->in.authority,record,cap,out);
}
static ssize_t nv_co_native_completion_write(void *ctx,const char *bytes,size_t count) {(void)ctx;return write(1,bytes,count);}
static int nv_co_native_completion_stop(void *ctx) {(void)ctx;return kill(getpid(),SIGSTOP);}
static int nv_co_native_complete(const struct nv_co_native_input *input,struct nv_boot_control_report *controls,
 int diagnostic,struct nv_co_completion_report *out) {
 struct nv_co_native_completion c;struct nv_co_report owner={0};struct nv_co_completion_report completed={0};
 const struct nv_co_completion_ops ops={nv_co_native_now,nv_co_native_completion_guard,nv_co_native_completion_publish,nv_co_native_completion_write,nv_co_native_completion_stop};
 int result;
 if(out==NULL||out->used)return 1;
 /* Reserve once even before invoking native/authority callbacks. Reentry cannot
  * create a second command, including after failed preflight or publication. */
 memset(out,0,sizeof(*out));out->used=out->failed=1;
 if(controls==NULL)return 1;memset(controls,0,sizeof(*controls));
 if(input==NULL||input->completion_qualified==NULL||input->publish_completion==NULL)return 1;
 c.in=*input;nv_co_native_abi(&c.in.binding);
 result=nv_c_supervisor_native(&c.in,&owner,controls);
 (void)nv_co_complete(&c.in.binding,&c.in.capsule,c.in.source_file,&owner,controls,result,diagnostic,&ops,&c,&completed);
 *out=completed;
 return 1; /* No return/resume from a completed stop is successful. */
}
int nv_c_supervisor_complete(const struct nv_co_native_input *input,struct nv_boot_control_report *controls,struct nv_co_completion_report *out) {
 return nv_co_native_complete(input,controls,0,out);
}
int nv_c_supervisor_diagnostic_complete(const struct nv_co_native_input *input,struct nv_boot_control_report *controls,struct nv_co_completion_report *out) {
 return nv_co_native_complete(input,controls,1,out);
}
