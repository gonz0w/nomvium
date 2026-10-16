/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed C-side COMMAND controls; no parsed field grants native authority. */
#ifndef NOMVIUM_BOOTSTRAP_CONTROLS_H
#define NOMVIUM_BOOTSTRAP_CONTROLS_H
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include "bootstrap-capsule.h"
#define NV_BOOT_IMAGE_MAX (64U*1024U*1024U)
struct nv_boot_control_ops {
 int (*guard)(void *);
 /* Actual held SHA256, with original per-read guards; never open a named path.
  * Native uses base libc. Host test digests are explicitly synthetic models. */
 int (*digest)(void *,int,off_t,char [65]);
};
struct nv_boot_controls {
 int used,live,failed;uid_t parent_uid;
 struct nv_boot_capsule expected;
 char source[65];
 struct stat root;
 struct stat initial[3]; /* FD10 source, FD11 capsule, FD12 image. */
 struct nv_boot_control_ops ops;void *context;
 char original[NV_BOOT_CAPSULE_MAX+1],last[NV_BOOT_CAPSULE_MAX+1];
 size_t original_length,last_length;
 int original_set,truncated,read_attempted,read_errno;int64_t read_result;
 int guard_attempted,guard_result,guard_errno;
 int hash_attempted,hash_fd,hash_errno,hash_complete;
 int digest_attempted,digest_fd,digest_result,digest_errno;
 int64_t hash_offset,hash_wanted,hash_result;uint64_t hash_reads,hash_bytes;
 char observed_image[65],observed_source[65];
};
struct nv_boot_control_report {
 int used,live,failed,truncated,original_set,read_attempted,read_errno;
 int guard_attempted,guard_result,guard_errno;
 int hash_attempted,hash_fd,hash_errno,hash_complete;
 int digest_attempted,digest_fd,digest_result,digest_errno;
 int64_t hash_offset,hash_wanted,hash_result;uint64_t hash_reads,hash_bytes;
 int64_t read_result;
 size_t original_length,last_length; /* Original declared lengths, including invalid ones. */
 size_t original_retained,last_retained; /* Bounded prefixes, never raw-structure wire data. */
 char original[NV_BOOT_CAPSULE_MAX+1],last[NV_BOOT_CAPSULE_MAX+1];
 char observed_image[65],observed_source[65];
};
static inline void nv_boot_controls_report(const struct nv_boot_controls *c,
 struct nv_boot_control_report *out) {
 memset(out,0,sizeof(*out));
 out->used=c->used;out->live=c->live;out->failed=c->failed;
 out->truncated=c->truncated;out->original_set=c->original_set;
 out->read_attempted=c->read_attempted;out->read_errno=c->read_errno;out->read_result=c->read_result;
 out->guard_attempted=c->guard_attempted;out->guard_result=c->guard_result;out->guard_errno=c->guard_errno;
 out->digest_attempted=c->digest_attempted;out->digest_fd=c->digest_fd;out->digest_result=c->digest_result;out->digest_errno=c->digest_errno;
 out->hash_attempted=c->hash_attempted;out->hash_fd=c->hash_fd;out->hash_errno=c->hash_errno;out->hash_complete=c->hash_complete;
 out->hash_offset=c->hash_offset;out->hash_wanted=c->hash_wanted;out->hash_result=c->hash_result;
 out->hash_reads=c->hash_reads;out->hash_bytes=c->hash_bytes;
 out->original_length=c->original_length;out->last_length=c->last_length;
 out->original_retained=c->original_length>sizeof(out->original)?sizeof(out->original):c->original_length;
 out->last_retained=c->last_length>sizeof(out->last)?sizeof(out->last):c->last_length;
 if(c->original_length>NV_BOOT_CAPSULE_MAX||c->last_length>NV_BOOT_CAPSULE_MAX)out->truncated=1;
 memcpy(out->original,c->original,out->original_retained);memcpy(out->last,c->last,out->last_retained);
 memcpy(out->observed_image,c->observed_image,65);memcpy(out->observed_source,c->observed_source,65);
}
static inline int nv_boot_control_hex(const char p[65]) {
 char out[65];
 return p[64]=='\0'&&nv_boot_digest(p,out)==0&&out[0]!='\0';
}
static inline int nv_boot_control_match(const struct nv_boot_capsule *a,
 const struct nv_boot_capsule *b) {
 if(a->role!=3||a->role!=b->role||a->job!=b->job||a->ordinal!=b->ordinal||
  a->parent!=b->parent||a->target!=b->target||a->phase!=b->phase||
  a->child_present!=b->child_present||a->child_euid!=b->child_euid||
  a->exec_end!=b->exec_end||a->stage_end!=b->stage_end)return 1;
#define NV_BOOT_EQ(field) if(!nv_boot_control_hex(b->field)||strcmp(a->field,b->field)!=0)return 1
 NV_BOOT_EQ(image);NV_BOOT_EQ(source);NV_BOOT_EQ(vector);NV_BOOT_EQ(inputs);
 NV_BOOT_EQ(namespace_id);NV_BOOT_EQ(abi);NV_BOOT_EQ(vm);
#undef NV_BOOT_EQ
 return 0;
}
static inline int nv_boot_control_same(const struct stat *a,const struct stat *b) {
 if(a->st_dev!=b->st_dev||a->st_ino!=b->st_ino||a->st_mode!=b->st_mode||
  a->st_uid!=b->st_uid||a->st_gid!=b->st_gid||a->st_nlink!=b->st_nlink||a->st_size!=b->st_size)return 0;
#if defined(__APPLE__) && defined(_POSIX_C_SOURCE) && !defined(_DARWIN_C_SOURCE)
 return a->st_mtime==b->st_mtime&&a->st_mtimensec==b->st_mtimensec;
#elif defined(__APPLE__)
 return a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec&&a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec;
#else
 return a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec;
#endif
}
static inline int nv_boot_control_guard(struct nv_boot_controls *c) {
 if(c->failed)return 1;
 c->guard_attempted=1;c->guard_result=c->ops.guard(c->context);c->guard_errno=errno;
 if(c->guard_result!=0){c->failed=1;return 1;}return 0;
}
static inline int nv_boot_control_stat(struct nv_boot_controls *c,int fd,struct stat *out) {
 int result,saved;
 if(nv_boot_control_guard(c))return 1;
 result=fstat(fd,out);saved=errno;
 if(nv_boot_control_guard(c))return 1;
 errno=saved;return result!=0;
}
static inline int nv_boot_control_meta(struct nv_boot_controls *c,int capture) {
 struct stat root,st[3],route,other;int access,flags,result,saved;
 if(nv_boot_control_stat(c,4,&root)||!S_ISDIR(root.st_mode)||
  root.st_uid!=c->parent_uid||(root.st_mode&07777)!=0700)return 1;
 if(!capture&&(root.st_dev!=c->root.st_dev||root.st_ino!=c->root.st_ino||root.st_mode!=c->root.st_mode||
  root.st_uid!=c->root.st_uid||root.st_gid!=c->root.st_gid||root.st_nlink!=c->root.st_nlink))return 1;
 if(capture)c->root=root;
 if(nv_boot_control_guard(c))return 1;
 access=fcntl(4,F_GETFL);flags=fcntl(4,F_GETFD);saved=errno;
 if(nv_boot_control_guard(c))return 1;
 errno=saved;if(access<0||(access&O_ACCMODE)!=O_RDONLY||flags!=FD_CLOEXEC)return 1;

 for(int i=0;i<3;i++) {
  int fd=i+10;
  if(nv_boot_control_stat(c,fd,&st[i]))return 1;
  if(nv_boot_control_guard(c))return 1;
  access=fcntl(fd,F_GETFL);saved=errno;
  if(nv_boot_control_guard(c))return 1;
  errno=saved;if(access<0||(access&O_ACCMODE)!=O_RDONLY)return 1;
  if(nv_boot_control_guard(c))return 1;
  flags=fcntl(fd,F_GETFD);saved=errno;
  if(nv_boot_control_guard(c))return 1;
  errno=saved;
  if(flags!=FD_CLOEXEC||!S_ISREG(st[i].st_mode)||st[i].st_uid!=c->parent_uid||
   st[i].st_nlink!=1||(st[i].st_mode&07777)!=(i==2?0700:0600)||st[i].st_size<=0||
   (i!=1&&(uint64_t)st[i].st_size>NV_BOOT_IMAGE_MAX)||
   (!capture&&!nv_boot_control_same(&st[i],&c->initial[i])))return 1;
  if(i<2) {
   if(nv_boot_control_guard(c))return 1;
   result=fstatat(4,i==0?"supervisor.c":"capsule",&route,AT_SYMLINK_NOFOLLOW);saved=errno;
   if(nv_boot_control_guard(c))return 1;
   errno=saved;if(result!=0||!nv_boot_control_same(&st[i],&route))return 1;
  }
  for(int prior=0;prior<fd;prior++) {
   if(prior==3)continue;
   if(nv_boot_control_stat(c,prior,&other))return 1;
   if(other.st_dev==st[i].st_dev&&other.st_ino==st[i].st_ino)return 1;
  }
 }
 if(capture)memcpy(c->initial,st,sizeof(st));
 return 0;
}
static inline int nv_boot_control_read(struct nv_boot_controls *c,int first) {
 struct nv_boot_capsule parsed;size_t size;ssize_t n;int saved,after;
 if(c->initial[1].st_size<=0)return 1;
 size=(uint64_t)c->initial[1].st_size>NV_BOOT_CAPSULE_MAX+1?NV_BOOT_CAPSULE_MAX+1:(size_t)c->initial[1].st_size;
 if(nv_boot_control_guard(c))return 1;
 c->read_attempted=1;n=pread(11,c->last,size,0);saved=errno;
 c->read_result=n;c->read_errno=saved;c->last_length=n>0?(size_t)n:0;
 if(first&&!c->original_set) {
  memcpy(c->original,c->last,c->last_length);c->original_length=c->last_length;c->original_set=1;
  c->truncated=(uint64_t)c->initial[1].st_size>NV_BOOT_CAPSULE_MAX;
 }
 after=nv_boot_control_guard(c);errno=saved;
 if(after||n<0||(size_t)n!=size||c->truncated||
  nv_boot_capsule_parse(c->last,c->last_length,&parsed)||
  nv_boot_control_match(&parsed,&c->expected)||parsed.parent!=getppid())return 1;
 /* Exact original bytes, not merely semantically equivalent fields. */
 return c->last_length!=c->original_length||memcmp(c->last,c->original,c->last_length)!=0;
}
static inline int nv_boot_controls_verify(struct nv_boot_controls *c) {
 int result,saved,after;
 if(c==NULL||!c->live||c->failed)return 1;
 if(nv_boot_control_meta(c,0)||nv_boot_control_read(c,0)||nv_boot_control_meta(c,0))goto fail;
 for(int i=0;i<2;i++) {
  int fd=i==0?10:12;char *observed=i==0?c->observed_source:c->observed_image;
  const char *expected=i==0?c->source:c->expected.image;
  memset(observed,0,65);
  if(nv_boot_control_guard(c))goto fail;
  c->digest_attempted=1;c->digest_fd=fd;
  result=c->ops.digest(c->context,fd,c->initial[i==0?0:2].st_size,observed);saved=errno;
  c->digest_result=result;c->digest_errno=saved;
  after=nv_boot_control_guard(c);errno=saved;
  if(result!=0||after||!nv_boot_control_hex(observed)||strcmp(observed,expected)!=0)goto fail;
  if(nv_boot_control_meta(c,0))goto fail;
 }
 return 0;
fail:c->failed=1;return 1;
}
/* Capture is once-only. FD11/12 must arrive non-CLOEXEC/read-only; setting their
 * local CLOEXEC state is the sole mutation. Caller already sealed FD4-10. */
static inline int nv_boot_controls_init(struct nv_boot_controls *c,
 const struct nv_boot_capsule *expected,const char source[65],uid_t parent_uid,
 const struct nv_boot_control_ops *ops,void *context) {
 int flags,access,result,saved,after;
 if(c==NULL||c->used)return 1;
 memset(c,0,sizeof(*c));c->used=1;
 if(expected==NULL||source==NULL||ops==NULL||ops->guard==NULL||ops->digest==NULL||
  !nv_boot_control_hex(source))goto fail;
 c->expected=*expected;memcpy(c->source,source,65);c->parent_uid=parent_uid;c->ops=*ops;c->context=context;
 for(int fd=11;fd<=12;fd++) {
  if(nv_boot_control_guard(c))goto fail;
  flags=fcntl(fd,F_GETFD);access=fcntl(fd,F_GETFL);saved=errno;
  after=nv_boot_control_guard(c);errno=saved;
  if(after||flags!=0||access<0||(access&O_ACCMODE)!=O_RDONLY)goto fail;
  if(nv_boot_control_guard(c))goto fail;
  result=fcntl(fd,F_SETFD,FD_CLOEXEC);saved=errno;
  after=nv_boot_control_guard(c);errno=saved;if(after||result!=0)goto fail;
 }
 if(nv_boot_control_meta(c,1)||nv_boot_control_read(c,1))goto fail;
 c->live=1;
 if(nv_boot_controls_verify(c))goto fail;
 return 0;
fail:c->failed=1;return 1;
}
#endif
