/* SPDX-License-Identifier: BSD-3-Clause */
/* Transport only: no parsed field confers authentication or process ownership. */
#ifndef NOMVIUM_BOOTSTRAP_CAPSULE_H
#define NOMVIUM_BOOTSTRAP_CAPSULE_H
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <string.h>
#define NV_BOOT_CAPSULE_MAX 4096U
struct nv_boot_capsule {
 int role,job,ordinal,parent,target,phase,child_present;
 uint32_t child_euid;
 uint64_t exec_end,stage_end;
 char image[65],source[65],vector[65],inputs[65],namespace_id[65],abi[65],vm[65];
};
/* 1 ABI, 2 PROFILE, 3 COMMAND; phases 1 QUALIFICATION, 2 REPLAY, 3 ADMITTED. */
static inline int nv_boot_decimal(const char *s,uint64_t max,uint64_t *out) {
 uint64_t n=0;unsigned i;
 if(s[0]=='\0'||(s[0]=='0'&&s[1]!='\0'))return 1;
 for(i=0;s[i]!='\0';i++) {
  unsigned d=(unsigned)(unsigned char)s[i]-(unsigned)'0';
  if(d>9||n>max/10||(n==max/10&&d>max%10))return 1;
  n=n*10+d;
 }
 *out=n;return 0;
}
static inline int nv_boot_digest(const char *s,char out[65]) {
 unsigned i,nonzero=0;
 if(strcmp(s,"-")==0){memset(out,0,65);return 0;}
 if(strlen(s)!=64)return 1;
 for(i=0;i<64;i++) {
  if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')))return 1;
  if(s[i]!='0')nonzero=1;
 }
 if(!nonzero)return 1;
 memcpy(out,s,65);return 0;
}
static inline int nv_boot_capsule_parse(const char *data,size_t length,struct nv_boot_capsule *out) {
 static const char *const keys[16]={"role","job","ordinal","parent","target","child-euid","phase","exec-end-ns","stage-end-ns","image","source","vector","inputs","namespace","abi","vm"};
 struct nv_boot_capsule c;char b[NV_BOOT_CAPSULE_MAX+1],*lines[17],*v[16];
 unsigned rows=0,i;uint64_t n;size_t start=0;
 if(out==NULL)return 1;
 memset(out,0,sizeof(*out));memset(&c,0,sizeof(c));
 if(data==NULL||length==0||length>NV_BOOT_CAPSULE_MAX||data[length-1]!='\n')return 1;
 for(i=0;i<length;i++)if(data[i]!='\t'&&data[i]!='\n'&&((unsigned char)data[i]<32||(unsigned char)data[i]>126))return 1;
 memcpy(b,data,length);b[length]='\0';
 for(i=0;i<length;i++)if(b[i]=='\n') {
  if(rows==17)return 1;lines[rows++]=b+start;b[i]='\0';start=i+1;
 }
 if(rows!=17||strcmp(lines[0],"NV_BOOT_CAPSULE\t1")!=0)return 1;
 for(i=0;i<16;i++) {
  char *tab=strchr(lines[i+1],'\t');
  if(tab==NULL)return 1;*tab='\0';v[i]=tab+1;
  if(strcmp(lines[i+1],keys[i])!=0||strchr(v[i],'\t')!=NULL)return 1;
 }
 c.role=strcmp(v[0],"ABI")==0?1:strcmp(v[0],"PROFILE")==0?2:strcmp(v[0],"COMMAND")==0?3:0;
 if(!c.role)return 1;
 if(nv_boot_decimal(v[1],12,&n))return 1;c.job=(int)n;
 if(nv_boot_decimal(v[2],32,&n)||n==0)return 1;c.ordinal=(int)n;
 if(nv_boot_decimal(v[3],INT32_MAX,&n)||n<2)return 1;c.parent=(int)n;
 if(strcmp(v[4],"-")!=0){if(nv_boot_decimal(v[4],INT32_MAX,&n)||n<2)return 1;c.target=(int)n;}
 if(strcmp(v[5],"-")!=0){if(nv_boot_decimal(v[5],UINT32_MAX,&n))return 1;c.child_present=1;c.child_euid=(uint32_t)n;}
 c.phase=strcmp(v[6],"QUALIFICATION")==0?1:strcmp(v[6],"REPLAY")==0?2:strcmp(v[6],"ADMITTED")==0?3:0;
 if(!c.phase)return 1;
 if(strcmp(v[7],"-")!=0){if(nv_boot_decimal(v[7],UINT64_MAX,&n)||n==0)return 1;c.exec_end=n;}
 if(strcmp(v[8],"-")!=0){if(nv_boot_decimal(v[8],UINT64_MAX,&n)||n==0)return 1;c.stage_end=n;}
 if(nv_boot_digest(v[9],c.image)||nv_boot_digest(v[10],c.source)||nv_boot_digest(v[11],c.vector)||nv_boot_digest(v[12],c.inputs)||nv_boot_digest(v[13],c.namespace_id)||nv_boot_digest(v[14],c.abi)||nv_boot_digest(v[15],c.vm))return 1;
 if(!c.image[0]||!c.source[0]||!c.inputs[0]||!c.namespace_id[0]||!c.vm[0])return 1;
 if(c.role==1&&!c.abi[0]) {if(c.phase!=1||c.exec_end||c.stage_end)return 1;}
 else if(!c.abi[0]||!c.exec_end||c.stage_end<c.exec_end)return 1;
 if(c.role!=3) {
  if(c.job||c.child_present||c.vector[0]||(c.role==1&&c.target)||(c.role==2&&!c.target))return 1;
 } else {
  if(!c.job||c.target||!c.child_present||!c.vector[0]||(c.job==8?c.child_euid==0:c.child_euid!=0))return 1;
  if(c.phase!=(c.job==4?2:c.job==12?3:1))return 1;
 }
 *out=c;return 0;
}
#endif
