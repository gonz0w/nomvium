/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed qualification image. Never a product/daemon or arbitrary command CLI. */
#include <limits.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#ifdef __OpenBSD__
#include <pwd.h>
static int nv_fixture_uid(void) {
 struct passwd *pw;uid_t real,effective,saved,expected;
 if(getresuid(&real,&effective,&saved)!=0||real!=0||effective!=0||saved!=0)return 127;
 pw=getpwnam("_unbound");if(pw==NULL||pw->pw_uid==0)return 127;
 expected=pw->pw_uid;endpwent();
 if(setresuid(0,expected,0)!=0||getresuid(&real,&effective,&saved)!=0||real!=0||effective!=expected||saved!=0)return 127;
 return 0;
}
#endif
int main(int argc,char **argv) {
 if(argc!=2)return 127;
 if(strcmp(argv[1],"zero")==0)return 0;
 if(strcmp(argv[1],"nonzero")==0)return 17;
 if(strcmp(argv[1],"alias")==0)return 256;
 if(strcmp(argv[1],"negative")==0)return -1;
 if(strcmp(argv[1],"minimum")==0)return INT_MIN;
 if(strcmp(argv[1],"maximum")==0)return INT_MAX;
#ifdef __OpenBSD__
 if(strcmp(argv[1],"effective-uid")==0)return nv_fixture_uid();
#endif
 if(strcmp(argv[1],"signal")==0){(void)kill(getpid(),SIGKILL);return 127;}
 if(strcmp(argv[1],"pending")==0){for(;;)(void)pause();}
 return 127;
}
