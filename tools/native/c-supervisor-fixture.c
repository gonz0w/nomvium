/* SPDX-License-Identifier: BSD-3-Clause */
/* Fixed qualification image. Never a product/daemon or arbitrary command CLI. */
#include <string.h>
int main(int argc,char **argv) {
 if(argc!=2)return 127;
 if(strcmp(argv[1],"zero")==0)return 0;
 if(strcmp(argv[1],"nonzero")==0)return 17;
 if(strcmp(argv[1],"alias")==0)return 256;
 return 127;
}
