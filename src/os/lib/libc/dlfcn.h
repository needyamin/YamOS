#ifndef _LIBC_DLFCN_H
#define _LIBC_DLFCN_H

#define RTLD_LAZY 0x1
#define RTLD_NOW 0x2
#define RTLD_GLOBAL 0x100
#define RTLD_LOCAL 0
#define RTLD_DEFAULT ((void *)0)
#define RTLD_NEXT ((void *)-1)
#define RTLD_DL_LINKMAP 2

typedef struct {
    const char *dli_fname;
    void *dli_fbase;
    const char *dli_sname;
    void *dli_saddr;
} Dl_info;

void *dlopen(const char *file, int mode);
int   dlclose(void *handle);
void *dlsym(void *handle, const char *name);
char *dlerror(void);
int   dladdr(const void *addr, Dl_info *info);
int   dladdr1(const void *addr, Dl_info *info, void **extra_info, int flags);

#endif
