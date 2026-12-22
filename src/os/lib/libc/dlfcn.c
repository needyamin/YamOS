#include "dlfcn.h"

__attribute__((weak)) void *dlopen(const char *file, int mode) {
    (void)file;
    (void)mode;
    return (void *)0;
}

__attribute__((weak)) int dlclose(void *handle) {
    (void)handle;
    return -1;
}

__attribute__((weak)) void *dlsym(void *handle, const char *name) {
    (void)handle;
    (void)name;
    return (void *)0;
}

__attribute__((weak)) char *dlerror(void) {
    return "dynamic loading unavailable";
}

__attribute__((weak)) int dladdr(const void *addr, Dl_info *info) {
    return dladdr1(addr, info, (void *)0, 0);
}

__attribute__((weak)) int dladdr1(const void *addr, Dl_info *info, void **extra_info, int flags) {
    (void)addr;
    (void)flags;
    if (info) {
        info->dli_fname = "";
        info->dli_fbase = (void *)0;
        info->dli_sname = "";
        info->dli_saddr = (void *)0;
    }
    if (extra_info) *extra_info = (void *)0;
    return 0;
}

__attribute__((weak)) void *__tls_get_addr(void *ti) {
    (void)ti;
    return (void *)0;
}
