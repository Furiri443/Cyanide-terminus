#ifndef STUB_SYS_SYSCTL_H
#define STUB_SYS_SYSCTL_H
#include <stddef.h>
int sysctlbyname(const char *, void *, size_t *, void *, size_t);
int sysctl(int *, unsigned int, void *, size_t *, void *, size_t);

#endif
