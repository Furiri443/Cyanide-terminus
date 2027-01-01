#ifndef STUB_LIBJAILBREAK_UTIL_H
#define STUB_LIBJAILBREAK_UTIL_H
#include <stdint.h>
#include <stdbool.h>
#include <mach/mach.h>
#include "info.h"
#define KADDR_VALID(addr) (((addr) & 0xffff000000000000ULL) == 0xffff000000000000ULL)
uint64_t proc_self(void);
uint64_t task_self(void);
uint64_t vm_map_self(void);
uint64_t pmap_self(void);
uint64_t ttep_self(void);
uint64_t tte_self(void);
void libjailbreak_IOSurface_primitives_init(void);
void IOSurface_map_cleanup(void);

#endif
