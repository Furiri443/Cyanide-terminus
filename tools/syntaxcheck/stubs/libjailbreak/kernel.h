#ifndef STUB_LIBJAILBREAK_KERNEL_H
#define STUB_LIBJAILBREAK_KERNEL_H
#include <stdint.h>
#include <sys/types.h>
#include "info.h"
uint64_t proc_find(pid_t pidToFind);
uint64_t proc_task(uint64_t proc);
uint64_t proc_ucred(uint64_t proc);
uint64_t pa_to_sptm_frame(uint64_t pa);
uint64_t ttep_self(void);

#endif
