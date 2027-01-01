#ifndef STUB_LIBJAILBREAK_PRIMITIVES_H
#define STUB_LIBJAILBREAK_PRIMITIVES_H
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include "primitives_external.h"
#define BIT(b) (1ULL << (b))
#define PAC_MASK kconstant(pointer_mask)
#define SIGN(p) ((p) & BIT(55))
#define UNSIGN_PTR(p) (SIGN(p) ? ((p) | PAC_MASK) : ((p) & ~PAC_MASK))
int kreadbuf(uint64_t kaddr, void *output, size_t size);
int kwritebuf(uint64_t kaddr, const void *input, size_t size);
int physreadbuf(uint64_t physaddr, void *output, size_t size);
int physwritebuf(uint64_t physaddr, const void *input, size_t size);
uint64_t physread64(uint64_t pa);
int physwrite64(uint64_t pa, uint64_t v);
uint64_t kread64(uint64_t va);
uint64_t kread_ptr(uint64_t va);
uint32_t kread32(uint64_t va);
uint16_t kread16(uint64_t va);
uint8_t kread8(uint64_t va);
int kwrite64(uint64_t va, uint64_t v);
int kwrite32(uint64_t va, uint32_t v);
int kmap(uint64_t pa, uint64_t size, void **uaddr);
int physaccess_mapped(uint64_t pa, uint64_t size, kernel_map_accessor accessorBlock);

#endif
