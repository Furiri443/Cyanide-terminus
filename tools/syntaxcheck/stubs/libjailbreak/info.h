#ifndef STUB_LIBJAILBREAK_INFO_H
#define STUB_LIBJAILBREAK_INFO_H
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <mach/mach.h>
struct kernel_constant_t {
    uint64_t base;
    uint64_t slide;
    uint64_t staticBase;
    uint64_t staticSptmBase;
    uint64_t staticTxmBase;
    uint64_t physBase;
    uint64_t physSize;
    uint64_t virtBase;
    uint64_t cpuTTEP;
    uint64_t pointer_mask;
    uint64_t sptmBase;
    uint64_t txmBase;
    uint64_t sptmSlide;
    uint64_t txmSlide;
};
struct kernel_symbol_t {
    uint64_t libsptm_frame_table;
    uint64_t libsptm_papt_ranges;
    uint64_t ptov_table;
    uint64_t gPhysBase;
    uint64_t vm_first_phys;
    uint64_t vm_first_phys_ppnum;
    uint64_t vm_last_phys;
};
struct kernel_struct_t {
    struct { uint32_t offset; uint64_t struct_size; } proc_placeholder;
    struct { uint64_t fd; } proc;
    struct { uint64_t ofiles_start; } filedesc;
    struct { uint64_t map; } task;
    struct { uint64_t pmap; } vm_map;
    struct { uint64_t tte; uint64_t ttep; } pmap;
    struct { uint64_t first; uint64_t last; } vm_map_header;
    struct { uint32_t type; uint32_t level; uint32_t nested_refcnt; uint32_t mapping_refcnt; } sptm_frame;
};
struct system_info {
    struct kernel_constant_t kernelConstant;
    struct kernel_symbol_t kernelSymbol;
    struct kernel_struct_t kernelStruct;
};
extern struct system_info gSystemInfo;
#define kconstant(name) (gSystemInfo.kernelConstant.name)
#define ksymbol(name) (gSystemInfo.kernelSymbol.name ? (gSystemInfo.kernelConstant.slide + gSystemInfo.kernelSymbol.name) : 0)
#define koffsetof(structname, member) (gSystemInfo.kernelStruct.structname.member)
void jbinfo_initialize_boot_constants(void);
uint64_t get_vm_real_kernel_page_size(void);
#define vm_real_kernel_page_size get_vm_real_kernel_page_size()
#define vm_real_kernel_page_mask (vm_real_kernel_page_size - 1)

#endif
