#ifndef STUB_LIBJAILBREAK_TRANSLATION_H
#define STUB_LIBJAILBREAK_TRANSLATION_H
#include <stdint.h>
#include "pte.h"
extern struct tt_level arm_tt_level[4];
uint64_t phystokv(uint64_t pa);
uint64_t kvtophys(uint64_t va);
uint64_t vtophys(uint64_t tte_ttep, uint64_t va);
uint64_t vtophys_lvl(uint64_t tte_ttep, uint64_t va, uint64_t *leaf_level,
                     uint64_t *leaf_tte_ttep);
uint64_t sptm_phystokv(uint64_t pa);
void libjailbreak_translation_init(void);

#endif
