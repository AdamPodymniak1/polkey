#ifndef POLKEY_MLDSA_OPTIONS_H
#define POLKEY_MLDSA_OPTIONS_H

#include <stddef.h>
#include <stdint.h>

#define MLD_CONFIG_NAMESPACE_PREFIX mldsa
#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_REDUCE_RAM

int polkeyMldsaRandom(uint8_t *out, size_t length);
void *polkeyMldsaAlloc(size_t length);
void polkeyMldsaFree(void *block);

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
static inline int mld_randombytes(uint8_t *out, size_t length) {
    return polkeyMldsaRandom(out, length);
}

#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *(v) = (T *)polkeyMldsaAlloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) polkeyMldsaFree(v)

#endif
