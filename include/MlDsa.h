#ifndef POLKEY_MLDSA_H
#define POLKEY_MLDSA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int polkeyMldsaRandom(uint8_t *out, size_t length);
void *polkeyMldsaAlloc(size_t length);
void polkeyMldsaFree(void *block);

#define MLD_CONFIG_NAMESPACE_PREFIX mldsa
#define MLD_CONFIG_MULTILEVEL_BUILD

#define MLD_CONFIG_PARAMETER_SET 44
#include <mldsa_native.h>
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 65
#include <mldsa_native.h>
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#define MLD_CONFIG_PARAMETER_SET 87
#include <mldsa_native.h>
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_H

#ifdef __cplusplus
}
#endif

#endif
