#ifndef CRYPTO_WORKER_H
#define CRYPTO_WORKER_H

#include <stdint.h>

typedef void (*CryptoJob)(void *context);

static const uint32_t CRYPTO_STACK_BYTES = 16384;
static const uint32_t ML_DSA_STACK_BYTES = 8192;

inline uint32_t cryptoStackBytes(int algorithm) {
    return algorithm == -48 || algorithm == -49 || algorithm == -50 ? ML_DSA_STACK_BYTES : CRYPTO_STACK_BYTES;
}

bool cryptoJobStart(CryptoJob job, void *context, const char *name, uint32_t stackBytes);
uint32_t cryptoJobStackFree();

#endif
