#include "PasswordGenerator.h"

static const char LOWER_POOL[] = "abcdefghijkmnopqrstuvwxyz";
static const char UPPER_POOL[] = "ABCDEFGHIJKLMNPQRSTUVWXYZ";
static const char DIGIT_POOL[] = "23456789";
static const char SYMBOL_POOL[] = "!@#$%^*()-_=+";
static const char ALL_POOL[] = "abcdefghijkmnopqrstuvwxyzABCDEFGHIJKLMNPQRSTUVWXYZ23456789!@#$%^*()-_=+";

uint32_t uniformBelow(uint32_t bound, RandomWordSource source) {
    if (bound < 2) return 0;
    uint32_t excess = (uint32_t)(0u - bound) % bound;
    uint32_t word = source();
    while (word < excess) word = source();
    return word % bound;
}

static char pick(const char *pool, size_t size, RandomWordSource source) {
    return pool[uniformBelow((uint32_t)(size - 1), source)];
}

void fillRandomPassword(char *out, size_t length, RandomWordSource source) {
    if (length < 4) return;
    out[0] = pick(LOWER_POOL, sizeof(LOWER_POOL), source);
    out[1] = pick(UPPER_POOL, sizeof(UPPER_POOL), source);
    out[2] = pick(DIGIT_POOL, sizeof(DIGIT_POOL), source);
    out[3] = pick(SYMBOL_POOL, sizeof(SYMBOL_POOL), source);
    for (size_t i = 4; i < length; i++) out[i] = pick(ALL_POOL, sizeof(ALL_POOL), source);
    for (size_t i = length - 1; i > 0; i--) {
        size_t j = uniformBelow((uint32_t)(i + 1), source);
        char swapped = out[i];
        out[i] = out[j];
        out[j] = swapped;
    }
}
