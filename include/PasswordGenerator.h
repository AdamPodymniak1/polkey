#ifndef PASSWORD_GENERATOR_H
#define PASSWORD_GENERATOR_H

#include <stddef.h>
#include <stdint.h>

typedef uint32_t (*RandomWordSource)();

uint32_t uniformBelow(uint32_t bound, RandomWordSource source);
void fillRandomPassword(char *out, size_t length, RandomWordSource source);

#endif
