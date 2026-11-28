#ifndef BASE32_H
#define BASE32_H

#include <stddef.h>
#include <stdint.h>

const size_t TOTP_KEY_MAX_BYTES = 64;

int decodeBase32(const char *b32, uint8_t *out, size_t outCapacity);
bool isUsableTotpSecret(const char *b32);

#endif
