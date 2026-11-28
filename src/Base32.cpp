#include "Base32.h"

int decodeBase32(const char *b32, uint8_t *out, size_t outCapacity) {
    if (b32 == nullptr || out == nullptr) return -1;
    uint32_t buffer = 0;
    int bitsLeft = 0;
    size_t count = 0;

    for (const char *p = b32; *p != '\0'; p++) {
        char c = *p;
        uint8_t val = 0;

        if (c >= 'A' && c <= 'Z') val = c - 'A';
        else if (c >= 'a' && c <= 'z') val = c - 'a';
        else if (c >= '2' && c <= '7') val = c - '2' + 26;
        else continue;

        buffer = ((buffer << 5) | val) & 0xFFFF;
        bitsLeft += 5;

        if (bitsLeft >= 8) {
            if (count >= outCapacity) return -1;
            out[count++] = (buffer >> (bitsLeft - 8)) & 0xFF;
            bitsLeft -= 8;
        }
    }
    return (int)count;
}

bool isUsableTotpSecret(const char *b32) {
    uint8_t key[TOTP_KEY_MAX_BYTES];
    int length = decodeBase32(b32, key, sizeof(key));
    volatile uint8_t *wipe = key;
    for (size_t i = 0; i < sizeof(key); i++) wipe[i] = 0;
    return length > 0;
}
