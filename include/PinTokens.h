#ifndef PIN_TOKENS_H
#define PIN_TOKENS_H

#include <stddef.h>
#include <stdint.h>

const uint8_t PIN_PERM_MC = 0x01;
const uint8_t PIN_PERM_GA = 0x02;
const uint8_t PIN_PERM_CM = 0x04;
const uint8_t PIN_PERM_BIO_ENROLL = 0x08;
const uint8_t PIN_PERM_LARGE_BLOB = 0x10;
const uint8_t PIN_PERM_CONFIG = 0x20;
const uint8_t PIN_PERM_BIO_PREVIEW = 0x80;
const uint8_t PIN_PERM_REQUESTABLE = 0x3F;
const uint8_t PIN_PERM_LEGACY = PIN_PERM_MC | PIN_PERM_GA | PIN_PERM_CM | PIN_PERM_BIO_PREVIEW;

const uint32_t PIN_TOKEN_MAX_AGE_MS = 600000UL;
const uint32_t PIN_TOKEN_FIRST_USE_MS = 30000UL;

enum PinTokenKind { PIN_TOKEN_NONE = 0, PIN_TOKEN_LEGACY = 1, PIN_TOKEN_SCOPED = 2 };

typedef void (*PinTokenHmac)(const uint8_t key32[32], const uint8_t *data, size_t len, uint8_t out32[32]);

class PinTokens {
public:
    explicit PinTokens(PinTokenHmac hmacFunction) : hmac(hmacFunction) {}

    const uint8_t *issueLegacy(const uint8_t random32[32], uint32_t now);
    const uint8_t *issueScoped(const uint8_t random32[32], uint8_t permissions, const uint8_t *rpIdHash32, uint32_t now);
    PinTokenKind verify(const uint8_t *msg, size_t msgLen, const uint8_t *param, size_t paramLen,
                        uint8_t requiredPermissions, const uint8_t *rpIdHash32, bool requireUnboundRp, uint32_t now,
                        bool *tagRecognised = nullptr);
    void userPresenceUsed(PinTokenKind kind);
    bool anyValid(uint32_t now);
    void invalidateAll();

private:
    struct Slot {
        bool valid = false;
        bool used = false;
        bool bound = false;
        uint8_t permissions = 0;
        uint32_t issuedAt = 0;
        uint8_t key[32] = {0};
        uint8_t rpIdHash[32] = {0};
    };

    void expire(uint32_t now);
    static void wipe(Slot &slot);
    bool matches(const Slot &slot, const uint8_t *msg, size_t msgLen, const uint8_t *param);

    PinTokenHmac hmac;
    Slot legacy;
    Slot scoped;
};

#endif
