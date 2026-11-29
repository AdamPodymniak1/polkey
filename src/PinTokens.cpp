#include "PinTokens.h"
#include <string.h>

void PinTokens::wipe(Slot &slot) {
    volatile uint8_t *key = slot.key;
    for (size_t i = 0; i < sizeof(slot.key); i++) key[i] = 0;
    slot.valid = false;
    slot.used = false;
    slot.bound = false;
    slot.permissions = 0;
}

void PinTokens::expire(uint32_t now) {
    if (legacy.valid && (uint32_t)(now - legacy.issuedAt) >= PIN_TOKEN_MAX_AGE_MS) wipe(legacy);
    if (scoped.valid) {
        uint32_t age = now - scoped.issuedAt;
        if (age >= PIN_TOKEN_MAX_AGE_MS || (!scoped.used && age >= PIN_TOKEN_FIRST_USE_MS)) wipe(scoped);
    }
}

const uint8_t *PinTokens::issueLegacy(const uint8_t random32[32], uint32_t now) {
    expire(now);
    if (!legacy.valid) {
        memcpy(legacy.key, random32, sizeof(legacy.key));
        legacy.valid = true;
        legacy.permissions = PIN_PERM_LEGACY;
    }
    legacy.issuedAt = now;
    return legacy.key;
}

const uint8_t *PinTokens::issueScoped(const uint8_t random32[32], uint8_t permissions, const uint8_t *rpIdHash32, uint32_t now) {
    wipe(scoped);
    memcpy(scoped.key, random32, sizeof(scoped.key));
    scoped.valid = true;
    scoped.permissions = permissions & PIN_PERM_REQUESTABLE;
    scoped.issuedAt = now;
    if (rpIdHash32 != nullptr) {
        memcpy(scoped.rpIdHash, rpIdHash32, sizeof(scoped.rpIdHash));
        scoped.bound = true;
    }
    return scoped.key;
}

bool PinTokens::matches(const Slot &slot, const uint8_t *msg, size_t msgLen, const uint8_t *param) {
    if (!slot.valid) return false;
    uint8_t mac[32];
    hmac(slot.key, msg, msgLen, mac);
    uint8_t diff = 0;
    for (size_t i = 0; i < 16; i++) diff |= mac[i] ^ param[i];
    return diff == 0;
}

PinTokenKind PinTokens::verify(const uint8_t *msg, size_t msgLen, const uint8_t *param, size_t paramLen,
                               uint8_t requiredPermissions, const uint8_t *rpIdHash32, bool requireUnboundRp, uint32_t now,
                               bool *tagRecognised) {
    if (tagRecognised != nullptr) *tagRecognised = false;
    expire(now);
    if (param == nullptr || paramLen != 16) return PIN_TOKEN_NONE;

    if (matches(scoped, msg, msgLen, param)) {
        if (tagRecognised != nullptr) *tagRecognised = true;
        if (!(scoped.permissions & requiredPermissions)) return PIN_TOKEN_NONE;
        if (scoped.bound) {
            if (requireUnboundRp) return PIN_TOKEN_NONE;
            if (rpIdHash32 != nullptr && memcmp(scoped.rpIdHash, rpIdHash32, sizeof(scoped.rpIdHash)) != 0) return PIN_TOKEN_NONE;
        }
        scoped.used = true;
        return PIN_TOKEN_SCOPED;
    }

    if (matches(legacy, msg, msgLen, param)) {
        if (tagRecognised != nullptr) *tagRecognised = true;
        if (!(legacy.permissions & requiredPermissions)) return PIN_TOKEN_NONE;
        legacy.used = true;
        return PIN_TOKEN_LEGACY;
    }

    return PIN_TOKEN_NONE;
}

void PinTokens::userPresenceUsed(PinTokenKind kind) {
    if (kind == PIN_TOKEN_SCOPED && scoped.valid) scoped.permissions &= PIN_PERM_LARGE_BLOB;
}

bool PinTokens::anyValid(uint32_t now) {
    expire(now);
    return legacy.valid || scoped.valid;
}

void PinTokens::invalidateAll() {
    wipe(legacy);
    wipe(scoped);
}
