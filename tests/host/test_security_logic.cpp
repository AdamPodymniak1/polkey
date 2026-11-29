#include "PasswordGenerator.h"
#include "TouchArbiter.h"
#include "PinTokens.h"
#include "PinThrottle.h"
#include <openssl/hmac.h>
#include <cstdio>
#include <cstring>

static int g_fail = 0, g_pass = 0;
#define EXPECT(c) do { if (!(c)) { g_fail++; printf("    FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } else g_pass++; } while (0)

static void hmac(const uint8_t key[32], const uint8_t *data, size_t len, uint8_t out[32]) {
    unsigned int outLen = 32;
    HMAC(EVP_sha256(), key, 32, data, len, out, &outLen);
}

static void test_serial_wait_blocks_other_serial_requests() {
    TouchArbiter a;
    EXPECT(a.serialState(0) == TOUCH_SERIAL_IDLE);
    EXPECT(a.beginSerial(1000, 15000));
    EXPECT(a.serialState(1000) == TOUCH_SERIAL_ACTIVE);
    EXPECT(!a.beginSerial(2000, 15000));
    EXPECT(a.serialState(15999) == TOUCH_SERIAL_ACTIVE);
    EXPECT(a.serialState(16000) == TOUCH_SERIAL_EXPIRED);
    EXPECT(a.beginSerial(16000, 15000));
    a.endSerial();
    EXPECT(a.serialState(16001) == TOUCH_SERIAL_IDLE);
}

static void test_fido_request_cancels_serial_wait_and_is_refused() {
    TouchArbiter a;
    EXPECT(a.beginSerial(0, 15000));
    EXPECT(!a.beginFido(10));
    EXPECT(a.serialState(10) == TOUCH_SERIAL_CONFLICT);
    EXPECT(!a.fidoActive());
    EXPECT(a.beginFido(20));
    a.endFido();
    a.endSerial();
    EXPECT(a.beginFido(30));
    a.endFido();
}

static void test_serial_request_is_refused_while_fido_waits() {
    TouchArbiter a;
    EXPECT(a.beginFido(0));
    EXPECT(!a.beginSerial(1, 15000));
    EXPECT(a.beginFido(2));
    a.endFido();
    EXPECT(!a.beginSerial(3, 15000));
    a.endFido();
    EXPECT(a.beginSerial(4, 15000));
    a.endFido();
    EXPECT(!a.fidoActive());
}

static void test_expiry_survives_timer_wraparound() {
    TouchArbiter a;
    EXPECT(a.beginSerial(0xFFFFFF00u, 1000));
    EXPECT(a.serialState(0x00000100u) == TOUCH_SERIAL_ACTIVE);
    EXPECT(a.serialState(0x00000400u) == TOUCH_SERIAL_EXPIRED);
    EXPECT(a.beginFido(0x00000400u));
}

struct Tag { uint8_t b[16]; };
static Tag tagFor(const uint8_t *key, const uint8_t *msg, size_t len) {
    uint8_t mac[32];
    hmac(key, msg, len, mac);
    Tag t;
    memcpy(t.b, mac, 16);
    return t;
}

static const uint8_t MSG[32] = {7, 7, 7};
static uint8_t RND[4][32] = {{1}, {2}, {3}, {4}};
static const uint8_t RP_A[32] = {0xAA};
static const uint8_t RP_B[32] = {0xBB};

static PinTokenKind check(PinTokens &t, const uint8_t *key, uint8_t perm, const uint8_t *rp, bool unbound, uint32_t now) {
    Tag tag = tagFor(key, MSG, 32);
    return t.verify(MSG, 32, tag.b, 16, perm, rp, unbound, now);
}

static void test_scoped_token_is_fresh_and_limited() {
    PinTokens t(hmac);
    EXPECT(!t.anyValid(0));
    uint8_t first[32], second[32];
    memcpy(first, t.issueScoped(RND[0], PIN_PERM_GA, RP_A, 0), 32);
    EXPECT(check(t, first, PIN_PERM_GA, RP_A, false, 1) == PIN_TOKEN_SCOPED);
    EXPECT(check(t, first, PIN_PERM_MC, RP_A, false, 1) == PIN_TOKEN_NONE);
    EXPECT(check(t, first, PIN_PERM_CONFIG, nullptr, false, 1) == PIN_TOKEN_NONE);
    EXPECT(check(t, first, PIN_PERM_GA, RP_B, false, 1) == PIN_TOKEN_NONE);
    memcpy(second, t.issueScoped(RND[1], PIN_PERM_CONFIG, nullptr, 2), 32);
    EXPECT(memcmp(first, second, 32) != 0);
    EXPECT(check(t, first, PIN_PERM_GA, RP_A, false, 3) == PIN_TOKEN_NONE);
    EXPECT(check(t, second, PIN_PERM_GA, RP_A, false, 3) == PIN_TOKEN_NONE);
    EXPECT(check(t, second, PIN_PERM_CONFIG, nullptr, false, 3) == PIN_TOKEN_SCOPED);
}

static void test_scoped_token_cannot_request_preview_permission() {
    PinTokens t(hmac);
    uint8_t key[32];
    memcpy(key, t.issueScoped(RND[0], 0xFF, nullptr, 0), 32);
    EXPECT(check(t, key, PIN_PERM_BIO_PREVIEW, nullptr, false, 1) == PIN_TOKEN_NONE);
    EXPECT(check(t, key, PIN_PERM_BIO_ENROLL, nullptr, false, 1) == PIN_TOKEN_SCOPED);
}

static void test_bound_token_refuses_unbound_only_operations() {
    PinTokens t(hmac);
    uint8_t key[32];
    memcpy(key, t.issueScoped(RND[0], PIN_PERM_CM, RP_A, 0), 32);
    EXPECT(check(t, key, PIN_PERM_CM, nullptr, true, 1) == PIN_TOKEN_NONE);
    EXPECT(check(t, key, PIN_PERM_CM, RP_A, false, 1) == PIN_TOKEN_SCOPED);
    memcpy(key, t.issueScoped(RND[1], PIN_PERM_CM, nullptr, 2), 32);
    EXPECT(check(t, key, PIN_PERM_CM, nullptr, true, 3) == PIN_TOKEN_SCOPED);
}

static void test_scoped_token_loses_permissions_after_presence() {
    PinTokens t(hmac);
    uint8_t key[32];
    memcpy(key, t.issueScoped(RND[0], PIN_PERM_GA | PIN_PERM_CM | PIN_PERM_LARGE_BLOB, RP_A, 0), 32);
    EXPECT(check(t, key, PIN_PERM_GA, RP_A, false, 1) == PIN_TOKEN_SCOPED);
    t.userPresenceUsed(PIN_TOKEN_SCOPED);
    EXPECT(check(t, key, PIN_PERM_GA, RP_A, false, 2) == PIN_TOKEN_NONE);
    EXPECT(check(t, key, PIN_PERM_CM, RP_A, false, 2) == PIN_TOKEN_NONE);
    EXPECT(check(t, key, PIN_PERM_LARGE_BLOB, nullptr, false, 2) == PIN_TOKEN_SCOPED);
}

static void test_scoped_token_expires() {
    PinTokens t(hmac);
    uint8_t key[32];
    memcpy(key, t.issueScoped(RND[0], PIN_PERM_GA, RP_A, 0), 32);
    EXPECT(check(t, key, PIN_PERM_GA, RP_A, false, PIN_TOKEN_FIRST_USE_MS) == PIN_TOKEN_NONE);
    memcpy(key, t.issueScoped(RND[1], PIN_PERM_GA, RP_A, 100), 32);
    EXPECT(check(t, key, PIN_PERM_GA, RP_A, false, 100 + PIN_TOKEN_FIRST_USE_MS - 1) == PIN_TOKEN_SCOPED);
    EXPECT(check(t, key, PIN_PERM_GA, RP_A, false, 100 + PIN_TOKEN_MAX_AGE_MS - 1) == PIN_TOKEN_SCOPED);
    EXPECT(check(t, key, PIN_PERM_GA, RP_A, false, 100 + PIN_TOKEN_MAX_AGE_MS) == PIN_TOKEN_NONE);
    EXPECT(!t.anyValid(100 + PIN_TOKEN_MAX_AGE_MS));
}

static void test_legacy_token_is_stable_and_separate() {
    PinTokens t(hmac);
    uint8_t legacy[32], again[32], scoped[32];
    memcpy(legacy, t.issueLegacy(RND[0], 0), 32);
    memcpy(scoped, t.issueScoped(RND[1], PIN_PERM_CONFIG, nullptr, 1), 32);
    memcpy(again, t.issueLegacy(RND[2], 2), 32);
    EXPECT(memcmp(legacy, again, 32) == 0);
    EXPECT(check(t, legacy, PIN_PERM_MC, RP_A, false, 3) == PIN_TOKEN_LEGACY);
    EXPECT(check(t, legacy, PIN_PERM_MC, RP_B, false, 3) == PIN_TOKEN_LEGACY);
    EXPECT(check(t, legacy, PIN_PERM_CONFIG, nullptr, false, 3) == PIN_TOKEN_NONE);
    EXPECT(check(t, legacy, PIN_PERM_BIO_ENROLL, nullptr, false, 3) == PIN_TOKEN_NONE);
    EXPECT(check(t, legacy, PIN_PERM_BIO_ENROLL | PIN_PERM_BIO_PREVIEW, nullptr, false, 3) == PIN_TOKEN_LEGACY);
    t.userPresenceUsed(PIN_TOKEN_LEGACY);
    EXPECT(check(t, legacy, PIN_PERM_GA, RP_A, false, 4) == PIN_TOKEN_LEGACY);
    EXPECT(check(t, scoped, PIN_PERM_CONFIG, nullptr, false, 4) == PIN_TOKEN_SCOPED);
    EXPECT(check(t, legacy, PIN_PERM_GA, RP_A, false, 2 + PIN_TOKEN_MAX_AGE_MS) == PIN_TOKEN_NONE);
    t.invalidateAll();
    EXPECT(!t.anyValid(5));
    memcpy(again, t.issueLegacy(RND[3], 6), 32);
    EXPECT(memcmp(legacy, again, 32) != 0);
}

static void test_bad_tags_are_rejected() {
    PinTokens t(hmac);
    uint8_t key[32];
    memcpy(key, t.issueLegacy(RND[0], 0), 32);
    Tag tag = tagFor(key, MSG, 32);
    EXPECT(t.verify(MSG, 32, tag.b, 15, PIN_PERM_GA, nullptr, false, 1) == PIN_TOKEN_NONE);
    EXPECT(t.verify(MSG, 32, nullptr, 16, PIN_PERM_GA, nullptr, false, 1) == PIN_TOKEN_NONE);
    for (int i = 0; i < 16; i++) {
        Tag bad = tag;
        bad.b[i] ^= 1;
        EXPECT(t.verify(MSG, 32, bad.b, 16, PIN_PERM_GA, nullptr, false, 1) == PIN_TOKEN_NONE);
    }
    uint8_t zero[32] = {0};
    PinTokens empty(hmac);
    EXPECT(check(empty, zero, PIN_PERM_GA, nullptr, false, 1) == PIN_TOKEN_NONE);
}

static void test_forbidden_use_is_told_apart_from_a_bad_tag() {
    PinTokens t(hmac);
    uint8_t key[32];
    memcpy(key, t.issueScoped(RND[0], PIN_PERM_CM, RP_A, 0), 32);
    Tag tag = tagFor(key, MSG, 32);
    bool known = false;
    EXPECT(t.verify(MSG, 32, tag.b, 16, PIN_PERM_CM, nullptr, true, 1, &known) == PIN_TOKEN_NONE && known);
    EXPECT(t.verify(MSG, 32, tag.b, 16, PIN_PERM_CM, RP_B, false, 1, &known) == PIN_TOKEN_NONE && known);
    EXPECT(t.verify(MSG, 32, tag.b, 16, PIN_PERM_GA, RP_A, false, 1, &known) == PIN_TOKEN_NONE && known);
    EXPECT(t.verify(MSG, 32, tag.b, 16, PIN_PERM_CM, RP_A, false, 1, &known) == PIN_TOKEN_SCOPED && known);
    Tag bad = tag;
    bad.b[0] ^= 1;
    EXPECT(t.verify(MSG, 32, bad.b, 16, PIN_PERM_CM, RP_A, false, 1, &known) == PIN_TOKEN_NONE && !known);
}

static uint32_t scripted[8];
static size_t scriptedAt = 0;
static uint32_t scriptedWord() {
    return scripted[scriptedAt++ % 8];
}

static uint32_t mixState = 0x12345678u;
static uint32_t mixedWord() {
    mixState ^= mixState << 13;
    mixState ^= mixState >> 17;
    mixState ^= mixState << 5;
    return mixState;
}

static void test_uniform_choice_rejects_the_biased_range() {
    scripted[0] = 0;
    scripted[1] = 5;
    for (int i = 2; i < 8; i++) scripted[i] = 7;
    scriptedAt = 0;
    EXPECT(uniformBelow(6, scriptedWord) == 5);
    EXPECT(scriptedAt == 2);
    scriptedAt = 0;
    EXPECT(uniformBelow(8, scriptedWord) == 0 && scriptedAt == 1);
    EXPECT(uniformBelow(1, scriptedWord) == 0);
}

static void test_generated_passwords_cover_every_class_and_position() {
    const char *pool = "abcdefghijkmnopqrstuvwxyzABCDEFGHIJKLMNPQRSTUVWXYZ23456789!@#$%^*()-_=+";
    int firstIsDigit = 0;
    bool allValid = true;
    for (int round = 0; round < 4000; round++) {
        char out[17] = {0};
        fillRandomPassword(out, 16, mixedWord);
        bool lower = false, upper = false, digit = false, symbol = false;
        if (strlen(out) != 16) allValid = false;
        for (int i = 0; i < 16; i++) {
            char c = out[i];
            if (!strchr(pool, c)) allValid = false;
            if (c >= 'a' && c <= 'z') lower = true;
            else if (c >= 'A' && c <= 'Z') upper = true;
            else if (c >= '2' && c <= '9') digit = true;
            else symbol = true;
        }
        if (!(lower && upper && digit && symbol)) allValid = false;
        if (out[0] >= '2' && out[0] <= '9') firstIsDigit++;
    }
    EXPECT(allValid);
    EXPECT(firstIsDigit > 400 && firstIsDigit < 1200);
}

static void test_pin_throttle() {
    for (int f = 0; f < 3; f++) EXPECT(!pinAttemptNeedsTouch(f) && pinRetryDelayMs(f) == 0);
    for (int f = 3; f < 40; f++) EXPECT(pinAttemptNeedsTouch(f) && pinRetryDelayMs(f) >= 1000 && pinRetryDelayMs(f) <= PIN_MAX_RETRY_DELAY_MS);
    EXPECT(pinRetryDelayMs(3) == 1000 && pinRetryDelayMs(4) == 2000 && pinRetryDelayMs(7) == 16000 && pinRetryDelayMs(8) == 30000);
    EXPECT(!pinAttemptCanWipe(8) && pinAttemptCanWipe(9));
}

#define RUN(fn) do { int before = g_fail; fn(); printf("[%s] %s\n", g_fail == before ? "PASS" : "FAIL", #fn); } while (0)

int main() {
    RUN(test_serial_wait_blocks_other_serial_requests);
    RUN(test_fido_request_cancels_serial_wait_and_is_refused);
    RUN(test_serial_request_is_refused_while_fido_waits);
    RUN(test_expiry_survives_timer_wraparound);
    RUN(test_scoped_token_is_fresh_and_limited);
    RUN(test_scoped_token_cannot_request_preview_permission);
    RUN(test_bound_token_refuses_unbound_only_operations);
    RUN(test_scoped_token_loses_permissions_after_presence);
    RUN(test_scoped_token_expires);
    RUN(test_legacy_token_is_stable_and_separate);
    RUN(test_bad_tags_are_rejected);
    RUN(test_forbidden_use_is_told_apart_from_a_bad_tag);
    RUN(test_uniform_choice_rejects_the_biased_range);
    RUN(test_generated_passwords_cover_every_class_and_position);
    RUN(test_pin_throttle);
    printf("\n%d assertions passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
