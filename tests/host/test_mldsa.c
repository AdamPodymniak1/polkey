#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static uint64_t state;
static void seedRandom(uint64_t value) { state = value; }
static void drawRandom(uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint64_t z = (state += 0x9E3779B97F4A7C15ull);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        out[i] = (uint8_t)(z ^ (z >> 31));
    }
}
static uint64_t absorb(uint64_t digest, const uint8_t *data, size_t n) {
    for (size_t i = 0; i < n; i++) digest = (digest ^ data[i]) * 0x100000001B3ull;
    return digest;
}
#define KEYS 40
#define SIGNATURES 12
static size_t messageLength(int k, int s) { return (size_t)((k * 131 + s * 17) % 301); }
static size_t contextLength(int k, int s) { return s % 5 == 0 ? (size_t)((k * 7 + s) % 256) : 0; }
static void fillInputs(int k, int s, uint8_t *m, uint8_t *ctx) {
    for (size_t i = 0; i < messageLength(k, s); i++) m[i] = (uint8_t)(k + 3 * s + i);
    for (size_t i = 0; i < contextLength(k, s); i++) ctx[i] = (uint8_t)(i ^ s);
}

#include "MlDsa.h"

static int failures = 0;
static long checks = 0;
static long blocks = 0;
static long allocationsLeft = -1;
static size_t liveBytes, peakBytes, largestBlock;
static struct { void *block; size_t size; } held[64];

int polkeyMldsaRandom(uint8_t *out, size_t length) {
    drawRandom(out, length);
    return 0;
}

void *polkeyMldsaAlloc(size_t length) {
    if (allocationsLeft == 0) return NULL;
    if (allocationsLeft > 0) allocationsLeft--;
    void *block = aligned_alloc(32, (length + 31) / 32 * 32);
    if (!block) exit(2);
    for (int i = 0; i < 64; i++) {
        if (!held[i].block) {
            held[i].block = block;
            held[i].size = length;
            break;
        }
    }
    blocks++;
    liveBytes += length;
    if (liveBytes > peakBytes) peakBytes = liveBytes;
    if (length > largestBlock) largestBlock = length;
    return block;
}

void polkeyMldsaFree(void *block) {
    if (!block) return;
    for (int i = 0; i < 64; i++) {
        if (held[i].block == block) {
            const uint8_t *bytes = block;
            for (size_t n = 0; n < held[i].size; n++) {
                if (bytes[n] != 0) {
                    failures++;
                    printf("    FAIL block of %zu bytes freed without wiping\n", held[i].size);
                    break;
                }
            }
            liveBytes -= held[i].size;
            held[i].block = NULL;
            break;
        }
    }
    blocks--;
    free(block);
}

#define EXPECT(condition) do { checks++; if (!(condition)) { failures++; printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); if (failures > 20) exit(1); } } while (0)

#define LEVEL(L, KEY_DIGEST, SIGNATURE_DIGEST, PEAK_LIMIT, BLOCK_LIMIT) do { \
    static uint8_t pk[MLDSA##L##_PUBLICKEYBYTES], sk[MLDSA##L##_SECRETKEYBYTES], sig[MLDSA##L##_BYTES], m[320], ctx[256]; \
    uint64_t keys = 0xCBF29CE484222325ull, signatures = 0xCBF29CE484222325ull; \
    peakBytes = largestBlock = 0; \
    for (int k = 0; k < KEYS; k++) { \
        seedRandom(L * 100000ull + k); \
        EXPECT(mldsa##L##_keypair(pk, sk) == 0); \
        keys = absorb(absorb(keys, pk, sizeof(pk)), sk, sizeof(sk)); \
        for (int s = 0; s < SIGNATURES; s++) { \
            size_t mlen = messageLength(k, s), clen = contextLength(k, s); \
            fillInputs(k, s, m, ctx); \
            seedRandom((uint64_t)L * 1000000 + k * 100 + s); \
            EXPECT(mldsa##L##_signature(sig, m, mlen, ctx, clen, sk) == 0); \
            signatures = absorb(signatures, sig, sizeof(sig)); \
            EXPECT(mldsa##L##_verify(sig, m, mlen, ctx, clen, pk) == 0); \
            sig[(k * 97 + s * 389) % sizeof(sig)] ^= 1; \
            EXPECT(mldsa##L##_verify(sig, m, mlen, ctx, clen, pk) != 0); \
        } \
    } \
    EXPECT(keys == KEY_DIGEST); \
    EXPECT(signatures == SIGNATURE_DIGEST); \
    EXPECT(peakBytes <= PEAK_LIMIT); \
    EXPECT(largestBlock <= BLOCK_LIMIT); \
    EXPECT(blocks == 0); \
    printf("ML-DSA-%d: %d kluczy, %d podpisow, szczyt sterty %zu B, najwiekszy blok %zu B\n", L, KEYS, KEYS * SIGNATURES, peakBytes, largestBlock); \
    EXPECT(mldsa##L##_signature(sig, m, 1, ctx, 256, sk) != 0); \
    int failedKeypairs = 0, failedSignatures = 0; \
    for (long limit = 0; limit < 400; limit++) { \
        allocationsLeft = limit; \
        int made = mldsa##L##_keypair(pk, sk); \
        allocationsLeft = -1; \
        EXPECT(blocks == 0); \
        if (made == 0) break; \
        EXPECT(made == MLD_ERR_OUT_OF_MEMORY); \
        failedKeypairs++; \
    } \
    EXPECT(mldsa##L##_keypair(pk, sk) == 0); \
    for (long limit = 0; limit < 400; limit++) { \
        memset(sig, 0xAB, sizeof(sig)); \
        seedRandom(L); \
        allocationsLeft = limit; \
        int made = mldsa##L##_signature(sig, m, 32, ctx, 0, sk); \
        allocationsLeft = -1; \
        EXPECT(blocks == 0); \
        if (made == 0) break; \
        EXPECT(made == MLD_ERR_OUT_OF_MEMORY); \
        failedSignatures++; \
    } \
    EXPECT(failedKeypairs > 0 && failedKeypairs < 400); \
    EXPECT(failedSignatures > 0 && failedSignatures < 400); \
    printf("ML-DSA-%d: brak pamieci zgloszony w %d punktach generowania i %d punktach podpisu\n", L, failedKeypairs, failedSignatures); \
} while (0)

int main(void) {
    LEVEL(44, 0xffc0bb88b3f5580cull, 0x732393a895b4d906ull, 10240, 4096);
    LEVEL(65, 0xbd45966d21f93055ull, 0xcb2c2d91cc1f87e8ull, 12288, 6144);
    LEVEL(87, 0xee3a1f96317ef5abull, 0x34cca11948f5e518ull, 14336, 8192);
    printf("%ld assertions passed, %d failed\n", checks - failures, failures);
    return failures ? 1 : 0;
}
