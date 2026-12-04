#include "Pbkdf2.h"
#include <string.h>

static const uint32_t INITIAL_STATE[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

static const uint32_t ROUND_CONSTANTS[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static inline uint32_t rotateRight(uint32_t value, int bits) {
    return (value >> bits) | (value << (32 - bits));
}

static void compress(uint32_t state[8], const uint32_t block[16]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = block[i];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotateRight(w[i - 15], 7) ^ rotateRight(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotateRight(w[i - 2], 17) ^ rotateRight(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25);
        uint32_t choose = (e & f) ^ (~e & g);
        uint32_t t1 = h + s1 + choose + ROUND_CONSTANTS[i] + w[i];
        uint32_t s0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + majority;
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static void loadBlock(const uint8_t bytes[64], uint32_t block[16]) {
    for (int i = 0; i < 16; i++) {
        block[i] = ((uint32_t)bytes[4 * i] << 24) | ((uint32_t)bytes[4 * i + 1] << 16) |
                   ((uint32_t)bytes[4 * i + 2] << 8) | bytes[4 * i + 3];
    }
}

static void storeState(const uint32_t state[8], uint8_t out[32]) {
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(state[i] >> 24);
        out[4 * i + 1] = (uint8_t)(state[i] >> 16);
        out[4 * i + 2] = (uint8_t)(state[i] >> 8);
        out[4 * i + 3] = (uint8_t)state[i];
    }
}

static void wipe(void *data, size_t length) {
    volatile uint8_t *bytes = (volatile uint8_t *)data;
    for (size_t i = 0; i < length; i++) bytes[i] = 0;
}

static void hashPlain(const uint8_t *data, size_t length, uint8_t out[32]) {
    uint32_t state[8];
    memcpy(state, INITIAL_STATE, sizeof(state));
    uint32_t block[16];
    uint8_t tail[128];
    size_t full = length / 64;
    for (size_t i = 0; i < full; i++) {
        loadBlock(data + 64 * i, block);
        compress(state, block);
    }
    size_t rest = length - 64 * full;
    memset(tail, 0, sizeof(tail));
    memcpy(tail, data + 64 * full, rest);
    tail[rest] = 0x80;
    size_t tailLength = rest + 1 + 8 <= 64 ? 64 : 128;
    uint64_t bits = (uint64_t)length * 8;
    for (int i = 0; i < 8; i++) tail[tailLength - 1 - i] = (uint8_t)(bits >> (8 * i));
    for (size_t offset = 0; offset < tailLength; offset += 64) {
        loadBlock(tail + offset, block);
        compress(state, block);
    }
    storeState(state, out);
    wipe(tail, sizeof(tail));
    wipe(block, sizeof(block));
}

bool pbkdf2Sha256(const uint8_t *password, size_t passwordLength, const uint8_t *salt, size_t saltLength,
                  uint32_t iterations, uint8_t out[32]) {
    if (iterations == 0 || out == nullptr || (password == nullptr && passwordLength > 0) ||
        (salt == nullptr && saltLength > 0) || saltLength + 4 > 55) {
        return false;
    }
    uint8_t key[64];
    memset(key, 0, sizeof(key));
    if (passwordLength > 64) hashPlain(password, passwordLength, key);
    else if (passwordLength > 0) memcpy(key, password, passwordLength);

    uint8_t pad[64];
    uint32_t block[16];
    uint32_t innerState[8], outerState[8];
    memcpy(innerState, INITIAL_STATE, sizeof(innerState));
    memcpy(outerState, INITIAL_STATE, sizeof(outerState));
    for (int i = 0; i < 64; i++) pad[i] = key[i] ^ 0x36;
    loadBlock(pad, block);
    compress(innerState, block);
    for (int i = 0; i < 64; i++) pad[i] = key[i] ^ 0x5c;
    loadBlock(pad, block);
    compress(outerState, block);

    uint8_t message[64];
    memset(message, 0, sizeof(message));
    if (saltLength > 0) memcpy(message, salt, saltLength);
    message[saltLength + 3] = 0x01;
    size_t messageLength = saltLength + 4;
    message[messageLength] = 0x80;
    uint64_t innerBits = (uint64_t)(64 + messageLength) * 8;
    for (int i = 0; i < 8; i++) message[63 - i] = (uint8_t)(innerBits >> (8 * i));

    uint32_t state[8], u[8], total[8];
    memcpy(state, innerState, sizeof(state));
    loadBlock(message, block);
    compress(state, block);
    for (int i = 0; i < 8; i++) block[i] = state[i];
    block[8] = 0x80000000u;
    for (int i = 9; i < 15; i++) block[i] = 0;
    block[15] = (64 + 32) * 8;
    memcpy(state, outerState, sizeof(state));
    compress(state, block);
    for (int i = 0; i < 8; i++) {
        u[i] = state[i];
        total[i] = state[i];
    }

    for (uint32_t round = 1; round < iterations; round++) {
        for (int i = 0; i < 8; i++) block[i] = u[i];
        block[8] = 0x80000000u;
        for (int i = 9; i < 15; i++) block[i] = 0;
        block[15] = (64 + 32) * 8;
        memcpy(state, innerState, sizeof(state));
        compress(state, block);
        for (int i = 0; i < 8; i++) block[i] = state[i];
        memcpy(state, outerState, sizeof(state));
        compress(state, block);
        for (int i = 0; i < 8; i++) {
            u[i] = state[i];
            total[i] ^= state[i];
        }
    }
    storeState(total, out);

    wipe(key, sizeof(key));
    wipe(pad, sizeof(pad));
    wipe(message, sizeof(message));
    wipe(block, sizeof(block));
    wipe(innerState, sizeof(innerState));
    wipe(outerState, sizeof(outerState));
    wipe(state, sizeof(state));
    wipe(u, sizeof(u));
    wipe(total, sizeof(total));
    return true;
}
