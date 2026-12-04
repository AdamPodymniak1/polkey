#include "Pbkdf2.h"
#include <openssl/evp.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

static int passed = 0;
static int failed = 0;
#define EXPECT(condition) do { if (condition) passed++; else { failed++; printf("    FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); } } while (0)

static bool same(const std::vector<uint8_t> &password, const std::vector<uint8_t> &salt, uint32_t iterations) {
    uint8_t mine[32], reference[32];
    bool built = pbkdf2Sha256(password.data(), password.size(), salt.data(), salt.size(), iterations, mine);
    if (!built) return false;
    PKCS5_PBKDF2_HMAC((const char *)password.data(), (int)password.size(), salt.data(), (int)salt.size(), (int)iterations,
                      EVP_sha256(), 32, reference);
    return memcmp(mine, reference, 32) == 0;
}

static std::vector<uint8_t> randomBytes(size_t length) {
    std::vector<uint8_t> out(length);
    for (auto &b : out) b = (uint8_t)rand();
    return out;
}

int main() {
    srand(7);
    EXPECT(same({'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}, {'s', 'a', 'l', 't'}, 1));
    EXPECT(same({'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}, {'s', 'a', 'l', 't'}, 2));
    EXPECT(same({'p', 'a', 's', 's', 'w', 'o', 'r', 'd'}, {'s', 'a', 'l', 't'}, 4096));
    bool lengths = true;
    for (size_t pw = 0; pw <= 130; pw++) {
        for (size_t sl = 0; sl <= 51; sl += (sl < 20 ? 1 : 7)) {
            if (!same(randomBytes(pw), randomBytes(sl), 3)) lengths = false;
        }
    }
    EXPECT(lengths);
    bool real = true;
    for (int i = 0; i < 20; i++) real = real && same(randomBytes(16), randomBytes(16), 10000);
    EXPECT(real);
    uint8_t out[32];
    EXPECT(!pbkdf2Sha256((const uint8_t *)"x", 1, randomBytes(52).data(), 52, 10, out));
    EXPECT(!pbkdf2Sha256((const uint8_t *)"x", 1, (const uint8_t *)"s", 1, 0, out));
    printf("%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
