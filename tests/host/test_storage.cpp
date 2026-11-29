#include "Arduino.h"
#include "SPIFFS.h"
#include "nvs.h"
#include "Globals.h"
#include "StorageManager.h"
#include "CryptoManager.h"
#include "CommsManager.h"
#ifndef LEGACY_STORAGE
#include "Base32.h"
#endif
#include "host_hooks.h"
#include "mbedtls/md.h"
#include "mbedtls/aes.h"
#include <openssl/evp.h>
#include <random>
#include <set>
#include <functional>

static int g_fail = 0, g_pass = 0;
#define EXPECT(c) do { if (!(c)) { g_fail++; printf("    FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } else g_pass++; } while (0)
#define RUN(fn) do { host_reset_environment(); storageMutex = (SemaphoreHandle_t)1; int before = g_fail; fn(); int lv = host_lock_violations(); if (lv) { g_fail++; printf("    FAIL lock discipline: %d violation(s)\n", lv); } printf("[%s] %s\n", g_fail == before ? "PASS" : "FAIL", #fn); } while (0)

typedef std::vector<uint8_t> Bytes;

static bool wrapCred(const String &rp, const uint8_t *uid, size_t uidLen, const String &name, const String &privHex, int alg, uint8_t *out, size_t cap, size_t &len) {
#ifdef LEGACY_STORAGE
    (void)cap;
    return wrapStatelessCredential(rp, uid, uidLen, name, privHex, alg, out, len);
#else
    return wrapStatelessCredential(rp, uid, uidLen, name, privHex, alg, out, cap, len);
#endif
}

static Bytes &fsFile(const char *p) { return host_fs()[p]; }
static bool fsHas(const char *p) { return host_fs().count(p) > 0; }
static void put16(Bytes &v, uint16_t x) { v.push_back(x & 0xFF); v.push_back(x >> 8); }
static Bytes frame(uint8_t status, int alg, const std::string &cid, const std::string &rp, const std::string &pay) {
    Bytes v;
    v.push_back(status);
    for (int i = 0; i < 4; i++) v.push_back(((uint32_t)alg >> (8 * i)) & 0xFF);
    put16(v, (uint16_t)cid.size()); v.insert(v.end(), cid.begin(), cid.end());
    put16(v, (uint16_t)rp.size()); v.insert(v.end(), rp.begin(), rp.end());
    put16(v, (uint16_t)pay.size()); v.insert(v.end(), pay.begin(), pay.end());
    return v;
}
static byte *fidoKey() { static byte k[32]; getFidoHardwareKey(k); return k; }
static std::string encPayload(const std::string &plain) { return encryptStoragePayload(String(plain.c_str()), fidoKey()).s; }
static std::string hexOf(const Bytes &b) { return toHex(b.data(), b.size()).s; }
static std::string hexRepeat(const char *two, int n) { std::string r; for (int i = 0; i < n; i++) r += two; return r; }

static bool savePk(const char *cid, const char *rp, const char *uid, const std::string &name, const char *priv, int alg = -7, int cp = 1, const char *lbk = "", const char *blob = "") {
    return savePasskeyRecord(cid, rp, uid, String(name.c_str()), priv, alg, cp, lbk, blob);
}
struct Pk { bool ok; String rp, uid, name, priv, lbk, blob; int alg = 0, cp = 0; };
static Pk getPk(const char *cid) {
    Pk r;
    r.ok = getPasskeyRecord(cid, r.rp, r.uid, r.name, r.priv, r.alg, r.cp, r.lbk, r.blob);
    return r;
}
static bool hasPk(const char *cid) {
    for (auto &id : getAllStoredCredentialIds()) if (id == cid) return true;
    return false;
}
static void touchAllReaders(const char *cid, const char *rp) {
    getPk(cid);
    findAllCredentialsByRp(rp);
    getAllStoredCredentialIds();
    getAllStoredRpIds();
    findCredentialIdByRpAndUser(rp, "");
    listFidoWebsites();
}

static void test_passkey_roundtrip() {
    std::string lbk = hexRepeat("bb", 32), blob = hexRepeat("cc", 16), priv = hexRepeat("11", 32);
    EXPECT(savePk("aa11", "example.com", "0102", "alice", priv.c_str(), -49, 2, lbk.c_str(), blob.c_str()));
    Pk r = getPk("aa11");
    EXPECT(r.ok);
    EXPECT(r.rp == "example.com" && r.uid == "0102" && r.name == "alice" && r.priv == priv.c_str());
    EXPECT(r.alg == -49 && r.cp == 2 && r.lbk == lbk.c_str() && r.blob == blob.c_str());
    String rp, uid, name, privOut; int alg = 0;
    EXPECT(getPasskeyRecord("aa11", rp, uid, name, privOut, alg));
    EXPECT(alg == -49 && name == "alice");
    EXPECT(!getPk("zz99").ok);
    bool saved = false;
    for (auto &e : host_events()) if (e == "event:FIDO2:PASSKEY_SAVED") saved = true;
    EXPECT(saved);
}

static void test_passkey_username_special_chars() {
    std::vector<std::string> names = {
        "", "alice", "a\nb", "a\r\nb\n\n", "\n", "\n\n\n", "x\ny\nz\nw\nv\nu",
        "x\nDEADBEEF\n3\nAA\nBB", "V2", "V2\nfoo", "name with spaces", "日本語ユーザー",
        std::string(64, 'A'), "tab\there", "quote\"s'and\\backslash", ":::", "0102"};
    std::string priv = hexRepeat("22", 32);
    for (auto &n : names) {
        host_fs().clear();
        EXPECT(savePk("c1", "rp.example", "0a0b", n, priv.c_str(), -7, 3, "aabb", "ccdd"));
        Pk r = getPk("c1");
        EXPECT(r.ok);
        if (!(r.name == n.c_str())) printf("    name mismatch for %zu-byte name: got '%s'\n", n.size(), r.name.c_str());
        EXPECT(r.name == n.c_str());
        EXPECT(r.uid == "0a0b");
        EXPECT(r.priv == priv.c_str());
        EXPECT(r.cp == 3);
        EXPECT(r.lbk == "aabb");
        EXPECT(r.blob == "ccdd");
        EXPECT(findCredentialIdByRpAndUser("rp.example", "0a0b") == "c1");
    }
}

static void test_passkey_legacy_payloads_still_readable() {
    struct L { std::string payload; const char *uid, *name, *priv; int cp; const char *lbk, *blob; };
    std::vector<L> cases = {
        {"0102\nbob\nPRIV", "0102", "bob", "PRIV", 1, "", ""},
        {"0102\nbob\nPRIV\n3", "0102", "bob", "PRIV", 3, "", ""},
        {"0102\nbob\nPRIV\n2\nLBK", "0102", "bob", "PRIV", 2, "LBK", ""},
        {"0102\nbob\nPRIV\n2\nLBK\nBLOB", "0102", "bob", "PRIV", 2, "LBK", "BLOB"},
        {"0102\nbob\nPRIV\n\nLBK\nBLOB", "0102", "bob", "PRIV", 1, "LBK", "BLOB"},
        {"\n\nPRIV", "", "", "PRIV", 1, "", ""},
    };
    int i = 0;
    for (auto &c : cases) {
        host_fs().clear();
        std::string cid = "legacy" + std::to_string(i++);
        Bytes f = frame(1, -7, cid, "old.example", encPayload(c.payload));
        host_nvs().clear();
        fsFile("/passkeys.bin") = f;
        EXPECT(initStorage());
        EXPECT(!isStorageTampered());
        Pk r = getPk(cid.c_str());
        EXPECT(r.ok);
        EXPECT(r.uid == c.uid && r.name == c.name && r.priv == c.priv);
        EXPECT(r.cp == c.cp && r.lbk == c.lbk && r.blob == c.blob);
        EXPECT(r.rp == "old.example" && r.alg == -7);
        if (std::string(c.uid).size()) EXPECT(findCredentialIdByRpAndUser("old.example", c.uid) == cid.c_str());
    }
    host_fs().clear();
    host_nvs().clear();
    fsFile("/passkeys.bin") = frame(1, -7, "nonl", "old.example", encPayload("justonefield"));
    EXPECT(initStorage());
    EXPECT(!getPk("nonl").ok);
    host_nvs().clear();
    fsFile("/passkeys.bin") = frame(1, -7, "twof", "old.example", encPayload("a\nb"));
    EXPECT(initStorage());
    EXPECT(!getPk("twof").ok);
}

static void test_passkey_record_layout() {
    std::string priv = hexRepeat("33", 32);
    EXPECT(savePk("deadbeef", "layout.example", "ff00", "carol", priv.c_str(), -49));
    Bytes &f = fsFile("/passkeys.bin");
    EXPECT(f.size() > 11);
    size_t o = 0;
    EXPECT(f[o++] == 1);
    EXPECT(f[1] == 0xCF && f[2] == 0xFF && f[3] == 0xFF && f[4] == 0xFF);
    o = 5;
    auto readField = [&](std::string &out) {
        if (o + 2 > f.size()) return false;
        size_t n = f[o] | (f[o + 1] << 8);
        o += 2;
        if (o + n > f.size()) return false;
        out.assign((const char *)&f[o], n);
        o += n;
        return true;
    };
    std::string cid, rp, pay;
    EXPECT(readField(cid) && readField(rp) && readField(pay));
    EXPECT(cid == "deadbeef" && rp == "layout.example");
    EXPECT(o == f.size());
    EXPECT(decryptStoragePayload(String(pay.c_str()), fidoKey()).length() == 0);
    String plain = decryptStoragePayload(String(pay.c_str()), fidoKey(), "pk:deadbeef:14:layout.example:-49");
    EXPECT(plain.length() > 0);
    EXPECT(plain.indexOf("ff00") >= 0);
    EXPECT(plain.indexOf(String(priv.c_str())) >= 0);
    EXPECT(pay.find(':') != std::string::npos);
    EXPECT(pay.size() <= 0xFFFF);
}

static void test_passkey_multi_record_operations() {
    std::string p = hexRepeat("44", 32);
    EXPECT(savePk("c1", "a.com", "u1", "one", p.c_str()));
    EXPECT(savePk("c2", "a.com", "u2", "two", p.c_str()));
    EXPECT(savePk("c3", "b.com", "u3", "three", p.c_str()));
    EXPECT(hasPk("c1") && hasPk("c2") && hasPk("c3") && !hasPk("c4"));
    auto a = findAllCredentialsByRp("a.com");
    EXPECT(a.size() == 2 && a[0] == "c1" && a[1] == "c2");
    EXPECT(findAllCredentialsByRp("b.com").size() == 1);
    EXPECT(findAllCredentialsByRp("nope.com").empty());
    EXPECT(getAllStoredCredentialIds().size() == 3);
    auto rps = getAllStoredRpIds();
    std::set<std::string> rpset;
    for (auto &r : rps) rpset.insert(r.s);
    EXPECT(rpset.count("a.com") && rpset.count("b.com"));
    EXPECT(findCredentialIdByRpAndUser("a.com", "u2") == "c2");
    EXPECT(findCredentialIdByRpAndUser("a.com", "") == "c1");
    EXPECT(findCredentialIdByRpAndUser("a.com", "u9") == "");
    host_fs().clear();
    EXPECT(savePk("0a0b0c0d", "a.com", "u1", "one", p.c_str()));
    host_fs().clear();
    savePk("c1", "a.com", "u1", "one", p.c_str());
    savePk("c2", "a.com", "u2", "two", p.c_str());
    savePk("c3", "b.com", "u3", "three", p.c_str());
    size_t before = fsFile("/passkeys.bin").size();
    EXPECT(deletePasskeyRecord("c2"));
    EXPECT(fsFile("/passkeys.bin").size() < before);
    EXPECT(!hasPk("c2") && getPk("c1").ok && getPk("c3").ok);
    EXPECT(getPk("c1").name == "one" && getPk("c3").name == "three");
    EXPECT(!deletePasskeyRecord("c2"));
    EXPECT(!fsHas("/passkeys.tmp"));
    EXPECT(deleteFidoWebsite("a.com"));
    EXPECT(!hasPk("c1") && getPk("c3").ok);
    EXPECT(!deleteFidoWebsite("a.com"));
    EXPECT(!fsHas("/passkeys.tmp"));
    host_events().clear();
    listFidoWebsites();
    bool listed = false;
    for (auto &e : host_events()) if (e.find("event:FIDO2:LIST") == 0 && e.find("b.com") != std::string::npos && e.find("\"discoverable_credentials_used\":1") != std::string::npos) listed = true;
    EXPECT(listed);
}

static void test_passkey_rewrite_survives_failed_writes() {
    std::vector<std::string> keys;
    for (int i = 0; i < 8; i++) {
        std::string cid = "big" + std::to_string(i);
        std::string priv = hexRepeat(i % 2 ? "5a" : "a5", 4896);
        std::string rp = i < 3 ? "first.example" : "second.example";
        EXPECT(savePk(cid.c_str(), rp.c_str(), "01", "name", priv.c_str(), -50));
        keys.push_back(priv);
    }
    Bytes original = fsFile("/passkeys.bin");
    EXPECT(original.size() > 8 * 19000);
    for (long budget : {0L, 5L, 100L, 25000L, 90000L, (long)original.size() / 2}) {
        host_limit_file_writes(budget);
        EXPECT(!deletePasskeyRecord("big1"));
        host_limit_file_writes(budget);
        EXPECT(!deleteFidoWebsite("first.example"));
        host_limit_file_writes(-1);
        EXPECT(fsFile("/passkeys.bin") == original);
        EXPECT(!fsHas("/passkeys.tmp"));
    }
    EXPECT(initStorage());
    EXPECT(!isStorageTampered());
    EXPECT(deletePasskeyRecord("big1"));
    for (int i = 0; i < 8; i++) {
        std::string cid = "big" + std::to_string(i);
        Pk found = getPk(cid.c_str());
        EXPECT(found.ok == (i != 1));
        if (found.ok) EXPECT(found.priv == keys[i].c_str());
    }
    EXPECT(deleteFidoWebsite("second.example"));
    EXPECT(getAllStoredCredentialIds().size() == 2);
    EXPECT(initStorage());
    EXPECT(!isStorageTampered());
    EXPECT(getPk("big0").ok && getPk("big2").ok);
}

static void test_passkey_migration_survives_failed_writes() {
    host_set_fido_source(FIDO_KEY_SRC_LEGACY_MAC);
    std::string priv = hexRepeat("7b", 4896);
    for (int i = 0; i < 4; i++) {
        std::string cid = "old" + std::to_string(i);
        EXPECT(savePk(cid.c_str(), "move.example", "01", "name", priv.c_str(), -50));
    }
    Bytes original = fsFile("/passkeys.bin");
    host_set_fido_source(FIDO_KEY_SRC_NVS_SECRET);
    for (long budget : {0L, 7L, 30000L, 70000L}) {
        host_limit_file_writes(budget);
        EXPECT(initStorage());
        host_limit_file_writes(-1);
        EXPECT(fsFile("/passkeys.bin") == original);
        EXPECT(!fsHas("/passkeys.tmp"));
        EXPECT(host_nvs().count("pk_aad") == 0);
    }
    EXPECT(initStorage());
    EXPECT(!isStorageTampered());
    EXPECT(fsFile("/passkeys.bin") != original);
    EXPECT(host_nvs()["fido_ks"][0] == FIDO_KEY_SRC_NVS_SECRET);
    for (int i = 0; i < 4; i++) {
        std::string cid = "old" + std::to_string(i);
        Pk found = getPk(cid.c_str());
        EXPECT(found.ok && found.priv == priv.c_str());
    }
}

static void test_passkey_truncation_sweep() {
    std::string p = hexRepeat("66", 32);
    savePk("cid-one", "one.example", "01", "first", p.c_str(), -7, 2, "aa", "bb");
    size_t size1 = fsFile("/passkeys.bin").size();
    savePk("cid-two", "two.example", "02", "second\nuser", p.c_str(), -8, 3, "cc", "dd");
    Bytes original = fsFile("/passkeys.bin");
    size_t total = original.size();
    std::set<std::string> valid = {"cid-one", "cid-two"};
    std::set<std::string> validRp = {"one.example", "two.example"};
    for (size_t L = 0; L <= total; L++) {
        fsFile("/passkeys.bin") = Bytes(original.begin(), original.begin() + L);
        Pk r1 = getPk("cid-one"), r2 = getPk("cid-two");
        if (r1.ok != (L >= size1) || r2.ok != (L == total)) printf("    sweep mismatch at L=%zu (size1=%zu total=%zu) r1=%d r2=%d\n", L, size1, total, r1.ok, r2.ok);
        EXPECT(r1.ok == (L >= size1));
        EXPECT(r2.ok == (L == total));
        if (r1.ok) EXPECT(r1.name == "first" && r1.priv == p.c_str() && r1.cp == 2 && r1.lbk == "aa" && r1.blob == "bb");
        if (r2.ok) EXPECT(r2.name == "second\nuser" && r2.priv == p.c_str() && r2.cp == 3 && r2.alg == -8);
        EXPECT(hasPk("cid-two") == (L == total));
        for (auto &id : getAllStoredCredentialIds()) EXPECT(valid.count(id.s) == 1);
        for (auto &rp : getAllStoredRpIds()) EXPECT(validRp.count(rp.s) == 1);
        for (auto &id : findAllCredentialsByRp("two.example")) EXPECT(valid.count(id.s) == 1);
        listFidoWebsites();
        findCredentialIdByRpAndUser("two.example", "02");
        deletePasskeyRecord("cid-one");
        for (auto &id : getAllStoredCredentialIds()) EXPECT(valid.count(id.s) == 1);
        EXPECT(!fsHas("/passkeys.tmp"));
        fsFile("/passkeys.bin") = Bytes(original.begin(), original.begin() + L);
        deleteFidoWebsite("one.example");
        for (auto &id : getAllStoredCredentialIds()) EXPECT(valid.count(id.s) == 1);
        EXPECT(!fsHas("/passkeys.tmp"));
    }
}

static void test_passkey_corrupt_length_fields() {
    std::string p = hexRepeat("77", 32);
    savePk("cid-a", "a.example", "01", "n", p.c_str());
    Bytes original = fsFile("/passkeys.bin");
    size_t cidLenPos = 5;
    size_t rpLenPos = 5 + 2 + 5;
    size_t payLenPos = rpLenPos + 2 + 9;
    for (size_t pos : {cidLenPos, rpLenPos, payLenPos}) {
        for (uint16_t v : {0, 1, 2, 0x00FF, 0x0100, 0x7FFF, 0xFFFE, 0xFFFF}) {
            Bytes f = original;
            f[pos] = v & 0xFF;
            f[pos + 1] = v >> 8;
            fsFile("/passkeys.bin") = f;
            touchAllReaders("cid-a", "a.example");
            deletePasskeyRecord("cid-a");
            fsFile("/passkeys.bin") = f;
            deleteFidoWebsite("a.example");
            fsFile("/passkeys.bin") = f;
            Pk r = getPk("cid-a");
            if (v != (f == original ? v : 0) && r.ok) EXPECT(r.name == "n");
        }
    }
    for (int status = 0; status < 256; status++) {
        Bytes f = original;
        f[0] = (uint8_t)status;
        fsFile("/passkeys.bin") = f;
        Pk r = getPk("cid-a");
        EXPECT(r.ok == (status == 1));
        EXPECT(hasPk("cid-a") == (status == 1));
    }
}

static void test_passkey_random_corruption_is_safe() {
    std::string p = hexRepeat("88", 32);
    savePk("cid-a", "a.example", "01", "alpha", p.c_str(), -7, 2, "aa", "bb");
    savePk("cid-b", "b.example", "02", "beta\ngamma", p.c_str(), -8, 3, "cc", "dd");
    savePk("cid-c", "a.example", "03", "", p.c_str(), -257, 1, "", "");
    Bytes original = fsFile("/passkeys.bin");
    std::mt19937 rng(7);
    for (int i = 0; i < 4000; i++) {
        Bytes f = original;
        int muts = 1 + rng() % 4;
        for (int m = 0; m < muts; m++) {
            switch (rng() % 4) {
                case 0: f[rng() % f.size()] ^= 1 << (rng() % 8); break;
                case 1: f[rng() % f.size()] = rng(); break;
                case 2: f.resize(rng() % (f.size() + 1)); if (f.empty()) f.push_back(0); break;
                case 3: f.insert(f.begin() + rng() % f.size(), (uint8_t)rng()); break;
            }
        }
        fsFile("/passkeys.bin") = f;
        touchAllReaders("cid-b", "a.example");
        deletePasskeyRecord("cid-a");
        fsFile("/passkeys.bin") = f;
        deleteFidoWebsite("b.example");
        EXPECT(!fsHas("/passkeys.tmp"));
    }
}

static void test_passkey_oversized_fields_rejected() {
    std::string p = hexRepeat("99", 32);
    savePk("good", "good.example", "01", "ok", p.c_str());
    Bytes before = fsFile("/passkeys.bin");
    EXPECT(!savePk("bad1", std::string(70000, 'a').c_str(), "01", "n", p.c_str()));
    EXPECT(fsFile("/passkeys.bin") == before);
    EXPECT(!savePk(std::string(70000, 'b').c_str(), "x.example", "01", "n", p.c_str()));
    EXPECT(fsFile("/passkeys.bin") == before);
    EXPECT(!savePk("", "x.example", "01", "n", p.c_str()));
    EXPECT(fsFile("/passkeys.bin") == before);
    EXPECT(getPk("good").ok);
    EXPECT(getAllStoredCredentialIds().size() == 1);
}

static void sha256Raw(const Bytes &in, uint8_t out[32]) {
    unsigned int l = 32;
    EVP_Digest(in.data(), in.size(), out, &l, EVP_sha256(), nullptr);
}
static void statelessKeys(uint8_t aes[32], uint8_t hm[32]) {
    if (!host_nvs().count("sl_secret")) {
        uint8_t secret[32];
        for (int i = 0; i < 32; i++) secret[i] = (uint8_t)(i * 7 + 1);
        nvs_set_blob(0, "sl_secret", secret, 32);
    }
    Bytes sec = host_nvs()["sl_secret"];
    Bytes a = sec, h = sec;
    const char *sa = "STATELESS_AES_KEY_SALT", *sh = "STATELESS_HMAC_KEY_SALT";
    a.insert(a.end(), sa, sa + strlen(sa));
    h.insert(h.end(), sh, sh + strlen(sh));
    sha256Raw(a, aes);
    sha256Raw(h, hm);
}
static Bytes sealBlob(Bytes plain) {
    while (plain.size() % 16 != 0) plain.push_back(0);
    uint8_t aes[32], hm[32];
    statelessKeys(aes, hm);
    uint8_t iv[16], ivc[16];
    for (int i = 0; i < 16; i++) iv[i] = (uint8_t)(0xA0 + i);
    memcpy(ivc, iv, 16);
    Bytes enc(plain.size());
    mbedtls_aes_context c;
    mbedtls_aes_init(&c);
    mbedtls_aes_setkey_enc(&c, aes, 256);
    mbedtls_aes_crypt_cbc(&c, MBEDTLS_AES_ENCRYPT, plain.size(), ivc, plain.data(), enc.data());
    mbedtls_md_context_t m;
    mbedtls_md_init(&m);
    mbedtls_md_setup(&m, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
    mbedtls_md_hmac_starts(&m, hm, 32);
    mbedtls_md_hmac_update(&m, iv, 16);
    mbedtls_md_hmac_update(&m, enc.data(), enc.size());
    uint8_t mac[32];
    mbedtls_md_hmac_finish(&m, mac);
    mbedtls_md_free(&m);
    Bytes out(iv, iv + 16);
    out.insert(out.end(), enc.begin(), enc.end());
    out.insert(out.end(), mac, mac + 32);
    return out;
}
static Bytes openBlob(const Bytes &blob) {
    uint8_t aes[32], hm[32];
    statelessKeys(aes, hm);
    size_t encLen = blob.size() - 48;
    uint8_t iv[16];
    memcpy(iv, blob.data(), 16);
    Bytes plain(encLen);
    mbedtls_aes_context c;
    mbedtls_aes_init(&c);
    mbedtls_aes_setkey_dec(&c, aes, 256);
    mbedtls_aes_crypt_cbc(&c, MBEDTLS_AES_DECRYPT, encLen, iv, blob.data() + 16, plain.data());
    return plain;
}
static Bytes rpHash(const std::string &rp) {
    Bytes in(rp.begin(), rp.end()), out(32);
    sha256Raw(in, out.data());
    return out;
}
static Bytes v1Plain(const std::string &rp, int alg, const Bytes &uid, uint8_t uidLenField, const std::string &name, uint8_t nameLenField, const Bytes &priv, uint16_t privLenField) {
    Bytes p(108 + priv.size(), 0);
    memcpy(&p[0], "STAT", 4);
    for (int i = 0; i < 4; i++) p[4 + i] = ((uint32_t)alg >> (24 - 8 * i)) & 0xFF;
    Bytes h = rpHash(rp);
    memcpy(&p[8], h.data(), 32);
    p[40] = uidLenField;
    if (!uid.empty()) memcpy(&p[41], uid.data(), uid.size() > 32 ? 32 : uid.size());
    p[73] = nameLenField;
    if (!name.empty()) memcpy(&p[74], name.data(), name.size() > 32 ? 32 : name.size());
    p[106] = privLenField >> 8;
    p[107] = privLenField & 0xFF;
    if (!priv.empty()) memcpy(&p[108], priv.data(), priv.size());
    return p;
}
static Bytes v2Plain(const char *magic, const std::string &rp, int alg, uint8_t uidLenField, const Bytes &uid, uint8_t nameLenField, const std::string &name, uint16_t privLenField, const Bytes &priv) {
    Bytes p;
    p.insert(p.end(), magic, magic + 4);
    for (int i = 0; i < 4; i++) p.push_back(((uint32_t)alg >> (24 - 8 * i)) & 0xFF);
    Bytes h = rpHash(rp);
    p.insert(p.end(), h.begin(), h.end());
    p.push_back(uidLenField);
    p.insert(p.end(), uid.begin(), uid.end());
    p.push_back(nameLenField);
    p.insert(p.end(), name.begin(), name.end());
    p.push_back(privLenField >> 8);
    p.push_back(privLenField & 0xFF);
    p.insert(p.end(), priv.begin(), priv.end());
    return p;
}
static bool unwrapBlob(const Bytes &b, const std::string &rp, String &uid, String &name, String &priv, int &alg) {
    return unwrapStatelessCredential(b.data(), b.size(), String(rp.c_str()), uid, name, priv, alg);
}
static Bytes seqBytes(size_t n, uint8_t start = 1) { Bytes b(n); for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(start + i); return b; }

static void test_stateless_roundtrip_matrix() {
    std::string priv = hexRepeat("5a", 32);
    for (size_t uidLen : {0, 1, 16, 32, 33, 48, 63, 64}) {
        for (const char *nm : {"", "alice", "日本語"}) {
            for (int alg : {-7, -8}) {
                Bytes uid = seqBytes(uidLen, 0x10);
                uint8_t out[300];
                size_t len = 0;
                bool ok = wrapCred("stateless.example", uid.data(), uidLen, nm, priv.c_str(), alg, out, sizeof out, len);
                if (!ok) printf("    wrap failed: uidLen=%zu name='%s'\n", uidLen, nm);
                EXPECT(ok);
                if (!ok) continue;
                EXPECT(len >= 96 && len <= 224 && (len - 48) % 16 == 0);
                String uo, no, po; int ao = 0;
                bool un = unwrapStatelessCredential(out, len, "stateless.example", uo, no, po, ao);
                EXPECT(un);
                if (!un) continue;
                if (!(uo == toHex(uid.data(), uidLen))) printf("    user id mismatch for uidLen=%zu (got %u hex chars)\n", uidLen, uo.length());
                EXPECT(uo == toHex(uid.data(), uidLen));
                EXPECT(no == nm);
                EXPECT(po == priv.c_str());
                EXPECT(ao == alg);
            }
        }
    }
}

static void test_stateless_rejects_bad_inputs() {
    std::string priv = hexRepeat("5b", 32);
    Bytes uid = seqBytes(16);
    uint8_t out[300];
    size_t len = 77;
    EXPECT(!wrapCred("rp", uid.data(), 65, "n", priv.c_str(), -7, out, sizeof out, len));
    EXPECT(!wrapCred("rp", uid.data(), 16, "n", (priv + "0").c_str(), -7, out, sizeof out, len));
    EXPECT(!wrapCred("rp", uid.data(), 16, "n", "zz", -7, out, sizeof out, len));
    EXPECT(!wrapCred("rp", uid.data(), 16, "n", "", -7, out, sizeof out, len));
    EXPECT(!wrapCred("rp", nullptr, 16, "n", priv.c_str(), -7, out, sizeof out, len));
    memset(out, 0xAA, sizeof out);
    EXPECT(!wrapCred("rp", uid.data(), 16, "n", priv.c_str(), -7, out, 100, len));
    bool canary = true;
    for (size_t i = 100; i < sizeof out; i++) if (out[i] != 0xAA) canary = false;
    EXPECT(canary);
    memset(out, 0xAA, sizeof out);
    std::string bigPriv = hexRepeat("5c", 200);
    EXPECT(!wrapCred("rp", uid.data(), 16, "n", bigPriv.c_str(), -7, out, 224, len));
    canary = true;
    for (size_t i = 224; i < sizeof out; i++) if (out[i] != 0xAA) canary = false;
    EXPECT(canary);
}

static void test_stateless_tamper_and_truncation() {
    std::string priv = hexRepeat("5d", 32);
    Bytes uid = seqBytes(16);
    uint8_t out[300];
    size_t len = 0;
    EXPECT(wrapCred("tamper.example", uid.data(), 16, "alice", priv.c_str(), -7, out, sizeof out, len));
    Bytes good(out, out + len);
    String u, n, p; int a;
    EXPECT(unwrapBlob(good, "tamper.example", u, n, p, a));
    EXPECT(!unwrapBlob(good, "other.example", u, n, p, a));
    EXPECT(!unwrapBlob(good, "", u, n, p, a));
    for (size_t i = 0; i < good.size(); i++) {
        for (int bit = 0; bit < 8; bit++) {
            Bytes b = good;
            b[i] ^= 1 << bit;
            if (unwrapBlob(b, "tamper.example", u, n, p, a)) { printf("    tampered byte %zu bit %d accepted\n", i, bit); EXPECT(false); }
        }
    }
    for (size_t L = 0; L < good.size(); L++) {
        Bytes b(good.begin(), good.begin() + L);
        if (unwrapBlob(b, "tamper.example", u, n, p, a)) { printf("    truncated to %zu accepted\n", L); EXPECT(false); }
    }
    for (size_t extra = 1; extra <= 33; extra++) {
        Bytes b = good;
        b.insert(b.end() - 32, extra, 0);
        EXPECT(!unwrapBlob(b, "tamper.example", u, n, p, a));
        Bytes c = good;
        c.insert(c.end(), extra, 0);
        EXPECT(!unwrapBlob(c, "tamper.example", u, n, p, a));
    }
    EXPECT(!unwrapStatelessCredential(nullptr, 0, "x", u, n, p, a));
    EXPECT(!unwrapStatelessCredential(good.data(), 0, "x", u, n, p, a));
}

static void test_stateless_legacy_v1_compatibility() {
    String u, n, p; int a;
    Bytes priv32 = seqBytes(32, 0x40);
    {
        Bytes plain = v1Plain("v1.example", -7, seqBytes(32, 1), 32, std::string(32, 'N'), 32, priv32, 32);
        Bytes blob = sealBlob(plain);
        EXPECT(unwrapBlob(blob, "v1.example", u, n, p, a));
        EXPECT(u == toHex(seqBytes(32, 1).data(), 32) && n == std::string(32, 'N').c_str() && p == toHex(priv32.data(), 32) && a == -7);
    }
    {
        Bytes plain = v1Plain("v1.example", -8, Bytes(), 0, "", 0, priv32, 32);
        Bytes blob = sealBlob(plain);
        EXPECT(unwrapBlob(blob, "v1.example", u, n, p, a));
        EXPECT(u == "" && n == "" && p == toHex(priv32.data(), 32) && a == -8);
    }
    {
        Bytes plain = v1Plain("v1.example", -7, seqBytes(8), 8, "bob", 3, priv32, 32);
        EXPECT(unwrapBlob(sealBlob(plain), "v1.example", u, n, p, a));
        EXPECT(u == toHex(seqBytes(8).data(), 8) && n == "bob");
        EXPECT(!unwrapBlob(sealBlob(plain), "different.example", u, n, p, a));
    }
    {
        Bytes plain = v1Plain("v1.example", -7, seqBytes(8), 8, "bob", 3, priv32, 5000);
        EXPECT(!unwrapBlob(sealBlob(plain), "v1.example", u, n, p, a));
    }
    {
        Bytes plain = v1Plain("v1.example", -7, seqBytes(8), 8, "bob", 3, priv32, 37);
        EXPECT(!unwrapBlob(sealBlob(plain), "v1.example", u, n, p, a));
    }
    {
        Bytes shortPlain(80, 0);
        memcpy(shortPlain.data(), "STAT", 4);
        Bytes h = rpHash("v1.example");
        memcpy(&shortPlain[8], h.data(), 32);
        EXPECT(!unwrapBlob(sealBlob(shortPlain), "v1.example", u, n, p, a));
    }
}

static void test_stateless_forged_authentic_blobs() {
    String u, n, p; int a;
    Bytes priv = seqBytes(32, 0x30);
    {
        Bytes ok = v2Plain("STA2", "forge.example", -7, 4, seqBytes(4), 3, "bob", 32, priv);
        EXPECT(unwrapBlob(sealBlob(ok), "forge.example", u, n, p, a));
        EXPECT(u == "01020304" && n == "bob" && p == toHex(priv.data(), 32) && a == -7);
    }
    {
        Bytes ok = v2Plain("STA2", "forge.example", -49, 0, Bytes(), 0, "", 1, Bytes(1, 0xEE));
        EXPECT(unwrapBlob(sealBlob(ok), "forge.example", u, n, p, a));
        EXPECT(u == "" && n == "" && p == "ee" && a == -49);
    }
    EXPECT(!unwrapBlob(sealBlob(v2Plain("STA3", "forge.example", -7, 4, seqBytes(4), 3, "bob", 32, priv)), "forge.example", u, n, p, a));
    EXPECT(!unwrapBlob(sealBlob(v2Plain("STA2", "forge.example", -7, 65, seqBytes(65), 3, "bob", 32, priv)), "forge.example", u, n, p, a));
    EXPECT(!unwrapBlob(sealBlob(v2Plain("STA2", "forge.example", -7, 200, seqBytes(8), 3, "bob", 32, priv)), "forge.example", u, n, p, a));
    EXPECT(!unwrapBlob(sealBlob(v2Plain("STA2", "forge.example", -7, 4, seqBytes(4), 33, std::string(33, 'x'), 32, priv)), "forge.example", u, n, p, a));
    EXPECT(!unwrapBlob(sealBlob(v2Plain("STA2", "forge.example", -7, 4, seqBytes(4), 3, "bob", 0xFFFF, priv)), "forge.example", u, n, p, a));
    EXPECT(!unwrapBlob(sealBlob(v2Plain("STA2", "forge.example", -7, 4, seqBytes(4), 3, "bob", 60, priv)), "forge.example", u, n, p, a));
    EXPECT(!unwrapBlob(sealBlob(v2Plain("STA2", "forge.example", -7, 4, seqBytes(4), 3, "bob", 0, Bytes())), "forge.example", u, n, p, a));
    Bytes truncated = v2Plain("STA2", "forge.example", -7, 4, seqBytes(4), 3, "bob", 32, priv);
    for (size_t L = 0; L < truncated.size(); L++) {
        Bytes cut(truncated.begin(), truncated.begin() + L);
        while (cut.size() < 48) cut.push_back(0);
        unwrapBlob(sealBlob(cut), "forge.example", u, n, p, a);
    }
    for (size_t sz : {48, 64, 80, 96, 112, 128}) {
        Bytes junk(sz, 0);
        memcpy(junk.data(), "STA2", 4);
        Bytes h = rpHash("forge.example");
        memcpy(&junk[8], h.data(), 32);
        for (size_t i = 40; i < sz; i++) junk[i] = (uint8_t)(i * 31);
        unwrapBlob(sealBlob(junk), "forge.example", u, n, p, a);
        memcpy(junk.data(), "STAT", 4);
        unwrapBlob(sealBlob(junk), "forge.example", u, n, p, a);
    }
}

static void test_stateless_layout_is_pinned() {
    std::string priv = hexRepeat("6c", 32);
    Bytes uid = seqBytes(20, 0x21);
    uint8_t out[300];
    size_t len = 0;
    EXPECT(wrapCred("layout.example", uid.data(), 20, "dave", priv.c_str(), -8, out, sizeof out, len));
    Bytes plain = openBlob(Bytes(out, out + len));
#ifdef LEGACY_STORAGE
    EXPECT(memcmp(plain.data(), "STAT", 4) == 0);
#else
    EXPECT(memcmp(plain.data(), "STA3", 4) == 0);
    EXPECT(plain[4] == 0xFF && plain[5] == 0xFF && plain[6] == 0xFF && plain[7] == 0xF8);
    Bytes h = rpHash("layout.example");
    EXPECT(memcmp(&plain[8], h.data(), 32) == 0);
    EXPECT(plain[40] == 1);
    EXPECT(plain[41] == 20);
    EXPECT(memcmp(&plain[42], uid.data(), 20) == 0);
    EXPECT(plain[62] == 4 && memcmp(&plain[63], "dave", 4) == 0);
    EXPECT(plain[67] == 0 && plain[68] == 32);
    EXPECT(hexOf(Bytes(plain.begin() + 69, plain.begin() + 101)) == priv);
    for (size_t i = 101; i < plain.size(); i++) EXPECT(plain[i] == 0);
    EXPECT(len == 16 + plain.size() + 32);
#endif
}

static void test_stateless_name_truncation_keeps_utf8_valid() {
    std::string priv = hexRepeat("7d", 32);
    Bytes uid = seqBytes(4);
    std::string name;
    for (int i = 0; i < 11; i++) name += "日";
    uint8_t out[300];
    size_t len = 0;
    EXPECT(wrapCred("utf.example", uid.data(), 4, name.c_str(), priv.c_str(), -7, out, sizeof out, len));
    String u, n, p; int a;
    EXPECT(unwrapStatelessCredential(out, len, "utf.example", u, n, p, a));
    std::string expected;
    for (int i = 0; i < 10; i++) expected += "日";
    EXPECT(n.s == expected);
    std::string emoji = std::string(30, 'a') + "😀";
    EXPECT(wrapCred("utf.example", uid.data(), 4, emoji.c_str(), priv.c_str(), -7, out, sizeof out, len));
    EXPECT(unwrapStatelessCredential(out, len, "utf.example", u, n, p, a));
    EXPECT(n.s == std::string(30, 'a'));
}

static void test_stateless_unwrap_by_rp_hash() {
    uint8_t uid[16];
    for (int i = 0; i < 16; i++) uid[i] = (uint8_t)i;
    std::string priv = hexRepeat("11", 32);
    uint8_t cred[224];
    size_t len = 0;
    EXPECT(wrapCred("example.com", uid, sizeof(uid), "alice", priv.c_str(), -7, cred, sizeof(cred), len));
    uint8_t good[32], bad[32];
    unsigned int l = 32;
    EVP_Digest("example.com", 11, good, &l, EVP_sha256(), nullptr);
    EVP_Digest("example.org", 11, bad, &l, EVP_sha256(), nullptr);
    String u, n, p;
    int alg = 0;
    EXPECT(unwrapStatelessCredentialByHash(cred, len, good, u, n, p, alg));
    EXPECT(alg == -7 && p == priv.c_str());
    EXPECT(!unwrapStatelessCredentialByHash(cred, len, bad, u, n, p, alg));
    EXPECT(!unwrapStatelessCredentialByHash(cred, len - 16, good, u, n, p, alg));
    EXPECT(!unwrapStatelessCredentialByHash(cred, 10, good, u, n, p, alg));
    cred[20] ^= 1;
    EXPECT(!unwrapStatelessCredentialByHash(cred, len, good, u, n, p, alg));
}

static void test_stateless_rotation_invalidates_credentials() {
    std::string priv = hexRepeat("8e", 32);
    Bytes uid = seqBytes(8);
    uint8_t out[300];
    size_t len = 0;
    EXPECT(wrapCred("rot.example", uid.data(), 8, "n", priv.c_str(), -7, out, sizeof out, len));
    String u, n, p; int a;
    EXPECT(unwrapStatelessCredential(out, len, "rot.example", u, n, p, a));
    rotateStatelessMasterSecret();
    EXPECT(!unwrapStatelessCredential(out, len, "rot.example", u, n, p, a));
    EXPECT(host_nvs()["sl_secret"].size() == 32);
}

static void test_pin_and_failure_counter_records() {
    EXPECT(!isPinSet());
    EXPECT(!createPin("123"));
    EXPECT(!isPinSet());
    EXPECT(createPin("1234"));
    EXPECT(isPinSet());
    EXPECT(fsFile("/pin.txt").size() == 100);
    EXPECT(verifyPin("1234"));
    EXPECT(!fsHas("/failures.txt"));
    EXPECT(!verifyPin("0000"));
    EXPECT(host_nvs()["pin_fail"][0] == 1 && !fsHas("/failures.txt"));
    EXPECT(getFailedPinAttempts() == 1);
    EXPECT(verifyPin("1234"));
    EXPECT(getFailedPinAttempts() == 0);
    for (int i = 0; i < 9; i++) verifyPin("bad");
    EXPECT(getFailedPinAttempts() == 9 && !host_restarted());
    EXPECT(!verifyPin("bad"));
    EXPECT(host_restarted());
    EXPECT(!isPinSet() && !fsHas("/failures.txt"));
    EXPECT(getFailedUvAttempts() == 0);
    incrementFailedUvAttempts();
    incrementFailedUvAttempts();
    EXPECT(getFailedUvAttempts() == 2);
    resetFailedUvAttempts();
    EXPECT(getFailedUvAttempts() == 0);
    EXPECT(getMinPinLength() == 4);
    setMinPinLength(8);
    EXPECT(getMinPinLength() == 8);
    setMinPinLength(2);
    EXPECT(getMinPinLength() == 4);
    EXPECT(!getForcePinChange());
    setForcePinChange(true);
    EXPECT(getForcePinChange());
    setForcePinChange(false);
    EXPECT(!getForcePinChange());
}

bool verifyFidoPinHashInternal(const uint8_t pinHash16[16]);

static std::string pinFileText() { return std::string(fsFile("/pin.txt").begin(), fsFile("/pin.txt").end()); }
static void pinPre(const char *pin, uint8_t out[16]) { fromHex(hashPin(pin), out, 16); }
static std::string fileText(const char *p) { return std::string(fsFile(p).begin(), fsFile(p).end()); }
static bool nvsHas(const char *k) { return host_nvs().count(k) > 0; }

static void test_pin_record_is_salted_kdf() {
    EXPECT(createPin("1234"));
    std::string a = pinFileText();
    EXPECT(a.size() == 100 && a.compare(0, 3, "P2$") == 0 && a[35] == '$');
    EXPECT(a.find(hashPin("1234").s) == std::string::npos);
    EXPECT(a.find(hashPin("1234").s.substr(0, 32)) == std::string::npos);
    EXPECT(createPin("1234"));
    EXPECT(pinFileText() != a);
    EXPECT(verifyPin("1234"));
    EXPECT(!verifyPin("1235"));
    EXPECT(!verifyPin(""));
    uint8_t pre[16];
    pinPre("1234", pre);
    EXPECT(verifyFidoPinHashInternal(pre));
    pinPre("4321", pre);
    EXPECT(!verifyFidoPinHashInternal(pre));
    std::string rec = pinFileText();
    for (size_t i = 3; i < rec.size(); i++) {
        if (i == 35) continue;
        std::string bad = rec;
        bad[i] = bad[i] == '0' ? '1' : '0';
        fsFile("/pin.txt").assign(bad.begin(), bad.end());
        pinPre("1234", pre);
        EXPECT(!verifyFidoPinHashInternal(pre));
    }
    std::string trunc = rec.substr(0, 80);
    fsFile("/pin.txt").assign(trunc.begin(), trunc.end());
    pinPre("1234", pre);
    EXPECT(!verifyFidoPinHashInternal(pre));
    std::string garbage = "P2$zz";
    fsFile("/pin.txt").assign(garbage.begin(), garbage.end());
    EXPECT(!verifyFidoPinHashInternal(pre));
}

static void test_pin_legacy_hash_upgrades() {
    std::string legacy = hashPin("1234").s;
    fsFile("/pin.txt").assign(legacy.begin(), legacy.end());
    EXPECT(!verifyPin("0000"));
    EXPECT(pinFileText() == legacy);
    EXPECT(verifyPin("1234"));
    EXPECT(pinFileText().compare(0, 3, "P2$") == 0);
    EXPECT(verifyPin("1234"));
    EXPECT(!verifyPin("0000"));

    fsFile("/pin.txt").assign(legacy.begin(), legacy.end());
    uint8_t pre[16];
    pinPre("0000", pre);
    EXPECT(!verifyFidoPinHashInternal(pre));
    EXPECT(pinFileText() == legacy);
    pinPre("1234", pre);
    EXPECT(verifyFidoPinHashInternal(pre));
    EXPECT(pinFileText().compare(0, 3, "P2$") == 0);
    EXPECT(verifyFidoPinHashInternal(pre));
    EXPECT(verifyPin("1234"));
}

static void fillVault() {
    deriveStorageKey("1234");
    EXPECT(savePassword("a.com", "bob", "pw-one"));
    EXPECT(savePassword("a.com", "eve", "pw-two"));
    EXPECT(savePassword("b.com", "bob", "pw-three"));
    saveTotpSecret("gh", "JBSWY3DPEHPK3PXP");
    saveTotpSecret("aws", "GEZDGNBVGY3TQOJQ");
}

static bool vaultReadable() {
    return getPasswordFromStorage("a.com", "bob") == "pw-one" &&
           getPasswordFromStorage("a.com", "eve") == "pw-two" &&
           getPasswordFromStorage("b.com", "bob") == "pw-three" &&
           getTotpSecret("gh") == "JBSWY3DPEHPK3PXP" &&
           getTotpSecret("aws") == "GEZDGNBVGY3TQOJQ";
}

static void test_vault_salt_upgrade_rekeys_legacy_vault() {
    fillVault();
    EXPECT(!nvsHas("vault_v2"));
    std::string before = fileText("/passwords.json");
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(nvsHas("vault_v2") && host_nvs()["vault_v2"].size() == 18);
    EXPECT(fileText("/passwords.json") != before);
    EXPECT(vaultReadable());
    EXPECT(!fsHas("/passwords.tmp") && !fsHas("/totp.tmp"));
    EXPECT(host_nvs()["vault_v2"][16] == 0);
    clearStorageKey();
    deriveStorageKey("1234");
    EXPECT(vaultReadable());
    deriveStorageKey("9999");
    EXPECT(getPasswordFromStorage("a.com", "bob") == "");
    deriveStorageKey("1234");
    auto salt = host_nvs()["vault_v2"];
    std::string afterFirst = fileText("/passwords.json");
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(host_nvs()["vault_v2"] == salt);
    EXPECT(fileText("/passwords.json") == afterFirst);
    EXPECT(vaultReadable());
}

static void test_vault_salt_set_on_empty_vault() {
    deriveStorageKey("1234");
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(nvsHas("vault_v2"));
    EXPECT(savePassword("a.com", "bob", "pw-one"));
    clearStorageKey();
    deriveStorageKey("1234");
    EXPECT(getPasswordFromStorage("a.com", "bob") == "pw-one");
}

static void test_vault_salt_differs_per_device() {
    deriveStorageKey("1234");
    EXPECT(upgradeVaultKdf("1234"));
    auto s1 = host_nvs()["vault_v2"];
    host_reset_environment();
    deriveStorageKey("1234");
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(host_nvs()["vault_v2"] != s1);
}

static void test_update_pin_rekeys_vault() {
    fillVault();
    EXPECT(upgradeVaultKdf("1234"));
    auto salt = host_nvs()["vault_v2"];
    EXPECT(rekeyVaultForNewPin("5678"));
    EXPECT(host_nvs()["vault_v2"] != salt);
    EXPECT(vaultReadable());
    clearStorageKey();
    deriveStorageKey("5678");
    EXPECT(vaultReadable());
    deriveStorageKey("1234");
    EXPECT(getPasswordFromStorage("a.com", "bob") == "");
    EXPECT(getTotpSecret("gh") == "");
    clearStorageKey();
    EXPECT(!rekeyVaultForNewPin("0000"));
}

static void test_vault_rekey_failure_leaves_vault_intact() {
    fillVault();
    JsonDocument doc;
    String raw;
    raw.s = fileText("/passwords.json");
    deserializeJson(doc, raw);
    doc["a.com"]["eve"] = "00:00:00";
    String broken;
    serializeJson(doc, broken);
    fsFile("/passwords.json").assign(broken.s.begin(), broken.s.end());
    std::string totpBefore = fileText("/totp.json");
    EXPECT(!upgradeVaultKdf("1234"));
    EXPECT(!nvsHas("vault_v2"));
    EXPECT(!fsHas("/passwords.tmp") && !fsHas("/totp.tmp"));
    EXPECT(fileText("/passwords.json") == broken.s);
    EXPECT(fileText("/totp.json") == totpBefore);
    EXPECT(getPasswordFromStorage("a.com", "bob") == "pw-one");
    EXPECT(getTotpSecret("gh") == "JBSWY3DPEHPK3PXP");
}

static void putFile(const char *p, const std::string &v) { fsFile(p).assign(v.begin(), v.end()); }

static void test_vault_rekey_crash_recovery() {
    fillVault();
    std::string oldPw = fileText("/passwords.json"), oldTotp = fileText("/totp.json");
    EXPECT(upgradeVaultKdf("1234"));
    std::string newPw = fileText("/passwords.json"), newTotp = fileText("/totp.json");

    putFile("/passwords.json", oldPw);
    putFile("/totp.json", oldTotp);
    putFile("/passwords.tmp", newPw);
    putFile("/totp.tmp", newTotp);
    host_nvs()["vault_v2"][16] = 1;
    EXPECT(initStorage());
    EXPECT(fileText("/passwords.json") == newPw && fileText("/totp.json") == newTotp);
    EXPECT(!fsHas("/passwords.tmp") && !fsHas("/totp.tmp"));
    EXPECT(host_nvs()["vault_v2"][16] == 0);
    clearStorageKey();
    deriveStorageKey("1234");
    EXPECT(vaultReadable());

    putFile("/passwords.tmp", oldPw);
    putFile("/totp.tmp", oldTotp);
    putFile("/pin.tmp", "stale");
    EXPECT(initStorage());
    EXPECT(!fsHas("/passwords.tmp") && !fsHas("/totp.tmp") && !fsHas("/pin.tmp"));
    EXPECT(fileText("/passwords.json") == newPw);
    EXPECT(vaultReadable());
}

static void test_vault_legacy_pending_rekey_is_finished() {
    host_nvs()["vault_salt"] = std::vector<uint8_t>(16, 7);
    fillVault();
    std::string pw = fileText("/passwords.json"), totp = fileText("/totp.json");
    putFile("/passwords.json", "{}");
    putFile("/totp.json", "{}");
    putFile("/passwords.tmp", pw);
    putFile("/totp.tmp", totp);
    host_nvs()["vault_mig"] = std::vector<uint8_t>(1, 1);
    EXPECT(initStorage());
    EXPECT(fileText("/passwords.json") == pw && fileText("/totp.json") == totp);
    EXPECT(host_nvs()["vault_mig"][0] == 0);
    deriveStorageKey("1234");
    EXPECT(vaultReadable());
}

static void test_pin_change_crash_keeps_pin_and_vault_together() {
    EXPECT(createPin("1234"));
    fillVault();
    EXPECT(upgradeVaultKdf("1234"));
    std::string oldPin = pinFileText(), oldPw = fileText("/passwords.json"), oldTotp = fileText("/totp.json");
    EXPECT(rekeyVaultForNewPin("5678"));
    std::string newPin = pinFileText(), newPw = fileText("/passwords.json"), newTotp = fileText("/totp.json");
    EXPECT(newPin != oldPin);

    putFile("/pin.txt", oldPin);
    putFile("/passwords.json", oldPw);
    putFile("/totp.json", oldTotp);
    putFile("/pin.tmp", newPin);
    putFile("/passwords.tmp", newPw);
    putFile("/totp.tmp", newTotp);
    host_nvs()["vault_v2"][16] = 1;
    EXPECT(initStorage());
    EXPECT(pinFileText() == newPin);
    EXPECT(verifyPin("5678"));
    clearStorageKey();
    deriveStorageKey("5678");
    EXPECT(vaultReadable());

    host_fs().erase("/pin.txt");
    putFile("/pin.tmp", newPin);
    host_nvs()["vault_v2"][16] = 1;
    EXPECT(initStorage());
    EXPECT(isPinSet() && verifyPin("5678"));
}

static void test_ctap_pin_change_keeps_vault_readable() {
    EXPECT(createPin("1234"));
    fillVault();
    EXPECT(upgradeVaultKdf("1234"));
    uint8_t oldPre[16];
    pinPre("1234", oldPre);

    clearStorageKey();
    EXPECT(changePinFromHash(oldPre, "5678") == PIN_CHANGE_OK);
    EXPECT(verifyPin("5678"));
    EXPECT(!verifyPin("1234"));
    resetFailedPinAttempts();
    EXPECT(getPasswordFromStorage("a.com", "bob") == "");
    deriveStorageKey("5678");
    EXPECT(vaultReadable());

    pinPre("5678", oldPre);
    EXPECT(changePinFromHash(oldPre, "abcdef") == PIN_CHANGE_OK);
    EXPECT(vaultReadable());
    clearStorageKey();
    deriveStorageKey("abcdef");
    EXPECT(vaultReadable());

    pinPre("abcdef", oldPre);
    std::string record = pinFileText(), pw = fileText("/passwords.json");
    EXPECT(changePinFromHash(oldPre, "12") == PIN_CHANGE_TOO_SHORT);
    EXPECT(pinFileText() == record && fileText("/passwords.json") == pw);

    uint8_t wrong[16];
    pinPre("0000", wrong);
    EXPECT(changePinFromHash(wrong, "5678") == PIN_CHANGE_FAILED);
    EXPECT(pinFileText() == record && fileText("/passwords.json") == pw);
    EXPECT(vaultReadable());
}

static void test_ctap_pin_change_refused_for_unmigrated_vault() {
    EXPECT(createPin("1234"));
    fillVault();
    std::string record = pinFileText(), pw = fileText("/passwords.json");
    uint8_t oldPre[16];
    pinPre("1234", oldPre);
    EXPECT(changePinFromHash(oldPre, "5678") == PIN_CHANGE_VAULT_NOT_MIGRATED);
    EXPECT(pinFileText() == record && fileText("/passwords.json") == pw);
    EXPECT(vaultReadable());
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(changePinFromHash(oldPre, "5678") == PIN_CHANGE_OK);
    clearStorageKey();
    deriveStorageKey("5678");
    EXPECT(vaultReadable());
}

static void test_ctap_pin_change_on_empty_vault() {
    EXPECT(createPin("1234"));
    uint8_t oldPre[16];
    pinPre("1234", oldPre);
    EXPECT(changePinFromHash(oldPre, "5678") == PIN_CHANGE_OK);
    deriveStorageKey("5678");
    EXPECT(upgradeVaultKdf("5678"));
    EXPECT(savePassword("a.com", "bob", "pw-one"));
    clearStorageKey();
    deriveStorageKey("5678");
    EXPECT(getPasswordFromStorage("a.com", "bob") == "pw-one");
}

static void test_v1_salted_vault_migrates() {
    host_nvs()["vault_salt"] = std::vector<uint8_t>(16, 9);
    fillVault();
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(nvsHas("vault_v2") && !nvsHas("vault_salt") && !nvsHas("vault_mig"));
    clearStorageKey();
    deriveStorageKey("1234");
    EXPECT(vaultReadable());
}

static void test_pin_success_unblocks_biometrics() {
    EXPECT(createPin("1234"));
    for (int i = 0; i < 8; i++) incrementFailedUvAttempts();
    EXPECT(!verifyPin("0000"));
    EXPECT(getFailedUvAttempts() == 8);
    EXPECT(verifyPin("1234"));
    EXPECT(getFailedUvAttempts() == 0);
    for (int i = 0; i < 8; i++) incrementFailedUvAttempts();
    uint8_t pre[16];
    pinPre("0000", pre);
    EXPECT(!verifyFidoPinHashInternal(pre));
    EXPECT(getFailedUvAttempts() == 8);
    pinPre("1234", pre);
    EXPECT(verifyFidoPinHashInternal(pre));
    EXPECT(getFailedUvAttempts() == 0);
}

static void test_forced_pin_change_flag() {
    EXPECT(createPin("1234"));
    uint8_t pre[16];
    pinPre("1234", pre);
    EXPECT(!pinMatchesForcedChange(pre, "1234"));
    setForcePinChange(true);
    EXPECT(pinMatchesForcedChange(pre, "1234"));
    EXPECT(!pinMatchesForcedChange(pre, "5678"));
    EXPECT(changePinFromHash(pre, "5678") == PIN_CHANGE_OK);
    EXPECT(!getForcePinChange());
    setForcePinChange(true);
    deriveStorageKey("5678");
    EXPECT(rekeyVaultForNewPin("9999"));
    EXPECT(!getForcePinChange());
    setForcePinChange(true);
    EXPECT(createPin("4321"));
    EXPECT(!getForcePinChange());
}

static void test_factory_reset_clears_vault_salt() {
    deriveStorageKey("1234");
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(nvsHas("vault_v2"));
    putFile("/pin.tmp", "x");
    factoryResetSystem();
    EXPECT(!nvsHas("vault_v2") && !nvsHas("vault_salt") && !nvsHas("vault_mig") && !fsHas("/pin.tmp"));
    deriveStorageKey("1234");
    EXPECT(upgradeVaultKdf("1234"));
    resetFido2System();
    EXPECT(!nvsHas("vault_v2"));
}

static void test_passkey_key_source_migration() {
    host_set_fido_source(FIDO_KEY_SRC_LEGACY_MAC);
    std::string priv = hexRepeat("11", 32);
    EXPECT(savePk("aa11", "example.com", "0102", "alice", priv.c_str(), -7, 1, "", ""));
    EXPECT(savePk("bb22", "other.com", "0304", "bob", priv.c_str(), -7, 1, "", ""));
    EXPECT(!nvsHas("fido_ks"));
    host_set_fido_source(FIDO_KEY_SRC_NVS_SECRET);
    EXPECT(!getPk("aa11").ok);
    EXPECT(initStorage());
    EXPECT(host_nvs()["fido_ks"][0] == FIDO_KEY_SRC_NVS_SECRET);
    EXPECT(getPk("aa11").ok && getPk("aa11").name == "alice" && getPk("aa11").priv == priv.c_str());
    EXPECT(getPk("bb22").ok && getPk("bb22").rp == "other.com");
    std::string snapshot = fileText("/passkeys.bin");
    EXPECT(initStorage());
    EXPECT(fileText("/passkeys.bin") == snapshot);

    host_set_fido_source(FIDO_KEY_SRC_EFUSE_HMAC);
    EXPECT(!getPk("aa11").ok);
    EXPECT(initStorage());
    EXPECT(host_nvs()["fido_ks"][0] == FIDO_KEY_SRC_EFUSE_HMAC);
    EXPECT(getPk("aa11").ok && getPk("bb22").ok);
    EXPECT(savePk("cc33", "new.com", "05", "carol", priv.c_str(), -7, 1, "", ""));
    EXPECT(getPk("cc33").ok);

    host_break_fido_source(FIDO_KEY_SRC_NVS_SECRET, true);
    host_set_fido_source(FIDO_KEY_SRC_NVS_SECRET);
    std::string pinned = fileText("/passkeys.bin");
    EXPECT(initStorage());
    EXPECT(fileText("/passkeys.bin") == pinned);
    EXPECT(host_nvs()["fido_ks"][0] == FIDO_KEY_SRC_EFUSE_HMAC);
    host_break_fido_source(FIDO_KEY_SRC_NVS_SECRET, false);
    host_set_fido_source(FIDO_KEY_SRC_NVS_SECRET);
}

static void test_passkey_migration_edge_cases() {
    host_set_fido_source(FIDO_KEY_SRC_NVS_SECRET);
    EXPECT(initStorage());
    EXPECT(host_nvs()["fido_ks"][0] == FIDO_KEY_SRC_NVS_SECRET);
    std::string priv = hexRepeat("22", 32);
    EXPECT(savePk("aa11", "example.com", "0102", "alice", priv.c_str(), -7, 1, "", ""));

    std::string bin = fileText("/passkeys.bin");
    fsFile("/passkeys.tmp").assign(bin.begin(), bin.end());
    host_fs().erase("/passkeys.bin");
    host_nvs()["s_pk"][0] = 1;
    EXPECT(initStorage());
    EXPECT(!isStorageTampered());
    EXPECT(fsHas("/passkeys.bin") && !fsHas("/passkeys.tmp"));
    EXPECT(getPk("aa11").ok);

    host_nvs().erase("fido_ks");
    host_fs().erase("/passkeys.bin");
    host_set_fido_source(FIDO_KEY_SRC_LEGACY_MAC);
    EXPECT(savePk("dd44", "x.com", "06", "dan", priv.c_str(), -7, 1, "", ""));
    EXPECT(savePk("ee55", "y.com", "07", "erin", priv.c_str(), -7, 1, "", ""));
    host_set_fido_source(FIDO_KEY_SRC_NVS_SECRET);
    EXPECT(initStorage());
    EXPECT(getPk("dd44").ok && getPk("ee55").ok);
    EXPECT(host_nvs()["fido_ks"][0] == FIDO_KEY_SRC_NVS_SECRET);

    host_set_fido_source(FIDO_KEY_SRC_NVS_SECRET);
}

static void test_vault_and_totp_records() {
    EXPECT(!savePassword("site.com", "bob", "pw"));
    EXPECT(getPasswordFromStorage("site.com", "bob") == "");
    deriveStorageKey("1234");
    EXPECT(savePassword("site.com", "bob", "pw-one"));
    EXPECT(!savePassword("site.com", "bob", "other"));
    EXPECT(savePassword("site.com", "alice", "pw-two"));
    EXPECT(savePassword("other.com", "bob", "pw-three"));
    EXPECT(isPasswordExists("site.com", "bob"));
    EXPECT(getPasswordFromStorage("site.com", "bob") == "pw-one");
    EXPECT(getPasswordFromStorage("site.com", "alice") == "pw-two");
    EXPECT(getPasswordFromStorage("nope.com", "bob") == "");
    JsonDocument doc;
    String raw;
    raw.s.assign(fsFile("/passwords.json").begin(), fsFile("/passwords.json").end());
    EXPECT(!deserializeJson(doc, raw));
    String enc = doc["site.com"]["bob"].as<String>();
    EXPECT(enc.indexOf(':') > 0 && enc.indexOf("pw-one") < 0 && raw.indexOf("pw-one") < 0);
    EXPECT(!savePassword(String(std::string(65, 'w').c_str()), "bob", "x"));
    EXPECT(!savePassword("long.com", "bob", String(std::string(4001, 'p').c_str())));
    EXPECT(savePassword("long.com", "bob", String(std::string(4000, 'p').c_str())));
    EXPECT(getPasswordFromStorage("long.com", "bob").length() == 4000);
    deriveStorageKey("9999");
    EXPECT(getPasswordFromStorage("site.com", "bob") == "");
    deriveStorageKey("1234");
    EXPECT(deletePassword("site.com", "bob"));
    EXPECT(!deletePassword("site.com", "bob"));
    EXPECT(getPasswordFromStorage("site.com", "alice") == "pw-two");
    EXPECT(deletePassword("site.com", "alice"));
    raw.s.assign(fsFile("/passwords.json").begin(), fsFile("/passwords.json").end());
    deserializeJson(doc, raw);
    EXPECT(!doc["site.com"].is<JsonObject>());
    clearStorageKey();
    EXPECT(getPasswordFromStorage("other.com", "bob") == "");
    deriveStorageKey("1234");
    saveTotpSecret("github", "JBSWY3DPEHPK3PXP");
    EXPECT(getTotpSecret("github") == "JBSWY3DPEHPK3PXP");
    EXPECT(getTotpSecret("missing") == "");
    raw.s.assign(fsFile("/totp.json").begin(), fsFile("/totp.json").end());
    EXPECT(raw.indexOf("JBSWY3DPEHPK3PXP") < 0);
    EXPECT(deleteTotpSecret("github"));
    EXPECT(getTotpSecret("github") == "");
}

static void test_largeblob_and_resets() {
    uint8_t *d = nullptr; size_t l = 5;
    EXPECT(!getLargeBlobArray(&d, l));
    EXPECT(setLargeBlobArray(nullptr, 0));
    EXPECT(getLargeBlobArray(&d, l) && l == 0);
    free(d);
    Bytes blob = seqBytes(1000);
    EXPECT(setLargeBlobArray(blob.data(), blob.size()));
    EXPECT(getLargeBlobArray(&d, l) && l == 1000 && memcmp(d, blob.data(), 1000) == 0);
    free(d);

    std::vector<const char *> files = {"/passwords.json", "/passkeys.json", "/passkeys.bin", "/passkeys.tmp", "/totp.json", "/pin.txt", "/failures.txt", "/crypto_alg.txt", "/largeblob.bin", "/fido_uv_fail.txt", "/fido_force_pin.txt", "/fido_min_pin.txt", "/bio_templates.json"};
    for (auto f : files) fsFile(f) = Bytes{'x'};
    fsFile("/keepme.txt") = Bytes{'k'};
    factoryResetSystem();
    for (auto f : files) EXPECT(!fsHas(f));
    EXPECT(fsHas("/keepme.txt"));

    for (auto f : files) fsFile(f) = Bytes{'x'};
    uint8_t secret[32] = {1};
    nvs_set_blob(0, "sl_secret", secret, 32);
    Bytes oldSecret = host_nvs()["sl_secret"];
    resetFido2System();
    for (auto f : files) EXPECT(!fsHas(f));
    EXPECT(host_nvs()["sl_secret"] != oldSecret);
}

static void test_factory_reset_invalidates_credentials() {
    uint8_t uid[4] = {1, 2, 3, 4}, out[256];
    size_t len = 0;
    String u, n, p;
    int a;
    std::string priv = hexRepeat("33", 32);
    for (int path = 0; path < 3; path++) {
        host_reset_environment();
        EXPECT(wrapCred("keep.example", uid, 4, "alice", priv.c_str(), -7, out, sizeof out, len));
        EXPECT(unwrapStatelessCredential(out, len, "keep.example", u, n, p, a));
        host_nvs()["fido_dk"] = Bytes(32, 0x5A);
        host_nvs()["fido_ks"] = Bytes(1, 1);
        if (path == 0) {
            factoryResetSystem();
        } else if (path == 1) {
            resetFido2System();
        } else {
            EXPECT(createPin("1234"));
            for (int i = 0; i < 10; i++) verifyPin("bad");
            EXPECT(host_restarted());
        }
        EXPECT(!unwrapStatelessCredential(out, len, "keep.example", u, n, p, a));
        EXPECT(!nvsHas("fido_dk") && !nvsHas("fido_ks"));
    }
}

static std::string base32Of(size_t chars) { return std::string(chars, 'A'); }

static void test_base32_never_writes_past_capacity() {
    uint8_t out[TOTP_KEY_MAX_BYTES];
    EXPECT(decodeBase32("", out, sizeof out) == 0);
    EXPECT(decodeBase32("MZXW6YTBOI", out, sizeof out) == 6 && memcmp(out, "foobar", 6) == 0);
    EXPECT(decodeBase32("mzxw 6ytb-oi======", out, sizeof out) == 6 && memcmp(out, "foobar", 6) == 0);
    EXPECT(decodeBase32(base32Of(103).c_str(), out, sizeof out) == 64);
    for (size_t chars = 104; chars < 400; chars++) EXPECT(decodeBase32(base32Of(chars).c_str(), out, sizeof out) == -1);
    for (size_t cap = 0; cap < 8; cap++) {
        std::vector<uint8_t> small(cap ? cap : 1);
        int r = decodeBase32("MZXW6YTBOI", small.data(), cap);
        EXPECT(cap >= 6 ? r == 6 : r == -1);
    }
    EXPECT(decodeBase32(nullptr, out, sizeof out) == -1);
}

bool importVaultPlaintext(JsonDocument &in, bool overwrite, uint32_t &importedCount, uint32_t &skippedCount);

static void test_totp_secret_length_is_limited() {
    deriveStorageKey("1234");
    EXPECT(saveTotpSecret("ok", "JBSWY3DPEHPK3PXP"));
    EXPECT(saveTotpSecret("longest", String(base32Of(103).c_str())));
    std::string stored = fileText("/totp.json");
    EXPECT(!saveTotpSecret("toolong", String(base32Of(104).c_str())));
    EXPECT(!saveTotpSecret("huge", String(base32Of(2000).c_str())));
    EXPECT(!saveTotpSecret("empty", ""));
    EXPECT(!saveTotpSecret("notbase32", "!!!!"));
    EXPECT(fileText("/totp.json") == stored);
    JsonDocument in;
    deserializeJson(in, String(("{\"totp\":[{\"name\":\"a\",\"secret\":\"" + base32Of(300) + "\"},{\"name\":\"b\",\"secret\":\"JBSWY3DPEHPK3PXP\"}]}").c_str()));
    uint32_t imported = 0, skipped = 0;
    EXPECT(importVaultPlaintext(in, false, imported, skipped));
    EXPECT(imported == 1 && skipped == 1);
    EXPECT(getTotpSecret("a") == "" && getTotpSecret("b") == "JBSWY3DPEHPK3PXP");
}

static void expectClean() {
    EXPECT(initStorage());
    EXPECT(!isStorageTampered());
}

static void test_every_write_path_survives_reboot() {
    std::string priv = hexRepeat("11", 32);
    uint8_t blob[40] = {9};
    expectClean();
    EXPECT(createPin("1234"));
    expectClean();
    EXPECT(verifyPin("1234"));
    deriveStorageKey("1234");
    EXPECT(upgradeVaultKdf("1234"));
    expectClean();
    EXPECT(savePassword("a.com", "bob", "pw-one"));
    expectClean();
    EXPECT(savePassword("b.com", "eve", "pw-two"));
    EXPECT(deletePassword("b.com", "eve"));
    expectClean();
    EXPECT(saveTotpSecret("gh", "JBSWY3DPEHPK3PXP"));
    expectClean();
    EXPECT(saveTotpSecret("gl", "GEZDGNBVGY3TQOJQ"));
    EXPECT(deleteTotpSecret("gl"));
    expectClean();
    EXPECT(savePk("aa11", "example.com", "0102", "alice", priv.c_str(), -7, 1, "", ""));
    expectClean();
    EXPECT(savePk("bb22", "other.com", "0304", "bob", priv.c_str(), -7, 1, "", ""));
    EXPECT(deletePasskeyRecord("bb22"));
    expectClean();
    EXPECT(savePk("cc33", "gone.com", "05", "carol", priv.c_str(), -7, 1, "", ""));
    EXPECT(deleteFidoWebsite("gone.com"));
    expectClean();
    EXPECT(setLargeBlobArray(blob, sizeof blob));
    expectClean();
    setMinPinLength(6);
    expectClean();
    setForcePinChange(true);
    expectClean();
    deriveStorageKey("1234");
    EXPECT(rekeyVaultForNewPin("567890"));
    expectClean();
    uint8_t pre[16];
    pinPre("567890", pre);
    EXPECT(changePinFromHash(pre, "246810") == PIN_CHANGE_OK);
    expectClean();
    host_set_fido_source(FIDO_KEY_SRC_EFUSE_HMAC);
    expectClean();
    expectClean();
    EXPECT(getPk("aa11").ok);
    deriveStorageKey("246810");
    EXPECT(getPasswordFromStorage("a.com", "bob") == "pw-one");
    EXPECT(getTotpSecret("gh") == "JBSWY3DPEHPK3PXP");
    clearAllStoredPasswords();
    expectClean();
    resetFido2System();
    expectClean();
    EXPECT(createPin("1234"));
    factoryResetSystem();
    expectClean();
    host_set_fido_source(FIDO_KEY_SRC_NVS_SECRET);
}

static void test_purge_keeps_the_vault_usable() {
    host_reset_environment();
    storageMutex = (SemaphoreHandle_t)1;
    std::string priv = hexRepeat("11", 32);
    EXPECT(createPin("1234"));
    deriveStorageKey("1234");
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(savePassword("a.com", "bob", "pw-one"));
    EXPECT(saveTotpSecret("gh", "JBSWY3DPEHPK3PXP"));
    EXPECT(savePk("aa11", "example.com", "0102", "alice", priv.c_str(), -7, 1, "", ""));
    clearAllStoredPasswords();
    expectClean();
    EXPECT(getPasswordFromStorage("a.com", "bob") == "");
    EXPECT(!getPk("aa11").ok);
    EXPECT(getTotpSecret("gh") == "JBSWY3DPEHPK3PXP");
    EXPECT(savePassword("c.com", "kim", "pw-new"));
    EXPECT(getPasswordFromStorage("c.com", "kim") == "pw-new");
    EXPECT(rekeyVaultForNewPin("567890"));
    expectClean();
    clearStorageKey();
    deriveStorageKey("567890");
    EXPECT(getPasswordFromStorage("c.com", "kim") == "pw-new");
    EXPECT(getTotpSecret("gh") == "JBSWY3DPEHPK3PXP");
}

static void test_restored_old_files_are_detected() {
    const char *files[] = {"/passwords.json", "/totp.json", "/passkeys.bin", "/pin.txt", "/largeblob.bin", "/fido_min_pin.txt", "/fido_force_pin.txt"};
    std::string priv = hexRepeat("11", 32);
    uint8_t blob[20] = {1};
    for (const char *victim : files) {
        host_reset_environment();
        storageMutex = (SemaphoreHandle_t)1;
        expectClean();
        EXPECT(createPin("1234"));
        deriveStorageKey("1234");
        EXPECT(upgradeVaultKdf("1234"));
        EXPECT(savePassword("a.com", "bob", "pw-one"));
        EXPECT(saveTotpSecret("gh", "JBSWY3DPEHPK3PXP"));
        EXPECT(savePk("aa11", "example.com", "0102", "alice", priv.c_str(), -7, 1, "", ""));
        EXPECT(setLargeBlobArray(blob, sizeof blob));
        setMinPinLength(5);
        setForcePinChange(true);
        Bytes old = fsFile(victim);
        EXPECT(savePassword("c.com", "kim", "pw-new"));
        EXPECT(saveTotpSecret("aws", "GEZDGNBVGY3TQOJQ"));
        EXPECT(savePk("bb22", "other.com", "0304", "bob", priv.c_str(), -7, 1, "", ""));
        blob[0]++;
        EXPECT(setLargeBlobArray(blob, sizeof blob));
        setMinPinLength(6);
        setForcePinChange(false);
        EXPECT(createPin("999999"));
        expectClean();
        fsFile(victim) = old;
        EXPECT(initStorage());
        EXPECT(isStorageTampered());
        EXPECT(fsFile(victim) == old);
        EXPECT(initStorage());
        EXPECT(isStorageTampered());
        factoryResetSystem();
        EXPECT(!isStorageTampered());
        expectClean();
        host_fs()[victim] = old;
        EXPECT(initStorage());
        EXPECT(isStorageTampered());
        host_fs().erase(victim);
        expectClean();
    }
    host_reset_environment();
    storageMutex = (SemaphoreHandle_t)1;
    expectClean();
    EXPECT(createPin("1234"));
    host_fs().erase("/pin.txt");
    EXPECT(initStorage());
    EXPECT(isStorageTampered());
    factoryResetSystem();
}

static void test_interrupted_write_is_not_reported_as_tampering() {
    expectClean();
    EXPECT(createPin("1234"));
    host_nvs()["s_pin"][0] = 1;
    fsFile("/pin.txt") = Bytes{'x'};
    expectClean();
    fsFile("/pin.txt") = Bytes{'y'};
    EXPECT(initStorage());
    EXPECT(isStorageTampered());
    factoryResetSystem();
}

static void test_planted_passkey_temp_file_is_ignored() {
    std::string priv = hexRepeat("11", 32);
    expectClean();
    EXPECT(savePk("aa11", "example.com", "0102", "alice", priv.c_str(), -7, 1, "", ""));
    Bytes old = fsFile("/passkeys.bin");
    EXPECT(deletePasskeyRecord("aa11"));
    host_fs()["/passkeys.tmp"] = old;
    host_fs().erase("/passkeys.bin");
    EXPECT(initStorage());
    EXPECT(!getPk("aa11").ok);
    factoryResetSystem();
}

static void test_ciphertexts_are_bound_to_their_record() {
    std::string priv = hexRepeat("11", 32);
    expectClean();
    EXPECT(createPin("1234"));
    deriveStorageKey("1234");
    EXPECT(upgradeVaultKdf("1234"));
    EXPECT(savePassword("a.com", "bob", "pw-one"));
    EXPECT(savePassword("evil.com", "bob", "pw-two"));
    EXPECT(saveTotpSecret("gh", "JBSWY3DPEHPK3PXP"));
    EXPECT(saveTotpSecret("aws", "GEZDGNBVGY3TQOJQ"));
    JsonDocument doc;
    String raw;
    raw.s = fileText("/passwords.json");
    deserializeJson(doc, raw);
    String stolen = doc["a.com"]["bob"].as<String>();
    doc["evil.com"]["bob"] = stolen;
    String moved;
    serializeJson(doc, moved);
    fsFile("/passwords.json").assign(moved.s.begin(), moved.s.end());
    EXPECT(getPasswordFromStorage("evil.com", "bob") == "");
    EXPECT(getPasswordFromStorage("a.com", "bob") == "pw-one");
    raw.s = fileText("/totp.json");
    JsonDocument totp;
    deserializeJson(totp, raw);
    String ghValue = totp["gh"].as<String>();
    totp["aws"] = ghValue;
    String movedTotp;
    serializeJson(totp, movedTotp);
    fsFile("/totp.json").assign(movedTotp.s.begin(), movedTotp.s.end());
    EXPECT(getTotpSecret("aws") == "");
    EXPECT(getTotpSecret("gh") == "JBSWY3DPEHPK3PXP");

    Bytes legacyFrame = frame(1, -7, "dd44", "bank.example", encPayload("0102\nbob\nPRIV"));
    fsFile("/passkeys.bin") = legacyFrame;
    host_nvs()["s_pk"] = Bytes(33, 0);
    host_nvs()["s_pk"][0] = 1;
    host_nvs()["s_pw"][0] = 1;
    host_nvs()["s_totp"][0] = 1;
    expectClean();
    EXPECT(!getPk("dd44").ok);

    host_fs().erase("/passkeys.bin");
    host_nvs()["s_pk"][0] = 1;
    expectClean();
    EXPECT(savePk("aa11", "example.com", "0102", "alice", priv.c_str(), -7, 1, "", ""));
    Bytes &f = fsFile("/passkeys.bin");
    std::string text(f.begin(), f.end());
    size_t at = text.find("example.com");
    EXPECT(at != std::string::npos);
    f[at] = 'X';
    EXPECT(!getPk("aa11").ok);
    factoryResetSystem();
}

static void test_counters_move_to_nvs() {
    fsFile("/failures.txt") = Bytes{'4'};
    fsFile("/fido_uv_fail.txt") = Bytes{'6'};
    expectClean();
    EXPECT(getFailedPinAttempts() == 4 && getFailedUvAttempts() == 6);
    EXPECT(!fsHas("/failures.txt") && !fsHas("/fido_uv_fail.txt"));
    fsFile("/failures.txt") = Bytes{'1'};
    expectClean();
    EXPECT(getFailedPinAttempts() == 4);
    for (int i = 0; i < 300; i++) incrementFailedUvAttempts();
    EXPECT(getFailedUvAttempts() == 255);
    factoryResetSystem();
    EXPECT(getFailedPinAttempts() == 0 && getFailedUvAttempts() == 0);
}

static void test_sign_counts_are_per_credential() {
    expectClean();
    startCredentialSignCount("aa01");
    startCredentialSignCount("bb02");
    EXPECT(nextCredentialSignCount("aa01", 0) == 1);
    EXPECT(nextCredentialSignCount("aa01", 1) == 2);
    EXPECT(nextCredentialSignCount("bb02", 2) == 1);
    expectClean();
    EXPECT(nextCredentialSignCount("aa01", 2) == 3);
    EXPECT(nextCredentialSignCount("unknown", 40) == 41);
    EXPECT(nextCredentialSignCount("unknown", 41) == 42);
    startCredentialSignCount("aa01");
    EXPECT(nextCredentialSignCount("aa01", 42) == 1);
    for (int i = 0; i < 600; i++) startCredentialSignCount(String("filler") + String(i));
    EXPECT(fsFile("/sign_counts.bin").size() == 512 * 12);
    EXPECT(nextCredentialSignCount("bb02", 42) == 43);
    expectClean();
    Bytes old = fsFile("/sign_counts.bin");
    EXPECT(nextCredentialSignCount("bb02", 43) == 44);
    fsFile("/sign_counts.bin") = old;
    EXPECT(initStorage());
    EXPECT(isStorageTampered());
    factoryResetSystem();
    EXPECT(!fsHas("/sign_counts.bin"));
    expectClean();
}

static void test_every_reset_forgets_wireless_pairings() {
    for (int kind = 0; kind < 2; kind++) {
        expectClean();
        host_nvs()["ble_on"] = {1};
        host_nvs()["ble_irk"] = Bytes(16, 7);
        host_nvs()["ble_pair"] = {1};
        host_nvs()["our_sec_1"] = Bytes(40, 9);
        if (kind == 0) factoryResetSystem();
        else resetFido2System();
        EXPECT(!host_nvs().count("ble_on") && !host_nvs().count("ble_irk") && !host_nvs().count("ble_pair"));
        EXPECT(!host_nvs().count("our_sec_1"));
        EXPECT(host_nvs().count("seal_init") && host_nvs().count("sl_secret"));
    }
}

static void test_pin_attempt_is_counted_before_it_is_checked() {
    expectClean();
    EXPECT(createPin("1234"));
    for (int i = 0; i < 9; i++) verifyPin("bad");
    EXPECT(getFailedPinAttempts() == 9);
    EXPECT(verifyPin("1234"));
    EXPECT(getFailedPinAttempts() == 0 && !host_restarted());
    uint8_t wrong[16] = {0};
    EXPECT(!verifyFidoPinHashInternal(wrong));
    EXPECT(getFailedPinAttempts() == 1);
    factoryResetSystem();
}

static void test_stateless_cred_protect_is_stored() {
    uint8_t uid[4] = {1, 2, 3, 4}, out[256];
    std::string priv = hexRepeat("33", 32);
    for (int level = 1; level <= 3; level++) {
        size_t len = 0;
        EXPECT(wrapStatelessCredential("cp.example", uid, 4, "alice", priv.c_str(), -7, out, sizeof out, len, level));
        String u, n, p;
        int a = 0, cp = 0;
        EXPECT(unwrapStatelessCredential(out, len, "cp.example", u, n, p, a, &cp));
        EXPECT(cp == level && p == priv.c_str());
    }
    size_t len = 0;
    EXPECT(!wrapStatelessCredential("cp.example", uid, 4, "a", priv.c_str(), -7, out, sizeof out, len, 0));
    EXPECT(!wrapStatelessCredential("cp.example", uid, 4, "a", priv.c_str(), -7, out, sizeof out, len, 4));
    Bytes longUid = seqBytes(64, 1);
    EXPECT(wrapStatelessCredential("cp.example", longUid.data(), 64, String(std::string(32, 'n').c_str()), priv.c_str(), -7, out, 224, len, 3));
    EXPECT(len <= 224);
}

int main() {
    RUN(test_passkey_roundtrip);
    RUN(test_passkey_username_special_chars);
    RUN(test_passkey_legacy_payloads_still_readable);
    RUN(test_passkey_record_layout);
    RUN(test_passkey_multi_record_operations);
    RUN(test_passkey_truncation_sweep);
    RUN(test_passkey_corrupt_length_fields);
    RUN(test_passkey_random_corruption_is_safe);
    RUN(test_passkey_oversized_fields_rejected);
    RUN(test_stateless_roundtrip_matrix);
    RUN(test_stateless_rejects_bad_inputs);
    RUN(test_stateless_tamper_and_truncation);
    RUN(test_stateless_legacy_v1_compatibility);
    RUN(test_stateless_forged_authentic_blobs);
    RUN(test_stateless_layout_is_pinned);
    RUN(test_stateless_name_truncation_keeps_utf8_valid);
    RUN(test_stateless_unwrap_by_rp_hash);
    RUN(test_stateless_rotation_invalidates_credentials);
    RUN(test_pin_and_failure_counter_records);
    RUN(test_pin_record_is_salted_kdf);
    RUN(test_pin_legacy_hash_upgrades);
    RUN(test_vault_and_totp_records);
    RUN(test_vault_salt_upgrade_rekeys_legacy_vault);
    RUN(test_vault_salt_set_on_empty_vault);
    RUN(test_vault_salt_differs_per_device);
    RUN(test_update_pin_rekeys_vault);
    RUN(test_vault_rekey_failure_leaves_vault_intact);
    RUN(test_vault_rekey_crash_recovery);
    RUN(test_vault_legacy_pending_rekey_is_finished);
    RUN(test_pin_change_crash_keeps_pin_and_vault_together);
    RUN(test_ctap_pin_change_keeps_vault_readable);
    RUN(test_ctap_pin_change_refused_for_unmigrated_vault);
    RUN(test_ctap_pin_change_on_empty_vault);
    RUN(test_v1_salted_vault_migrates);
    RUN(test_pin_success_unblocks_biometrics);
    RUN(test_forced_pin_change_flag);
    RUN(test_factory_reset_clears_vault_salt);
    RUN(test_passkey_key_source_migration);
    RUN(test_passkey_migration_edge_cases);
    RUN(test_passkey_rewrite_survives_failed_writes);
    RUN(test_passkey_migration_survives_failed_writes);
    RUN(test_largeblob_and_resets);
    RUN(test_factory_reset_invalidates_credentials);
    RUN(test_base32_never_writes_past_capacity);
    RUN(test_totp_secret_length_is_limited);
    RUN(test_every_write_path_survives_reboot);
    RUN(test_purge_keeps_the_vault_usable);
    RUN(test_restored_old_files_are_detected);
    RUN(test_interrupted_write_is_not_reported_as_tampering);
    RUN(test_planted_passkey_temp_file_is_ignored);
    RUN(test_ciphertexts_are_bound_to_their_record);
    RUN(test_counters_move_to_nvs);
    RUN(test_stateless_cred_protect_is_stored);
    RUN(test_sign_counts_are_per_credential);
    RUN(test_pin_attempt_is_counted_before_it_is_checked);
    RUN(test_every_reset_forgets_wireless_pairings);
    printf("\n%d assertions passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
