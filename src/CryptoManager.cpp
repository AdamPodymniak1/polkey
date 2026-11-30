#include "CryptoManager.h"

#include <Arduino.h>
#include "mbedtls/md.h"
#include "mbedtls/gcm.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/aes.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/pk.h"
#include "mbedtls/asn1write.h"
#include "mbedtls/error.h"
#include "mbedtls/version.h"
#include "mbedtls/platform_util.h"
#include "StorageManager.h"
#include "Base32.h"
#include "PasswordGenerator.h"
#include "DisplayManager.h"
#include "ManagementLink.h"
#include "MlDsa.h"
#include <Ed25519.h>
#include <nvs_flash.h>
#include <nvs.h>
#include <esp_mac.h>
#include <esp_efuse.h>
#include <esp_hmac.h>
#include <esp_flash_encrypt.h>
#include <esp_secure_boot.h>
#include <esp_heap_caps.h>

#define PBKDF2_ITERATIONS 10000
#define HASH_SIZE 32
#define SALT_SIZE 16

#define FI_MAGIC_START  0x1A2B3C4D
#define FI_MAGIC_PASSED 0x5E6F7A8B
#define FI_MAGIC_FAILED 0xDEADBEEF

bool encryptionActive = false;
SemaphoreHandle_t terminalMutex = NULL;

static const char TUNNEL_LABEL[] = "polkey-tunnel-v2";
static uint8_t tunnelTxKey[32] = {0};
static uint8_t tunnelRxKey[32] = {0};
static uint64_t tunnelTxCounter = 0;
static uint64_t tunnelRxCounter = 0;
static bool tunnelRxStarted = false;
static byte hexPairValue(const char *pair);
static volatile uint32_t tunnelEpochCounter = 0;

SecureTerminal Terminal;

static void showPairingCode(const String &code) {
  showDisplayMessage(2, "PAIRING CODE", code, 0);
}

static int hw_rng_callback(void *p_rng, unsigned char *output, size_t output_len) {
  (void)p_rng;
  esp_fill_random(output, output_len);
  return 0; 
}

size_t fromHex(const String &hex, byte *output, size_t max_len) {
  size_t len = hex.length() / 2;
  if (len > max_len) len = max_len;

  memset(output, 0, max_len); 

  for (size_t i = 0; i < len; i++) {
    String byteString = hex.substring(i * 2, i * 2 + 2);
    output[i] = (byte)strtol(byteString.c_str(), NULL, 16);
  }

  return len; 
}

String toHex(const byte *data, size_t len) {
  String out;
  out.reserve(len * 2);

  for (size_t i = 0; i < len; i++) {
    char buf[3];
    sprintf(buf, "%02x", data[i]);
    out += buf;
  }
  return out;
}

void initCrypto() {
  Serial.println("[SYS] CRYPTO_INIT");
  init_aes_nonce_subsystem();
  if (terminalMutex == NULL) terminalMutex = xSemaphoreCreateMutex();
  closeTunnel();
}

void closeTunnel() {
  if (terminalMutex != NULL) xSemaphoreTake(terminalMutex, portMAX_DELAY);
  encryptionActive = false;
  mbedtls_platform_zeroize(tunnelTxKey, sizeof(tunnelTxKey));
  mbedtls_platform_zeroize(tunnelRxKey, sizeof(tunnelRxKey));
  tunnelTxCounter = 0;
  tunnelRxCounter = 0;
  tunnelRxStarted = false;
  tunnelEpochCounter = tunnelEpochCounter + 1;
  if (terminalMutex != NULL) xSemaphoreGive(terminalMutex);
}

uint32_t tunnelEpoch() {
  return tunnelEpochCounter;
}

static void sendHandshakeLine(const String &line, bool openTunnel) {
  if (terminalMutex != NULL) xSemaphoreTake(terminalMutex, portMAX_DELAY);
  linkWrite(line);
  if (openTunnel) encryptionActive = true;
  if (terminalMutex != NULL) xSemaphoreGive(terminalMutex);
}

String encryptMsg(const String &plainText) {
  if (!encryptionActive) return plainText;

  byte iv[12] = {0};
  uint64_t counter = tunnelTxCounter++;
  for (int i = 0; i < 8; i++) iv[11 - i] = (byte)(counter >> (8 * i));

  size_t len = plainText.length();
  byte *cipher = (byte *)malloc(len);
  byte tag[16];

  if (!cipher) return "";

  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, tunnelTxKey, 256);

  mbedtls_gcm_crypt_and_tag(
      &gcm, MBEDTLS_GCM_ENCRYPT, len,
      iv, sizeof(iv), NULL, 0,
      (const byte *)plainText.c_str(), cipher, sizeof(tag), tag);

  mbedtls_gcm_free(&gcm);

  String result = "ENC:" + toHex(iv, 12) + ":" + toHex(cipher, len) + toHex(tag, 16);
  free(cipher);
  return result;
}

String decryptMsg(const String &payload) {
  if (!encryptionActive) return "";
  int c1 = payload.indexOf(':');
  int c2 = payload.indexOf(':', c1 + 1);
  if (c1 == -1 || c2 == -1) return "";

  String ivHex = payload.substring(c1 + 1, c2);

  if (ivHex.length() != 24) return ""; 

  size_t dataLen = (payload.length() - (unsigned)(c2 + 1)) / 2;
  if (dataLen < 16) return "";

  byte iv[12];
  fromHex(ivHex, iv, sizeof(iv));
  uint64_t counter = 0;
  for (int i = 4; i < 12; i++) counter = (counter << 8) | iv[i];
  if (iv[0] || iv[1] || iv[2] || iv[3] || (tunnelRxStarted && counter <= tunnelRxCounter)) return "";

  byte *full = (byte *)malloc(dataLen);
  if (!full) return "";

  const char *dataHex = payload.c_str() + c2 + 1;
  for (size_t i = 0; i < dataLen; i++) full[i] = hexPairValue(dataHex + 2 * i);

  size_t cipherLen = dataLen - 16;
  byte *tag = full + cipherLen;
  byte *plain = (byte *)malloc(cipherLen + 1);

  if (!plain) {
    free(full);
    return "";
  }

  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, tunnelRxKey, 256);

  int ret = mbedtls_gcm_auth_decrypt(
      &gcm, cipherLen, iv, sizeof(iv),
      NULL, 0, tag, 16, full, plain);

  mbedtls_gcm_free(&gcm);
  free(full);

  if (ret != 0) {
    free(plain);
    return "";
  }

  tunnelRxCounter = counter;
  tunnelRxStarted = true;
  plain[cipherLen] = '\0';
  String out = String((char *)plain);
  free(plain);

  return out;
}

static bool loadOrCreateIdentityKey(uint8_t secretOut[32]) {
  nvs_handle_t h;
  if (nvs_open("storage", NVS_READWRITE, &h) != ESP_OK) return false;
  size_t len = 32;
  bool ok = nvs_get_blob(h, "id_key", secretOut, &len) == ESP_OK && len == 32;
  if (!ok) {
    uint8_t publicKey[65];
    ok = generateKeypairP256(secretOut, publicKey) &&
         nvs_set_blob(h, "id_key", secretOut, 32) == ESP_OK && nvs_commit(h) == ESP_OK;
  }
  nvs_close(h);
  return ok;
}

static void deriveDirectionKey(const uint8_t base[32], const char *direction, const uint8_t *transcript, size_t transcriptLen, uint8_t out[32]) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, base, 32);
  mbedtls_md_hmac_update(&ctx, (const uint8_t *)direction, strlen(direction));
  mbedtls_md_hmac_update(&ctx, transcript, transcriptLen);
  mbedtls_md_hmac_finish(&ctx, out);
  mbedtls_md_free(&ctx);
}

String tunnelPairingCode(const uint8_t *identityPublic65) {
  uint8_t digest[32];
  mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), identityPublic65, 65, digest);
  String hex = toHex(digest, 4);
  hex.toUpperCase();
  return hex.substring(0, 4) + "-" + hex.substring(4);
}

bool processHandshake(const String &clientPubHex) {
  closeTunnel();
  if (clientPubHex.length() != 130) {
    sendHandshakeLine("[ERR] ECDH_INVALID_KEY_LENGTH", false);
    return false;
  }

  mbedtls_ecp_group grp;
  mbedtls_mpi d, z, identity, r, s;
  mbedtls_ecp_point Q, Qp, identityPoint;
  uint8_t clientPub[65] = {0};
  uint8_t devicePub[65] = {0};
  uint8_t identityPub[65] = {0};
  uint8_t identitySecret[32] = {0};
  uint8_t sharedSecret[32] = {0};
  uint8_t base[32] = {0};
  uint8_t transcript[sizeof(TUNNEL_LABEL) - 1 + 65 + 65];
  uint8_t digest[32];
  uint8_t signature[64];
  size_t exportLen = 0;
  bool ok = false;

  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_mpi_init(&z);
  mbedtls_mpi_init(&identity);
  mbedtls_mpi_init(&r);
  mbedtls_mpi_init(&s);
  mbedtls_ecp_point_init(&Q);
  mbedtls_ecp_point_init(&Qp);
  mbedtls_ecp_point_init(&identityPoint);

  do {
    if (fromHex(clientPubHex, clientPub, sizeof(clientPub)) != 65) break;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) break;
    if (mbedtls_ecp_point_read_binary(&grp, &Qp, clientPub, sizeof(clientPub)) != 0) break;
    if (mbedtls_ecp_check_pubkey(&grp, &Qp) != 0) break;
    if (mbedtls_ecdh_gen_public(&grp, &d, &Q, hw_rng_callback, NULL) != 0) break;
    if (mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, hw_rng_callback, NULL) != 0) break;
    if (mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &exportLen, devicePub, sizeof(devicePub)) != 0) break;
    if (!loadOrCreateIdentityKey(identitySecret)) break;
    if (mbedtls_mpi_read_binary(&identity, identitySecret, 32) != 0) break;
    if (mbedtls_ecp_mul(&grp, &identityPoint, &identity, &grp.G, hw_rng_callback, NULL) != 0) break;
    if (mbedtls_ecp_point_write_binary(&grp, &identityPoint, MBEDTLS_ECP_PF_UNCOMPRESSED, &exportLen, identityPub, sizeof(identityPub)) != 0) break;

    memcpy(transcript, TUNNEL_LABEL, sizeof(TUNNEL_LABEL) - 1);
    memcpy(transcript + sizeof(TUNNEL_LABEL) - 1, clientPub, 65);
    memcpy(transcript + sizeof(TUNNEL_LABEL) - 1 + 65, devicePub, 65);
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), transcript, sizeof(transcript), digest);
    if (mbedtls_ecdsa_sign(&grp, &r, &s, &identity, digest, sizeof(digest), hw_rng_callback, NULL) != 0) break;
    if (mbedtls_mpi_write_binary(&r, signature, 32) != 0) break;
    if (mbedtls_mpi_write_binary(&s, signature + 32, 32) != 0) break;

    if (mbedtls_mpi_write_binary(&z, sharedSecret, sizeof(sharedSecret)) != 0) break;
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), sharedSecret, sizeof(sharedSecret), base);
    deriveDirectionKey(base, "h2d", transcript, sizeof(transcript), tunnelRxKey);
    deriveDirectionKey(base, "d2h", transcript, sizeof(transcript), tunnelTxKey);
    ok = true;
  } while (false);

  if (ok) {
    sendHandshakeLine("DH_ACK:" + toHex(devicePub, 65) + ":" + toHex(identityPub, 65) + ":" + toHex(signature, 64), true);
  } else {
    sendHandshakeLine("[ERR] ECDH_HANDSHAKE_FAILED", false);
  }

  mbedtls_platform_zeroize(identitySecret, sizeof(identitySecret));
  mbedtls_platform_zeroize(sharedSecret, sizeof(sharedSecret));
  mbedtls_platform_zeroize(base, sizeof(base));
  mbedtls_ecp_point_free(&identityPoint);
  mbedtls_ecp_point_free(&Qp);
  mbedtls_ecp_point_free(&Q);
  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&r);
  mbedtls_mpi_free(&identity);
  mbedtls_mpi_free(&z);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);

  if (ok) showPairingCode(tunnelPairingCode(identityPub));
  return ok;
}

bool fidoEcdhSharedSecret(const uint8_t devicePriv32[32], const uint8_t peerXY64[64], uint8_t sharedOut32[32]) {
  mbedtls_ecp_group grp;
  mbedtls_mpi d;
  mbedtls_mpi z;
  mbedtls_ecp_point Qp;
  uint8_t peerUncompressed[65];
  uint8_t rawShared[32];
  bool ok = false;

  mbedtls_ecp_group_init(&grp);
  mbedtls_mpi_init(&d);
  mbedtls_mpi_init(&z);
  mbedtls_ecp_point_init(&Qp);

  if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) goto cleanup;
  if (mbedtls_mpi_read_binary(&d, devicePriv32, 32) != 0) goto cleanup;

  peerUncompressed[0] = 0x04;
  memcpy(peerUncompressed + 1, peerXY64, 64);

  if (mbedtls_ecp_point_read_binary(&grp, &Qp, peerUncompressed, sizeof(peerUncompressed)) != 0) goto cleanup;
  if (mbedtls_ecdh_compute_shared(&grp, &z, &Qp, &d, hw_rng_callback, NULL) != 0) goto cleanup;

  mbedtls_mpi_write_binary(&z, rawShared, sizeof(rawShared));
  mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), rawShared, sizeof(rawShared), sharedOut32);
  ok = true;

cleanup:
  memset(rawShared, 0, sizeof(rawShared));
  mbedtls_ecp_point_free(&Qp);
  mbedtls_mpi_free(&z);
  mbedtls_mpi_free(&d);
  mbedtls_ecp_group_free(&grp);
  return ok;
}

bool aesCbcZeroIvEncrypt(const uint8_t key32[32], const uint8_t *in, size_t len, uint8_t *out) {
  if (len % 16 != 0) return false;
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  if (mbedtls_aes_setkey_enc(&aes, key32, 256) != 0) { mbedtls_aes_free(&aes); return false; }
  uint8_t iv[16] = {0};
  int ret = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, len, iv, in, out);
  mbedtls_aes_free(&aes);
  return ret == 0;
}

bool aesCbcZeroIvDecrypt(const uint8_t key32[32], const uint8_t *in, size_t len, uint8_t *out) {
  if (len % 16 != 0) return false;
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  if (mbedtls_aes_setkey_dec(&aes, key32, 256) != 0) { mbedtls_aes_free(&aes); return false; }
  uint8_t iv[16] = {0};
  int ret = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, len, iv, in, out);
  mbedtls_aes_free(&aes);
  return ret == 0;
}

void hmacSha256Raw(const uint8_t key32[32], const uint8_t *data, size_t len, uint8_t out32[32]) {
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_md_hmac_starts(&ctx, key32, 32);
  mbedtls_md_hmac_update(&ctx, data, len);
  mbedtls_md_hmac_finish(&ctx, out32);
  mbedtls_md_free(&ctx);
}

size_t SecureTerminal::write(uint8_t c) {
  buffer += (char)c;
  return 1;
}

size_t SecureTerminal::write(const uint8_t *buf, size_t size) {
  for (size_t i = 0; i < size; i++) {
    buffer += (char)buf[i];
  }
  return size;
}

void SecureTerminal::flush() {
  if (buffer.length() == 0) return;

  String out = buffer;
  buffer = "";

  if (encryptionActive)
    linkWrite(encryptMsg(out));
  else
    Serial.print(out);
}

static uint32_t hardwareRandomWord() {
    return esp_random();
}

String generateRandomPassword(size_t length) {
    if (length < 4) length = 4;
    char *buffer = (char *)calloc(length + 1, 1);
    if (!buffer) return "";
    fillRandomPassword(buffer, length, hardwareRandomWord);
    String password = String(buffer);
    mbedtls_platform_zeroize(buffer, length);
    free(buffer);
    return password;
}

String encryptStoragePayload(const String &plainText, const byte *key256, const String &aad) {
  byte iv[12];
  generate_aes_gcm_nonce(iv);

  size_t len = plainText.length();
  byte *cipher = (byte *)malloc(len);
  byte tag[16];

  if (!cipher) return "";

  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);

  int ret = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key256, 256);
  if (ret == 0) {
    ret = mbedtls_gcm_crypt_and_tag(
        &gcm, MBEDTLS_GCM_ENCRYPT, len,
        iv, sizeof(iv), (const byte *)aad.c_str(), aad.length(),
        (const byte *)plainText.c_str(), cipher, sizeof(tag), tag);
  }

  mbedtls_gcm_free(&gcm);

  const size_t expected = 2 * sizeof(iv) + 1 + 2 * len + 1 + 2 * sizeof(tag);
  String result;
  if (ret != 0 || !result.reserve(expected)) {
    free(cipher);
    return "";
  }
  result += toHex(iv, sizeof(iv));
  result += ':';
  for (size_t offset = 0; offset < len; offset += 32) {
    result += toHex(cipher + offset, len - offset < 32 ? len - offset : 32);
  }
  result += ':';
  result += toHex(tag, sizeof(tag));
  free(cipher);
  if (result.length() != expected) return "";
  return result;
}

static byte hexPairValue(const char *pair) {
  char text[3] = {pair[0], pair[1], 0};
  return (byte)strtol(text, NULL, 16);
}

String decryptStoragePayload(const String &payload, const byte *key256, const String &aad) {
  int c1 = payload.indexOf(':');
  int c2 = payload.indexOf(':', c1 + 1);
  if (c1 == -1 || c2 == -1) return "";

  String ivHex = payload.substring(0, c1);
  String tagHex = payload.substring(c2 + 1);

  if (ivHex.length() != 24 || tagHex.length() != 32) return "";

  size_t cipherLen = (size_t)(c2 - c1 - 1) / 2;
  if (cipherLen == 0) return "";

  byte iv[12];
  byte tag[16];
  fromHex(ivHex, iv, sizeof(iv));
  fromHex(tagHex, tag, sizeof(tag));

  byte *cipher = (byte *)malloc(cipherLen);
  byte *plain = (byte *)malloc(cipherLen + 1);

  if (!cipher || !plain) {
    if (cipher) free(cipher);
    if (plain) free(plain);
    return "";
  }

  const char *cipherHex = payload.c_str() + c1 + 1;
  for (size_t i = 0; i < cipherLen; i++) cipher[i] = hexPairValue(cipherHex + 2 * i);

  mbedtls_gcm_context gcm;
  mbedtls_gcm_init(&gcm);
  mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key256, 256);

  int ret = mbedtls_gcm_auth_decrypt(
      &gcm, cipherLen, iv, sizeof(iv),
      (const byte *)aad.c_str(), aad.length(), tag, 16, cipher, plain);

  mbedtls_gcm_free(&gcm);
  free(cipher);

  if (ret != 0) {
    free(plain);
    return "";
  }

  plain[cipherLen] = '\0';
  String out = String((char *)plain);
  if (out.length() != strlen((char *)plain)) out = "";
  mbedtls_platform_zeroize(plain, cipherLen + 1);
  free(plain);
  return out;
}

String hashSHA256(const String &input) {
  uint8_t outputHash[32];

  mbedtls_md(
    mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 
    (const uint8_t*)input.c_str(), 
    input.length(), 
    outputHash
  );

  return toHex(outputHash, 32);
}

#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    #define M_GRP MBEDTLS_PRIVATE(grp)
    #define M_D   MBEDTLS_PRIVATE(d)
    #define M_Q   MBEDTLS_PRIVATE(Q)
#else
    #define M_GRP grp
    #define M_D   d
    #define M_Q   Q
#endif

bool generateKeypairP256(uint8_t *privateKeyOut, uint8_t *publicKeyOut65) {
    if (privateKeyOut == nullptr || publicKeyOut65 == nullptr) {
        return false;
    }

    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);

    int ret = mbedtls_ecdsa_genkey(&ctx, MBEDTLS_ECP_DP_SECP256R1, hw_rng_callback, NULL);
    if (ret != 0) {
        mbedtls_ecdsa_free(&ctx);
        return false;
    }

    ret = mbedtls_mpi_write_binary(&ctx.M_D, privateKeyOut, 32);
    if (ret != 0) {
        mbedtls_ecdsa_free(&ctx);
        return false;
    }

    size_t writtenLen = 0;
    ret = mbedtls_ecp_point_write_binary(&ctx.M_GRP, &ctx.M_Q, 
                                         MBEDTLS_ECP_PF_UNCOMPRESSED, 
                                         &writtenLen, publicKeyOut65, 65);

    mbedtls_ecdsa_free(&ctx);
    bool ok = (ret == 0 && writtenLen == 65);
    return ok;
}

#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    #define M_GRP MBEDTLS_PRIVATE(grp)
    #define M_D   MBEDTLS_PRIVATE(d)
#else
    #define M_GRP grp
    #define M_D   d
#endif

bool signECDSA_P256(const uint8_t *privateKey32, const uint8_t *digest32, size_t digestLen,
                    uint8_t *sigDerOut, size_t *sigDerLenOut) {
    if (!privateKey32 || !digest32 || digestLen != 32 || !sigDerOut || !sigDerLenOut) {
        return false;
    }

    size_t maxSigCapacity = *sigDerLenOut;
    mbedtls_ecdsa_context ctx;
    mbedtls_ecdsa_init(&ctx);

    if (mbedtls_ecp_group_load(&ctx.M_GRP, MBEDTLS_ECP_DP_SECP256R1) != 0 ||
        mbedtls_mpi_read_binary(&ctx.M_D, privateKey32, 32) != 0) {
        mbedtls_ecdsa_free(&ctx);
        return false;
    }

    mbedtls_mpi r, s;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    unsigned char buf[128];
    unsigned char *p = buf + sizeof(buf);
    int len = 0;

    int ret = mbedtls_ecdsa_sign(&ctx.M_GRP, &r, &s, &ctx.M_D, digest32, digestLen, hw_rng_callback, NULL);
    if (ret != 0) {
        Serial.println("[ERR] Core ECDSA math failed");
        goto cleanup;
    }

    ret = mbedtls_asn1_write_mpi(&p, buf, &s);
    len += ret;

    ret = mbedtls_asn1_write_mpi(&p, buf, &r);
    len += ret;

    ret = mbedtls_asn1_write_len(&p, buf, len);
    len += ret;

    ret = mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE);
    if (ret <= 0) { goto cleanup; }
    len += ret;

    if ((size_t)len > maxSigCapacity) {
        Serial.println("[ERR] Provided sigDerOut too small");
        goto cleanup;
    }

    memcpy(sigDerOut, p, len);
    *sigDerLenOut = len;

    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecdsa_free(&ctx);
    return true;

cleanup:
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    mbedtls_ecdsa_free(&ctx);
    return false;
}

bool generateFido2Signature(const String& privateKeyHex, const uint8_t* clientDataHash, size_t hashLen, uint8_t* sigOutBuffer, size_t* sigOutLen) {
    if (privateKeyHex.length() == 0 || hashLen != 32) {
        return false;
    }

    size_t pkLen = privateKeyHex.length() / 2;
    uint8_t pkBin[32]; 
    fromHex(privateKeyHex, pkBin, pkLen);

    bool success = signECDSA_P256(pkBin, clientDataHash, hashLen, sigOutBuffer, sigOutLen);

    memset(pkBin, 0, sizeof(pkBin));

    return success;
}

static int mbedtls_fido2_rng(void *p_rng, unsigned char *output, size_t output_len) {
    (void)p_rng;
    esp_fill_random(output, output_len);
    return 0;
}

bool generateEd25519KeyPair(String& privateKeyHexOut, uint8_t* pubKeyXOut) {
    uint8_t priv[32];
    uint8_t pub[32];

    esp_fill_random(priv, 32);

    Ed25519::derivePublicKey(pub, priv);

    privateKeyHexOut = toHex(priv, 32);
    memcpy(pubKeyXOut, pub, 32);

    return true;
}

bool generateRsa2048KeyPair(String& privateKeyHexOut, uint8_t* nOut, size_t* nLen, uint8_t* eOut, size_t* eLen) {
    mbedtls_pk_context ctx;
    mbedtls_pk_init(&ctx);

    if (mbedtls_pk_setup(&ctx, mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)) != 0) {
        mbedtls_pk_free(&ctx);
        return false;
    }

    if (mbedtls_rsa_gen_key(mbedtls_pk_rsa(ctx), mbedtls_fido2_rng, NULL, 2048, 65537) != 0) {
        mbedtls_pk_free(&ctx);
        return false;
    }

    mbedtls_rsa_context *rsa = mbedtls_pk_rsa(ctx);

    unsigned char privDer[1500];
    int len = mbedtls_pk_write_key_der(&ctx, privDer, sizeof(privDer));
    if (len < 0) {
        mbedtls_pk_free(&ctx);
        return false;
    }

    unsigned char* p = privDer + sizeof(privDer) - len;
    privateKeyHexOut = "";
    for(int i = 0; i < len; i++) {
        if(p[i] < 0x10) privateKeyHexOut += "0";
        privateKeyHexOut += String(p[i], HEX);
    }

    mbedtls_mpi_write_binary(&rsa->MBEDTLS_PRIVATE(N), nOut, 256);
    *nLen = 256;
    mbedtls_mpi_write_binary(&rsa->MBEDTLS_PRIVATE(E), eOut, 3);
    *eLen = 3;

    mbedtls_pk_free(&ctx);
    return true;
}

struct MlDsaSizes {
    size_t publicKey;
    size_t secretKey;
    size_t signature;
};

static MlDsaSizes mlDsaSizes(int algId) {
    if (algId == -48) return {MLDSA44_PUBLICKEYBYTES, MLDSA44_SECRETKEYBYTES, MLDSA44_BYTES};
    if (algId == -49) return {MLDSA65_PUBLICKEYBYTES, MLDSA65_SECRETKEYBYTES, MLDSA65_BYTES};
    if (algId == -50) return {MLDSA87_PUBLICKEYBYTES, MLDSA87_SECRETKEYBYTES, MLDSA87_BYTES};
    return {0, 0, 0};
}

static bool expandMlDsaSeed(int algId, const uint8_t* seed, uint8_t* pubKeyOut, uint8_t* privKeyOut);

static uint8_t* loadMlDsaSecretKey(int algId, const String& privateKeyHex) {
    MlDsaSizes sizes = mlDsaSizes(algId);
    size_t storedLen = privateKeyHex.length() / 2;
    if (sizes.secretKey == 0 || (storedLen != MLDSA_SEEDBYTES && storedLen != sizes.secretKey)) return nullptr;
    uint8_t* secretKey = (uint8_t*)malloc(sizes.secretKey);
    if (!secretKey) return nullptr;
    if (storedLen == sizes.secretKey) {
        fromHex(privateKeyHex, secretKey, sizes.secretKey);
        return secretKey;
    }
    uint8_t seed[MLDSA_SEEDBYTES];
    uint8_t* publicKey = (uint8_t*)malloc(sizes.publicKey);
    fromHex(privateKeyHex, seed, sizeof(seed));
    bool ok = publicKey && expandMlDsaSeed(algId, seed, publicKey, secretKey);
    mbedtls_platform_zeroize(seed, sizeof(seed));
    free(publicKey);
    if (!ok) {
        mbedtls_platform_zeroize(secretKey, sizes.secretKey);
        free(secretKey);
        return nullptr;
    }
    return secretKey;
}

bool generateAlgSignature(int algId, const String& privateKeyHex, const uint8_t* msg, size_t msgLen, uint8_t** sigOut, size_t* sigLen) {
    if (algId == -7) { 
        uint8_t hash[32];
        mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), msg, msgLen, hash);
        
        *sigOut = (uint8_t*)malloc(300);
        if (!*sigOut) return false;
        *sigLen = 300;
        bool res = generateFido2Signature(privateKeyHex, hash, 32, *sigOut, sigLen);
        if (!res) { free(*sigOut); *sigOut = nullptr; }
        return res;
    } 
    else if (algId == -8) { 
        *sigOut = (uint8_t*)malloc(64);
        if (!*sigOut) return false;
        uint8_t privBin[32]; uint8_t pubBin[32];
        fromHex(privateKeyHex, privBin, 32);
        Ed25519::derivePublicKey(pubBin, privBin);
        Ed25519::sign(*sigOut, privBin, pubBin, msg, msgLen);
        *sigLen = 64; 
        memset(privBin, 0, sizeof(privBin));
        return true;
    }
    else if (algId == -257) { 
        uint8_t hash[32];
        mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), msg, msgLen, hash);

        size_t derLen = privateKeyHex.length() / 2;
        uint8_t* derBuf = (uint8_t*)malloc(derLen);
        fromHex(privateKeyHex, derBuf, derLen);
        
        mbedtls_pk_context ctx;
        mbedtls_pk_init(&ctx);
        int ret = mbedtls_pk_parse_key(&ctx, derBuf, derLen, NULL, 0, NULL, NULL);
        free(derBuf);
        if (ret != 0) { mbedtls_pk_free(&ctx); return false; }
        
        *sigOut = (uint8_t*)malloc(512);
        if (!*sigOut) { mbedtls_pk_free(&ctx); return false; }
        
        size_t slen = 0;
        ret = mbedtls_pk_sign(&ctx, MBEDTLS_MD_SHA256, hash, 32, *sigOut, 512, &slen, mbedtls_fido2_rng, NULL);
        *sigLen = slen;
        mbedtls_pk_free(&ctx);
        if (ret != 0) { free(*sigOut); *sigOut = nullptr; }
        return (ret == 0);
    }
    else if (algId == -48 || algId == -49 || algId == -50) {
        uint8_t* privBin = loadMlDsaSecretKey(algId, privateKeyHex);
        if (!privBin) return false;
        size_t keyLen = mlDsaSizes(algId).secretKey;

        *sigLen = mlDsaSizes(algId).signature;
        *sigOut = (uint8_t*)malloc(*sigLen);
        bool success = *sigOut && mldsa_sign(algId, *sigOut, sigLen, msg, msgLen, privBin);
        mbedtls_platform_zeroize(privBin, keyLen);
        free(privBin);
        if (!success && *sigOut) { free(*sigOut); *sigOut = nullptr; }
        return success;
    }
    return false;
}

String generateTOTP(const String& base32Secret, uint32_t unixTime) {
    uint8_t key[TOTP_KEY_MAX_BYTES];
    int keyLen = decodeBase32(base32Secret.c_str(), key, sizeof(key));
    if (keyLen <= 0) return String("------");

    uint64_t timeStep = unixTime / 30;
    uint8_t timeBytes[8];

    for (int i = 7; i >= 0; i--) {
        timeBytes[i] = timeStep & 0xFF;
        timeStep >>= 8;
    }

    uint8_t hash[20];
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), 1);
    mbedtls_md_hmac_starts(&ctx, key, keyLen);
    mbedtls_md_hmac_update(&ctx, timeBytes, 8);
    mbedtls_md_hmac_finish(&ctx, hash);
    mbedtls_md_free(&ctx);
    mbedtls_platform_zeroize(key, sizeof(key));

    int offset = hash[19] & 0x0F;
    uint32_t binary = ((hash[offset] & 0x7F) << 24) |
                      ((hash[offset + 1] & 0xFF) << 16) |
                      ((hash[offset + 2] & 0xFF) << 8) |
                      (hash[offset + 3] & 0xFF);

    uint32_t otp = binary % 1000000;
    char code[7];
    sprintf(code, "%06u", otp);

    return String(code);
}

static const char FIDO_KEY_DOMAIN[] = "FIDO_PASSKEY_KEY_V2";

static bool efuseHmacKeyId(hmac_key_id_t &id) {
    esp_efuse_block_t block;
    if (!esp_efuse_find_purpose(ESP_EFUSE_KEY_PURPOSE_HMAC_UP, &block)) return false;
    if (block < EFUSE_BLK_KEY0 || block > EFUSE_BLK_KEY5) return false;
    id = (hmac_key_id_t)(block - EFUSE_BLK_KEY0);
    return true;
}

bool fidoEfuseKeyAvailable() {
    hmac_key_id_t id;
    return efuseHmacKeyId(id);
}

int currentFidoKeySource() {
    return fidoEfuseKeyAvailable() ? FIDO_KEY_SRC_EFUSE_HMAC : FIDO_KEY_SRC_NVS_SECRET;
}

static bool loadOrCreateDeviceSecret(uint8_t secret[32]) {
    nvs_handle_t h;
    if (nvs_open("storage", NVS_READWRITE, &h) != ESP_OK) return false;
    size_t len = 32;
    bool ok = nvs_get_blob(h, "fido_dk", secret, &len) == ESP_OK && len == 32;
    if (!ok) {
        esp_fill_random(secret, 32);
        ok = nvs_set_blob(h, "fido_dk", secret, 32) == ESP_OK && nvs_commit(h) == ESP_OK;
    }
    nvs_close(h);
    return ok;
}

bool getFidoKeyForSource(int source, byte *outKey256) {
    if (source == FIDO_KEY_SRC_LEGACY_MAC) {
        uint8_t mac[6];
        if (esp_efuse_mac_get_default(mac) != ESP_OK) {
            memset(mac, 0xAA, 6);
        }
        mbedtls_md_context_t ctx;
        mbedtls_md_init(&ctx);
        mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
        mbedtls_md_starts(&ctx);
        mbedtls_md_update(&ctx, mac, 6);
        mbedtls_md_update(&ctx, (const unsigned char*)"VAULT_APP_FIDO2_ISOLATION_SECRET", 32);
        mbedtls_md_finish(&ctx, outKey256);
        mbedtls_md_free(&ctx);
        return true;
    }
    if (source == FIDO_KEY_SRC_NVS_SECRET) {
        uint8_t secret[32];
        if (!loadOrCreateDeviceSecret(secret)) return false;
        mbedtls_md_context_t ctx;
        mbedtls_md_init(&ctx);
        mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
        mbedtls_md_hmac_starts(&ctx, secret, 32);
        mbedtls_md_hmac_update(&ctx, (const unsigned char*)FIDO_KEY_DOMAIN, sizeof(FIDO_KEY_DOMAIN) - 1);
        mbedtls_md_hmac_finish(&ctx, outKey256);
        mbedtls_md_free(&ctx);
        memset(secret, 0, sizeof(secret));
        return true;
    }
    if (source == FIDO_KEY_SRC_EFUSE_HMAC) {
        hmac_key_id_t id;
        if (!efuseHmacKeyId(id)) return false;
        return esp_hmac_calculate(id, FIDO_KEY_DOMAIN, sizeof(FIDO_KEY_DOMAIN) - 1, outKey256) == ESP_OK;
    }
    return false;
}

static int publicKeyRngCallback(void *ctx, unsigned char *buf, size_t len) {
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

bool deriveCredentialPublicKey(int algId, const String &privateKeyHex, uint8_t *out, size_t &outLen) {
    outLen = 0;
    if (privateKeyHex.length() != 64) return false;
    uint8_t priv[32];
    if (fromHex(privateKeyHex, priv, 32) != 32) return false;

    if (algId == -8) {
        Ed25519::derivePublicKey(out, priv);
        memset(priv, 0, sizeof(priv));
        outLen = 32;
        return true;
    }
    if (algId != -7) {
        memset(priv, 0, sizeof(priv));
        return false;
    }

    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi d;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&d);
    uint8_t buf[65];
    size_t written = 0;
    bool ok = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
              mbedtls_mpi_read_binary(&d, priv, 32) == 0 &&
              mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, publicKeyRngCallback, nullptr) == 0 &&
              mbedtls_ecp_point_write_binary(&grp, &Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &written, buf, sizeof(buf)) == 0 &&
              written == 65;
    if (ok) {
        memcpy(out, buf + 1, 64);
        outLen = 64;
    }
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);
    memset(priv, 0, sizeof(priv));
    return ok;
}

void getFidoHardwareKey(byte* outKey256) {
    if (!getFidoKeyForSource(currentFidoKeySource(), outKey256)) {
        esp_fill_random(outKey256, 32);
    }
}

void getFidoSecurityStatus(bool &flashEncryption, bool &secureBoot, bool &efuseHmacKey) {
    flashEncryption = esp_flash_encryption_enabled();
    secureBoot = esp_secure_boot_enabled();
    efuseHmacKey = fidoEfuseKeyAvailable();
}

int polkeyMldsaRandom(uint8_t *out, size_t length) {
    esp_fill_random(out, length);
    return 0;
}

void *polkeyMldsaAlloc(size_t length) {
    return heap_caps_aligned_alloc(32, length, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
}

void polkeyMldsaFree(void *block) {
    heap_caps_free(block);
}

static bool expandMlDsaSeed(int algId, const uint8_t* seed, uint8_t* pubKeyOut, uint8_t* privKeyOut) {
    if (algId == -48) return mldsa44_keypair_internal(pubKeyOut, privKeyOut, seed) == 0;
    if (algId == -49) return mldsa65_keypair_internal(pubKeyOut, privKeyOut, seed) == 0;
    if (algId == -50) return mldsa87_keypair_internal(pubKeyOut, privKeyOut, seed) == 0;
    return false;
}

bool generateMlDsaKeyPair(int algId, uint8_t* seedOut, uint8_t* pubKeyOut) {
    uint8_t* secretKey = (uint8_t*)malloc(mlDsaSizes(algId).secretKey);
    if (!secretKey) return false;
    esp_fill_random(seedOut, MLDSA_SEEDBYTES);
    bool ok = expandMlDsaSeed(algId, seedOut, pubKeyOut, secretKey);
    mbedtls_platform_zeroize(secretKey, mlDsaSizes(algId).secretKey);
    free(secretKey);
    return ok;
}

bool mldsa_sign(int algId, uint8_t* sigOut, size_t* sigLen, const uint8_t* hash, size_t hashLen, const uint8_t* privKey) {
    if (algId == -48) {
        *sigLen = MLDSA44_BYTES;
        return mldsa44_signature(sigOut, hash, hashLen, nullptr, 0, privKey) == 0;
    }
    if (algId == -49) {
        *sigLen = MLDSA65_BYTES;
        return mldsa65_signature(sigOut, hash, hashLen, nullptr, 0, privKey) == 0;
    }
    if (algId == -50) {
        *sigLen = MLDSA87_BYTES;
        return mldsa87_signature(sigOut, hash, hashLen, nullptr, 0, privKey) == 0;
    }
    return false;
}

static uint32_t boot_counter = 0;
static uint32_t session_counter = 0;
static bool nonce_subsystem_initialized = false;

void init_aes_nonce_subsystem() {
    nvs_handle_t my_handle;
    esp_err_t err = nvs_open("storage", NVS_READWRITE, &my_handle);
    if (err == ESP_OK) {
        err = nvs_get_u32(my_handle, "boot_cnt", &boot_counter);
        if (err == ESP_ERR_NVS_NOT_FOUND) boot_counter = 0;
        
        boot_counter++;
        nvs_set_u32(my_handle, "boot_cnt", boot_counter);
        nvs_commit(my_handle);
        nvs_close(my_handle);
        
        nonce_subsystem_initialized = true;
    }
}

void generate_aes_gcm_nonce(byte *nonce_out) {
    if (!nonce_subsystem_initialized) abort();
    
    nonce_out[0] = (boot_counter >> 24) & 0xFF;
    nonce_out[1] = (boot_counter >> 16) & 0xFF;
    nonce_out[2] = (boot_counter >> 8) & 0xFF;
    nonce_out[3] = boot_counter & 0xFF;
    
    session_counter++;
    nonce_out[4] = (session_counter >> 24) & 0xFF;
    nonce_out[5] = (session_counter >> 16) & 0xFF;
    nonce_out[6] = (session_counter >> 8) & 0xFF;
    nonce_out[7] = session_counter & 0xFF;
    
    uint32_t rand_pad = esp_random();
    nonce_out[8] = (rand_pad >> 24) & 0xFF;
    nonce_out[9] = (rand_pad >> 16) & 0xFF;
    nonce_out[10] = (rand_pad >> 8) & 0xFF;
    nonce_out[11] = rand_pad & 0xFF;
}