#ifndef CRYPTO_MANAGER_H
#define CRYPTO_MANAGER_H

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "mbedtls/gcm.h"
#include "mbedtls/md.h"

extern bool encryptionActive;
extern SemaphoreHandle_t terminalMutex;

// Shared crypto helpers cover the serial tunnel, vault records, and WebAuthn keys.
void initCrypto();
size_t fromHex(const String &hex, byte *output, size_t max_len);
String toHex(const byte *data, size_t len);
String encryptMsg(const String &plainText);
String decryptMsg(const String &encryptedPayload);
bool processHandshake(const String &browserPubKeyHex);
void closeTunnel();
uint32_t tunnelEpoch();
String tunnelPairingCode(const uint8_t *identityPublic65);

String generateRandomPassword(size_t length = 16);
String hashSHA256(const String &input);

String encryptStoragePayload(const String &plainText, const byte *key256, const String &aad = String(""));
String decryptStoragePayload(const String &payload, const byte *key256, const String &aad = String(""));

bool generateKeypairP256(uint8_t *privateKeyOut, uint8_t *publicKeyOut65);
bool signECDSA_P256(const uint8_t *privateKey32, const uint8_t *digest32, size_t digestLen, uint8_t *sigDerOut, size_t *sigDerLenOut);

class SecureTerminal : public Print {
public:
  String buffer;
  size_t write(uint8_t c) override;
  size_t write(const uint8_t *buf, size_t size) override;
  void flush();
};

extern SecureTerminal Terminal;

bool generateFido2Signature(const String &privateKeyHex, const uint8_t *clientDataHash, size_t hashLen, uint8_t *sigOutBuffer, size_t *sigOutLen);

static int mbedtls_fido2_rng(void *p_rng, unsigned char *output, size_t output_len);
bool generateEd25519KeyPair(String &privateKeyHexOut, uint8_t *pubKeyXOut);
bool generateRsa2048KeyPair(String& privateKeyHexOut, uint8_t* nOut, size_t* nLen, uint8_t* eOut, size_t* eLen);
bool generateMlDsaKeyPair(int algId, uint8_t* seedOut, uint8_t* pubKeyOut);
bool mldsa_sign(int algId, uint8_t* sigOut, size_t* sigLen, const uint8_t* hash, size_t hashLen, const uint8_t* privKey);
bool generateAlgSignature(int algId, const String &privateKeyHex, const uint8_t *hash, size_t hashLen, uint8_t **sigOut, size_t *sigLen);

String generateTOTP(const String& base32Secret, uint32_t unixTime);

enum { FIDO_KEY_SRC_LEGACY_MAC = 0, FIDO_KEY_SRC_NVS_SECRET = 1, FIDO_KEY_SRC_EFUSE_HMAC = 2 };
void getFidoHardwareKey(byte *outKey256);
bool getFidoKeyForSource(int source, byte *outKey256);
bool deriveCredentialPublicKey(int algId, const String &privateKeyHex, uint8_t *out, size_t &outLen);
int currentFidoKeySource();
bool fidoEfuseKeyAvailable();
void getFidoSecurityStatus(bool &flashEncryption, bool &secureBoot, bool &efuseHmacKey);

void init_aes_nonce_subsystem();
void generate_aes_gcm_nonce(byte *nonce_out);


#endif
