#include "FIDO2Manager.h"
#include "Globals.h"
#include "DisplayManager.h"
#include "FingerprintManager.h"
#include "CryptoManager.h"
#include "StorageManager.h"
#include <vector>
#include "esp_heap_caps.h"
#include "CtapValidate.h"
#include "PinTokens.h"
#include "TouchControl.h"
#include "FidoTransport.h"
#include "BleFido.h"
#include "NfcFido.h"
#include "CtapBle.h"
#include "CryptoWorker.h"
#include "CtapTunnelPort.h"
#include "ManagementLink.h"
#include <algorithm>
#include "esp_mac.h"

#ifdef FIDO_DEBUG_CDC
static void fidoLogf(const char* tag, const char* fmt, ...) {
    char msg[192];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);
    Serial.printf("[DBG][%10lu][%s] %s\n", (unsigned long)millis(), tag, msg);
}
#else
static void fidoLogf(const char* tag, const char* fmt, ...) {
    (void)tag;
    (void)fmt;
}
#endif

static std::vector<String> nextAssertionCreds;
static size_t nextAssertionIdx = 0;
static uint8_t nextAssertionClientHash[32] = {0};
static String nextAssertionRpId = "";
static bool nextAssertionOptionUV = false;
static uint32_t nextAssertionChannel = 0;
static unsigned long nextAssertionStartedMs = 0;
static const unsigned long NEXT_ASSERTION_WINDOW_MS = 30000UL;
static bool uvPresencePending = false;
static uint32_t uvPresenceChannel = 0;
static unsigned long uvPresenceGrantedAt = 0;
static const unsigned long UV_PRESENCE_WINDOW_MS = 10000UL;

static bool consumeUvPresence(uint32_t channel, PinTokenKind kind) {
    if (!uvPresencePending || kind != PIN_TOKEN_SCOPED || channel != uvPresenceChannel) return false;
    uvPresencePending = false;
    return millis() - uvPresenceGrantedAt < UV_PRESENCE_WINDOW_MS;
}

static FidoTransportId currentTransport = FIDO_TRANSPORT_USB;
static bool interruptedByConflict = false;
static uint32_t bleRequestGeneration = 0;
static uint32_t nfcRequestGeneration = 0;

static bool proximityPresence(uint32_t channel) {
    return channel == FIDO_NFC_CHANNEL || (channel == FIDO_TUNNEL_CHANNEL && linkOwner() == LINK_NFC);
}

static String operationLabel(const char *operation) {
    bool wireless = currentTransport == FIDO_TRANSPORT_BLE ||
                    (currentTransport == FIDO_TRANSPORT_TUNNEL && linkOwner() == LINK_BLE);
    if (currentTransport == FIDO_TRANSPORT_TUNNEL && linkOwner() == LINK_NFC) return String("NFC ") + operation;
    if (currentTransport == FIDO_TRANSPORT_NFC) return String("NFC ") + operation;
    return wireless ? String("BLE ") + operation : String(operation);
}

class FidoTouchGuard {
public:
    explicit FidoTouchGuard(bool needed = true) {
        if (!needed) return;
        if (fidoTransportConflicted(currentTransport)) {
            refused = true;
            showDisplayMessage(2, "CONFLICT", "CANCELLED", 0);
            return;
        }
        held = touchBeginFido();
        refused = !held;
        if (refused) showDisplayMessage(2, "CONFLICT", "CANCELLED", 0);
    }
    ~FidoTouchGuard() {
        if (held) touchEndFido();
    }
    bool isRefused() const { return refused; }

private:
    bool held = false;
    bool refused = false;
};

static const uint8_t CTAP2_ERR_TOUCH_CONFLICT = 0x27;
static const uint32_t LARGE_BLOB_WINDOW_MS = 30000UL;

struct HidErrorReport {
    uint32_t channel;
    uint8_t code;
};
static QueueHandle_t hidErrorQueue = nullptr;
static SemaphoreHandle_t hidSendMutex = nullptr;

struct HidSendLock {
    HidSendLock() { if (hidSendMutex) xSemaphoreTake(hidSendMutex, portMAX_DELAY); }
    ~HidSendLock() { if (hidSendMutex) xSemaphoreGive(hidSendMutex); }
};

static void queueHidError(uint32_t channel, uint8_t code) {
    if (!hidErrorQueue) return;
    HidErrorReport report = {channel, code};
    xQueueSend(hidErrorQueue, &report, 0);
}

static void hidErrorTask(void *arg) {
    (void)arg;
    HidErrorReport report;
    for (;;) {
        if (xQueueReceive(hidErrorQueue, &report, portMAX_DELAY) == pdTRUE) {
            FidoHID.sendCtapResponse(report.channel, CTAPHID_ERROR, &report.code, 1);
        }
    }
}

#ifdef FIDO_TEST_AUTO_UP
static volatile uint8_t testPresenceMode = 0;
#endif
static bool nextAssertionFullUser = false;
static bool nextAssertionExtReq = false;
static uint8_t nextAssertionShared[32] = {0};
static uint8_t nextAssertionSalts[64] = {0};
static size_t nextAssertionSaltsLen = 0;
static bool nextAssertionLargeBlobReq = false;
static bool nextAssertionCredBlobReq = false;

static uint8_t* largeBlobWriteBuffer = nullptr;
static size_t largeBlobWriteBufferCapacity = 0;
static size_t largeBlobExpectedTotalLen = 0;
static size_t largeBlobReceivedLen = 0;
static const size_t MAX_LARGE_BLOB_ARRAY = 4096;
static const size_t MAX_CRED_BLOB_LEN = 32;
static std::vector<String> enumRpList;
static size_t enumRpIdx = 0;
static bool enumRpActive = false;
static bool enumCredActive = false;
static uint32_t enumChannel = 0;
static unsigned long enumStartedMs = 0;
static const unsigned long ENUMERATION_WINDOW_MS = 30000UL;
static uint32_t largeBlobChannel = 0;
static unsigned long largeBlobLastMs = 0;

static bool enumerationUsable(bool activeFlag, uint32_t channel) {
    return activeFlag && channel == enumChannel && millis() - enumStartedMs <= ENUMERATION_WINDOW_MS;
}
static std::vector<String> enumCredList;
static size_t enumCredIdx = 0;
static uint8_t sessionPrivateKey[32];
static bool sessionKeyValid = false;
static uint8_t sessionSharedSecret[32];

bool isAttestationProvisioned();
bool loadAttestationCertChain(uint8_t* buf, size_t bufCap, size_t* outLen);
bool saveAttestationCertChain(const uint8_t* buf, size_t len);
bool loadAttestationPrivateKey(uint8_t privKeyOut[32]);
bool saveAttestationPrivateKey(const uint8_t privKey[32]);
String findCredentialIdByRpAndUser(const String &rpId, const String &userIdHex);
bool deletePasskeyRecord(const String &credentialIdHex);
static bool nfcAlgorithmFits(int algId) {
    return algId == -7 || algId == -8;
}

bool verifyFidoPinHashInternal(const uint8_t pinHash16[16]);
bool fidoEcdhSharedSecret(const uint8_t devicePriv32[32], const uint8_t peerXY64[64], uint8_t sharedOut32[32]);
bool aesCbcZeroIvEncrypt(const uint8_t key32[32], const uint8_t *in, size_t len, uint8_t *out);
bool aesCbcZeroIvDecrypt(const uint8_t key32[32], const uint8_t *in, size_t len, uint8_t *out);
void hmacSha256Raw(const uint8_t key32[32], const uint8_t *data, size_t len, uint8_t out32[32]);
std::vector<uint8_t> getAllBioTemplateIds();
int getBioTemplateCount();
bool saveBioTemplateName(uint8_t templateId, const String &friendlyName);
String getBioTemplateName(uint8_t templateId);
bool deleteBioTemplateRecord(uint8_t templateId);

static unsigned long fidoPowerUpMillis = 0;

static bool fingerprintRequiredButMissing() {
#if AUTH_BUTTON_ONLY || defined(FIDO_TEST_AUTO_UP)
    return false;
#else
    return getEnrolledFingerprintCount() <= 0;
#endif
}

static PinTokens pinTokens(hmacSha256Raw);
static const uint64_t MAX_CONFIGURABLE_MIN_PIN_LENGTH = 16;

static void sha256Bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), data, len, out);
}

static PinTokenKind verifyTokenParam(const uint8_t *msg, size_t msgLen, const uint8_t *param, size_t paramLen,
                                     uint8_t requiredPerm, const uint8_t *rpIdHash = nullptr, bool requireUnboundRp = false,
                                     bool *tagRecognised = nullptr) {
    return pinTokens.verify(msg, msgLen, param, paramLen, requiredPerm, rpIdHash, requireUnboundRp, millis(), tagRecognised);
}

static void clearNextAssertion();
static void forgetChannelState(uint32_t channel);

static uint8_t consecutivePinFailures = 0;

static uint8_t registerFidoPinFailure(bool alreadyCounted = true) {
    if (!alreadyCounted) incrementFailedFidoPinAttempts();
    sessionKeyValid = false;
    pinTokens.invalidateAll();
    if (consecutivePinFailures < 255) consecutivePinFailures++;
    if (getFailedFidoPinAttempts() >= 8) return 0x32;
    if (consecutivePinFailures >= 3) return 0x34;
    return 0x31;
}

static uint8_t attestationChainCache[2048];
static size_t attestationChainCacheLen = 0;
static uint8_t attestationPrivKeyCache[32];
static bool attestationReady = false;
static bool attestationProvisioned = false;

void initFidoAttestation() {
    if (attestationReady) return;

    if (loadAttestationCertChain(attestationChainCache, sizeof(attestationChainCache), &attestationChainCacheLen) &&
        loadAttestationPrivateKey(attestationPrivKeyCache)) {
        attestationProvisioned = true;
    } else {
        attestationProvisioned = false;
        attestationChainCacheLen = 0;
        memset(attestationPrivKeyCache, 0, sizeof(attestationPrivKeyCache));
        Serial.println("[SYS:WARN] Device has no provisioned FIDO2 batch attestation identity.");
    }

    attestationReady = true;
}

void reloadFidoAttestation() {
    attestationReady = false;
    initFidoAttestation();
}

bool isBatchAttestationAvailable() {
    return attestationProvisioned;
}

static bool getLeafAttestationCert(const uint8_t** certOut, size_t* certLenOut) {
    if (attestationChainCacheLen < 3) return false;
    size_t certLen = ((size_t)attestationChainCache[1] << 8) | attestationChainCache[2];
    if (3 + certLen > attestationChainCacheLen) return false;
    *certOut = &attestationChainCache[3];
    *certLenOut = certLen;
    return true;
}

static const uint8_t POLKEY_AAGUID[16] = {0x2B, 0xDF, 0xC8, 0x68, 0x93, 0x11, 0x6A, 0x28, 0xEC, 0x2A, 0x83, 0xDB, 0xB1, 0xD4, 0x2A, 0xD7};

static bool constantTimeEquals(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t result = 0;
    for (size_t i = 0; i < len; i++) {
        result |= a[i] ^ b[i];
    }
    return result == 0;
}

static bool constantTimeStringEquals(const String& a, const String& b) {
    if (a.length() != b.length()) return false;
    return constantTimeEquals((const uint8_t*)a.c_str(), (const uint8_t*)b.c_str(), a.length());
}

static bool rpFieldMatchesPlainRpId(const String& storedRpField, const String& plainRpId) {
    if (constantTimeStringEquals(storedRpField, plainRpId)) return true;
    return constantTimeStringEquals(storedRpField, hashSHA256(plainRpId));
}

static bool rpFieldMatchesHash(const String& storedRpField, const String& hashHex) {
    if (constantTimeStringEquals(storedRpField, hashHex)) return true;
    return constantTimeStringEquals(hashSHA256(storedRpField), hashHex);
}

uint32_t loadPersistedSignCount() {
    uint32_t count = 0;
    EEPROM.begin(512);
    EEPROM.get(SIGN_COUNT_ADDR, count);

    if (count == 0xFFFFFFFF) return 0;
    return count;
}

void savePersistedSignCount(uint32_t count) {
    EEPROM.put(SIGN_COUNT_ADDR, count);
    EEPROM.commit();
}

static uint32_t advanceSignCount(const String &credentialIdHex) {
    uint32_t highWater = loadPersistedSignCount();
    uint32_t count = nextCredentialSignCount(credentialIdHex, highWater);
    if (count > highWater) savePersistedSignCount(count);
    return count;
}

static const int MAX_FAILED_UV_ATTEMPTS = 8;

bool fidoDetectPresence() {
#ifdef FIDO_TEST_AUTO_UP
    if (testPresenceMode == 1) return false;
    if (testPresenceMode == 2) testPresenceMode = 1;
    return true;
#endif
#if AUTH_BUTTON_ONLY
    if (digitalRead(AUTH_BUTTON_PIN) != LOW) return false;
    while (digitalRead(AUTH_BUTTON_PIN) == LOW) { vTaskDelay(10 / portTICK_PERIOD_MS); }
    return true;
#else
    fingerprintPowerOn();
    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    uint8_t presenceImage = finger.getImage();
    xSemaphoreGive(fingerprintMutex);
    if (presenceImage != FINGERPRINT_OK) return false;
    fingerprintIndicate(true);
    return true;
#endif
}

bool fidoVerifyFingerprint(bool allowUnenrolled, bool presenceWhenBlocked) {
#ifdef FIDO_TEST_AUTO_UP
    if (testPresenceMode == 1) return false;
    if (testPresenceMode == 2) testPresenceMode = 1;
    return true;
#endif
#if !AUTH_BUTTON_ONLY
    if (getFailedUvAttempts() >= MAX_FAILED_UV_ATTEMPTS) {
        if (presenceWhenBlocked) return fidoDetectPresence();
        fidoLogf("UV", "BLOCKED: failedUvAttempts=%d >= %d", getFailedUvAttempts(), MAX_FAILED_UV_ATTEMPTS);
        showDisplayMessage(1, "UV BLOCKED", "", 2000);
        return false;
    }
#endif

#if AUTH_BUTTON_ONLY
    if (digitalRead(AUTH_BUTTON_PIN) == LOW) {
        while(digitalRead(AUTH_BUTTON_PIN) == LOW) { vTaskDelay(10 / portTICK_PERIOD_MS); }
        fidoLogf("UV", "simulator button press -> OK");
        resetFailedUvAttempts();
        return true;
    }
    return false;
#else
    fingerprintPowerOn();
    int enrolledCount = getEnrolledFingerprintCount();
    if (enrolledCount <= 0 && !allowUnenrolled) {
        fidoLogf("UV", "refused: no fingerprint enrolled (count=%d)", enrolledCount);
        return false;
    }
    bool bootstrapMode = (enrolledCount == 0);

    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    uint8_t img = finger.getImage();
    for (uint8_t retry = 0; retry < 3 && img != FINGERPRINT_OK && img != FINGERPRINT_NOFINGER; retry++) {
        vTaskDelay(50 / portTICK_PERIOD_MS);
        img = finger.getImage();
    }
    if (img == FINGERPRINT_NOFINGER) {
        xSemaphoreGive(fingerprintMutex);
        fidoLogf("UV", "getImage() -> NOFINGER (no touch yet)");
        return false;
    }
    if (img != FINGERPRINT_OK) {
        xSemaphoreGive(fingerprintMutex);
        fidoLogf("UV", "getImage() -> error code %d", img);
        return false;
    }

    if (bootstrapMode) {
        xSemaphoreGive(fingerprintMutex);
        fidoLogf("UV", "bootstrapMode (0 enrollments): touch accepted as presence, no match performed");
        resetFailedUvAttempts();
        fingerprintIndicate(true);
        return true;
    }

    if (finger.image2Tz() != FINGERPRINT_OK) {
        xSemaphoreGive(fingerprintMutex);
        fidoLogf("UV", "image2Tz() FAILED -> incrementFailedUvAttempts (now %d)", getFailedUvAttempts() + 1);
        incrementFailedUvAttempts();
        fingerprintIndicate(false);
        return false;
    }
    uint8_t searchResult = finger.fingerSearch();
    if (searchResult != FINGERPRINT_OK) {
        xSemaphoreGive(fingerprintMutex);
        fidoLogf("UV", "fingerSearch() FAILED (code %d) -> incrementFailedUvAttempts (now %d)", searchResult, getFailedUvAttempts() + 1);
        incrementFailedUvAttempts();
        fingerprintIndicate(false);
        return false;
    }

    fidoLogf("UV", "match OK: confidence=%u lastConfidenceScore=%u", finger.confidence, lastConfidenceScore);
    lastConfidenceScore = finger.confidence;
    bool result = finger.confidence > 50;
    xSemaphoreGive(fingerprintMutex);

    fidoLogf("UV", "result=%s (confidence=%u threshold=50)", result ? "PASS" : "FAIL", finger.confidence);

    if (result) {
        resetFailedUvAttempts();
    } else {
        incrementFailedUvAttempts();
    }
    fingerprintIndicate(result);
    return result;
#endif
}

const uint8_t fido_report_descriptor[34] = {
    0x06, 0xD0, 0xF1,
    0x09, 0x01,
    0xA1, 0x01,
    0x09, 0x20,
    0x15, 0x00,
    0x26, 0xFF, 0x00,
    0x75, 0x08,
    0x95, 0x40,
    0x81, 0x02,
    0x09, 0x21,
    0x15, 0x00,
    0x26, 0xFF, 0x00,
    0x75, 0x08,
    0x95, 0x40,
    0x91, 0x02,
    0xC0
};

FIDO2HIDDevice::FIDO2HIDDevice() {
    hid.addDevice(this, sizeof(fido_report_descriptor));
}

void FIDO2HIDDevice::begin() {
    fidoLogf("SYS", "FIDO2HIDDevice::begin()");
    initFidoAttestation();
    fidoLogf("SYS", "attestationProvisioned=%d chainLen=%u", (int)isBatchAttestationAvailable(), (unsigned)attestationChainCacheLen);
    if (!hidSendMutex) hidSendMutex = xSemaphoreCreateMutex();
    if (!hidErrorQueue) {
        hidErrorQueue = xQueueCreate(8, sizeof(HidErrorReport));
        xTaskCreatePinnedToCore(hidErrorTask, "HidError", 4096, nullptr, 3, nullptr, 0);
    }
    hid.begin();
}

uint16_t FIDO2HIDDevice::_onGetDescriptor(uint8_t* dst) {
    memcpy(dst, fido_report_descriptor, sizeof(fido_report_descriptor));
    return sizeof(fido_report_descriptor);
}

void FIDO2HIDDevice::sendCtapResponse(uint32_t channel, uint8_t cmd, const uint8_t* data, uint16_t len) {
    static const uint8_t conflictStatus = CTAP2_ERR_TOUCH_CONFLICT;
    if (interruptedByConflict && cmd == CTAPHID_CBOR && len == 1 && data != nullptr && data[0] == 0x2D) {
        data = &conflictStatus;
    }
    if (channel == FIDO_TUNNEL_CHANNEL) {
        if (cmd == CTAPHID_KEEPALIVE) {
            ctapTunnelKeepalive(len > 0 ? data[0] : FIDO_BLE_STATUS_PROCESSING);
        } else if (cmd == CTAPHID_CBOR) {
            ctapTunnelRespond(data, len);
        }
        return;
    }
    if (channel == FIDO_NFC_CHANNEL) {
        if (cmd == CTAPHID_KEEPALIVE) {
            nfcSetKeepaliveStatus(len > 0 ? data[0] : FIDO_BLE_STATUS_PROCESSING);
        } else if (cmd == CTAPHID_CBOR || cmd == CTAPHID_MSG || cmd == CTAPHID_ERROR) {
            nfcSendResponse(nfcRequestGeneration, data, len);
        }
        return;
    }
    if (channel == FIDO_BLE_CHANNEL) {
        if (cmd == CTAPHID_KEEPALIVE) {
            bleSetKeepaliveStatus(len > 0 ? data[0] : FIDO_BLE_STATUS_PROCESSING);
        } else if (cmd == CTAPHID_CBOR || cmd == CTAPHID_MSG) {
            bleSendResponse(bleRequestGeneration, FIDO_BLE_CMD_MSG, data, len);
        } else if (cmd == CTAPHID_PING) {
            bleSendResponse(bleRequestGeneration, FIDO_BLE_CMD_PING, data, len);
        } else if (cmd == CTAPHID_ERROR) {
            bleSendResponse(bleRequestGeneration, FIDO_BLE_CMD_ERROR, data, len);
        }
        return;
    }
    HidSendLock sendLock;
    if (cmd == CTAPHID_CBOR && data != nullptr && len > 0) {
        fidoLogf("TX", "cbor status=0x%02X len=%u", data[0], (unsigned)len);
    }
    uint8_t packet[64] = {0};
    uint16_t offset = 0;

    packet[0] = (channel >> 24) & 0xFF;
    packet[1] = (channel >> 16) & 0xFF;
    packet[2] = (channel >> 8) & 0xFF;
    packet[3] = channel & 0xFF;
    packet[4] = cmd;
    packet[5] = (len >> 8) & 0xFF;
    packet[6] = len & 0xFF;

    uint16_t chunkLen = (len > 57) ? 57 : len;
    if (chunkLen > 0 && data != nullptr) {
        memcpy(&packet[7], data, chunkLen);
    }

    unsigned long sendDeadline = millis() + 500;
    while (!hid.SendReport(0, packet, 64)) {
        if (millis() > sendDeadline) {
            return;
        }
        vTaskDelay(2 / portTICK_PERIOD_MS);
    }
    offset += chunkLen;

    uint8_t seq = 0;
    while (offset < len) {
        memset(packet, 0, 64);
        packet[0] = (channel >> 24) & 0xFF;
        packet[1] = (channel >> 16) & 0xFF;
        packet[2] = (channel >> 8) & 0xFF;
        packet[3] = channel & 0xFF;

        packet[4] = seq & 0x7F;

        chunkLen = (len - offset > 59) ? 59 : (len - offset);
        if (chunkLen > 0 && data != nullptr) {
            memcpy(&packet[5], data + offset, chunkLen);
        }

        sendDeadline = millis() + 500;
        while (!hid.SendReport(0, packet, 64)) {
            if (millis() > sendDeadline) {
                return;
            }
            vTaskDelay(2 / portTICK_PERIOD_MS);
        }

        offset += chunkLen;
        seq++;

        vTaskDelay(5 / portTICK_PERIOD_MS);
    }
}

void FIDO2HIDDevice::processU2fCommand(uint32_t channel, uint8_t* data, uint16_t len) {
    if (len < 4) {
        fidoLogf("U2F", "REJECT: len=%u < 4", len);
        uint8_t err[] = {0x67, 0x00};
        sendCtapResponse(channel, CTAPHID_MSG, err, 2);
        return;
    }

    if (data[0] != 0x00) {
        uint8_t err[] = {0x6E, 0x00};
        sendCtapResponse(channel, CTAPHID_MSG, err, 2);
        return;
    }

    clearNextAssertion();
    if (isStorageTampered() && data[1] != 0x03) {
        showDisplayMessage(2, "STORAGE TAMPERED", "RESET REQUIRED", 0);
        uint8_t err[] = {0x6F, 0x00};
        sendCtapResponse(channel, CTAPHID_MSG, err, 2);
        return;
    }

    uint8_t ins = data[1];
    uint8_t p1 = data[2];
    fidoLogf("U2F", "IN ch=0x%08X ins=0x%02X p1=0x%02X len=%u", channel, ins, p1, len);

    if (ins == 0x03) {
        fidoLogf("U2F", "VERSION -> U2F_V2");
        uint8_t resp[] = {'U', '2', 'F', '_', 'V', '2', 0x90, 0x00};
        sendCtapResponse(channel, CTAPHID_MSG, resp, 8);
        return;
    }

    if (len < 7) {
        fidoLogf("U2F", "REJECT: len=%u < 7 (no APDU header)", len);
        uint8_t err[] = {0x67, 0x00};
        sendCtapResponse(channel, CTAPHID_MSG, err, 2);
        return;
    }

    uint16_t reqLen = (data[5] << 8) | data[6];
    if (!u2fRequestFits(data, len)) {
        fidoLogf("U2F", "REJECT: Lc=%u exceeds framed length %u", reqLen, len);
        uint8_t err[] = {0x67, 0x00};
        sendCtapResponse(channel, CTAPHID_MSG, err, 2);
        return;
    }
    uint8_t* payload = &data[7];
    fidoLogf("U2F", "reqLen(Lc)=%u framedLen=%u", reqLen, len);

    if (ins == 0x01) {
        fidoLogf("REG", "U2F_REGISTER begin, reqLen=%u (need 64)", reqLen);

        if (reqLen != 64) {
            fidoLogf("REG", "REJECT 0x6700: reqLen(%u) != 64", reqLen);
            uint8_t err[] = {0x67, 0x00};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        FidoTouchGuard touchGuard(channel != FIDO_NFC_CHANNEL);
        if (touchGuard.isRefused()) {
            uint8_t err[] = {0x69, 0x85};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }
        showDisplayMessage(2, operationLabel("U2F REGISTER"), toHex(payload + 32, 6), 0);
        setFingerprintLed(true);
        bool uvOk = channel == FIDO_NFC_CHANNEL || fidoVerifyFingerprint();
        setFingerprintLed(false);
        fidoLogf("REG", "fidoVerifyFingerprint() -> %s", uvOk ? "OK" : "FAIL");
        if (!uvOk) {
            fidoLogf("REG", "REJECT 0x6985 SW_CONDITIONS_NOT_SATISFIED (waiting for touch / UV failed)");
            uint8_t err[] = {0x69, 0x85};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        showDisplayMessage(1, "WAITING", "", 0);

        uint8_t privKey[32];
        uint8_t pubKey[65];
        if (!generateKeypairP256(privKey, pubKey)) {
            fidoLogf("REG", "REJECT 0x6F00: generateKeypairP256() failed");
            uint8_t err[] = {0x6F, 0x00};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }
        fidoLogf("REG", "keypair generated OK (pub[0]=0x%02X)", pubKey[0]);

        if (!isBatchAttestationAvailable()) {
            fidoLogf("REG", "REJECT 0x6F00: no batch attestation identity provisioned");
            memset(privKey, 0, sizeof(privKey));
            uint8_t err[] = {0x6F, 0x00};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        uint8_t kh[16];
        esp_fill_random(kh, 16);
        String khHex = toHex(kh, 16);
        String appIdHex = toHex(payload + 32, 32);
        String privHex = toHex(privKey, 32);
        fidoLogf("REG", "keyHandle=%s appIdHash=%s", khHex.c_str(), appIdHex.c_str());

        bool saved = savePasskeyRecord(khHex, appIdHex, "", "", privHex, -7);
        fidoLogf("REG", "savePasskeyRecord() -> %s", saved ? "OK" : "FAIL");
        if (!saved) {
            fidoLogf("REG", "REJECT 0x6F00: savePasskeyRecord() failed, refusing to attest an unpersisted credential");
            memset(privKey, 0, sizeof(privKey));
            secureWipe(privHex);
            uint8_t err[] = {0x6F, 0x00};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        uint8_t sigData[150];
        sigData[0] = 0x00;
        memcpy(sigData + 1, payload + 32, 32);
        memcpy(sigData + 33, payload, 32);
        memcpy(sigData + 65, kh, 16);
        memcpy(sigData + 81, pubKey, 65);

        const uint8_t* leafCert = nullptr;
        size_t leafCertLen = 0;
        bool useBasicAttestation = isBatchAttestationAvailable() && getLeafAttestationCert(&leafCert, &leafCertLen);
        fidoLogf("REG", "useBasicAttestation=%d leafCertLen=%u", (int)useBasicAttestation, (unsigned)leafCertLen);

        String signingKeyHex = useBasicAttestation ? toHex(attestationPrivKeyCache, 32) : privHex;

        uint8_t* sig = nullptr;
        size_t sigLen = 0;
        bool signOk = generateAlgSignature(-7, signingKeyHex, sigData, 146, &sig, &sigLen);
        fidoLogf("REG", "generateAlgSignature() -> %s sigLen=%u", signOk ? "OK" : "FAIL", (unsigned)sigLen);

        memset(privKey, 0, sizeof(privKey));
        secureWipe(privHex);

        if (!signOk) {
            fidoLogf("REG", "REJECT 0x6F00: signing failed");
            uint8_t err[] = {0x6F, 0x00};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        size_t respLen = 1 + 65 + 1 + 16 + leafCertLen + sigLen + 2;
        uint8_t* resp = (uint8_t*)malloc(respLen);
        if (!resp) {
            fidoLogf("REG", "REJECT 0x6F00: malloc(%u) failed for response", (unsigned)respLen);
            uint8_t err[] = {0x6F, 0x00};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            free(sig);
            return;
        }

        size_t off = 0;
        resp[off++] = 0x05;
        memcpy(&resp[off], pubKey, 65); off += 65;
        resp[off++] = 16;
        memcpy(&resp[off], kh, 16); off += 16;
        memcpy(&resp[off], leafCert, leafCertLen); off += leafCertLen;
        memcpy(&resp[off], sig, sigLen); off += sigLen;
        resp[off++] = 0x90;
        resp[off++] = 0x00;

        fidoLogf("REG", "SUCCESS 0x9000, respLen=%u", (unsigned)off);
        sendCtapResponse(channel, CTAPHID_MSG, resp, off);
        free(sig);
        free(resp);
    }
    else if (ins == 0x02) {
        if (reqLen < 65) {
            uint8_t err[] = {0x67, 0x00};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        uint8_t khLen = payload[64];
        if (!u2fKeyHandleFits(reqLen, khLen)) {
            uint8_t err[] = {0x6A, 0x80};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }
        String khHex = toHex(payload + 65, khLen);
        String appIdHex = toHex(payload + 32, 32);

        String storedAppId, dummyUser, dummyName, privHex;
        int alg;

        bool handleOk = false;
        {
            String statelessUid, statelessName, statelessPriv;
            int statelessAlg = 0;
            int statelessLevel = 1;
            if (unwrapStatelessCredentialByHash(payload + 65, khLen, payload + 32, statelessUid, statelessName, statelessPriv, statelessAlg, &statelessLevel)) {
                privHex = statelessPriv;
                handleOk = statelessAlg == -7 && statelessLevel != 3;
            } else {
                String largeBlobKey;
                int credProtect = 1;
                handleOk = getPasskeyRecord(khHex, storedAppId, dummyUser, dummyName, privHex, alg, credProtect, largeBlobKey) &&
                           rpFieldMatchesHash(storedAppId, appIdHex) && alg == -7 && credProtect != 3;
            }
        }

        if (!handleOk) {
            uint8_t err[] = {0x6A, 0x80};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        if (p1 == 0x07) {
            uint8_t err[] = {0x69, 0x85};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        FidoTouchGuard touchGuard(channel != FIDO_NFC_CHANNEL);
        if (touchGuard.isRefused()) {
            uint8_t err[] = {0x69, 0x85};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }
        showDisplayMessage(2, operationLabel("U2F SIGN IN"), toHex(payload + 32, 6), 0);
        if (channel != FIDO_NFC_CHANNEL && !fidoVerifyFingerprint()) {
            uint8_t err[] = {0x69, 0x85};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        showDisplayMessage(1, "WAITING", "", 0);

        uint32_t ctr = advanceSignCount(khHex);

        uint8_t sigData[69];
        memcpy(sigData, payload + 32, 32);
        sigData[32] = 0x01;
        sigData[33] = (ctr >> 24) & 0xFF;
        sigData[34] = (ctr >> 16) & 0xFF;
        sigData[35] = (ctr >> 8) & 0xFF;
        sigData[36] = ctr & 0xFF;
        memcpy(sigData + 37, payload, 32);

        uint8_t* sig = nullptr;
        size_t sigLen = 0;
        if (!generateAlgSignature(-7, privHex, sigData, 69, &sig, &sigLen)) {
            uint8_t err[] = {0x6F, 0x00};
            sendCtapResponse(channel, CTAPHID_MSG, err, 2);
            return;
        }

        uint8_t resp[128];
        resp[0] = 0x01;
        resp[1] = (ctr >> 24) & 0xFF;
        resp[2] = (ctr >> 16) & 0xFF;
        resp[3] = (ctr >> 8) & 0xFF;
        resp[4] = ctr & 0xFF;
        memcpy(&resp[5], sig, sigLen);
        resp[5 + sigLen] = 0x90;
        resp[6 + sigLen] = 0x00;

        sendCtapResponse(channel, CTAPHID_MSG, resp, 7 + sigLen);
        free(sig);
    }
    else {
        uint8_t err[] = {0x6D, 0x00};
        sendCtapResponse(channel, CTAPHID_MSG, err, 2);
    }
}

static const uint8_t MAX_TRACKED_CHANNELS = 16;
static const uint8_t MAX_NEW_CHANNELS_PER_SECOND = 32;
static uint32_t allocatedChannels[MAX_TRACKED_CHANNELS] = {0};
static uint32_t channelUse[MAX_TRACKED_CHANNELS] = {0};
static uint32_t channelUseClock = 0;
static unsigned long channelWindowStartMs = 0;
static uint8_t channelsInWindow = 0;

static bool isChannelAllocated(uint32_t ch) {
    if (ch == 0) return false;
    for (uint8_t i = 0; i < MAX_TRACKED_CHANNELS; i++) {
        if (allocatedChannels[i] == ch) {
            channelUse[i] = ++channelUseClock;
            return true;
        }
    }
    return false;
}

static void rememberChannel(uint32_t ch, uint32_t busyChannel) {
    if (isChannelAllocated(ch)) return;
    uint8_t victim = MAX_TRACKED_CHANNELS;
    for (uint8_t i = 0; i < MAX_TRACKED_CHANNELS; i++) {
        if (allocatedChannels[i] != 0 && allocatedChannels[i] == busyChannel) continue;
        if (victim == MAX_TRACKED_CHANNELS || channelUse[i] < channelUse[victim]) victim = i;
    }
    allocatedChannels[victim] = ch;
    channelUse[victim] = ++channelUseClock;
}

static bool newChannelAllowed() {
    if (millis() - channelWindowStartMs >= 1000) {
        channelWindowStartMs = millis();
        channelsInWindow = 0;
    }
    if (channelsInWindow >= MAX_NEW_CHANNELS_PER_SECOND) return false;
    channelsInWindow++;
    return true;
}

void FIDO2HIDDevice::processCtapCommand(uint32_t channel, uint8_t cmd, uint8_t* data, uint16_t len) {
    if (cmd != CTAPHID_INIT && !isChannelAllocated(channel)) {
        uint8_t err = 0x0B;
        sendCtapResponse(channel, CTAPHID_ERROR, &err, 1);
        return;
    }
    if (cmd == CTAPHID_INIT) {
        if (len < 8) {
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_ERROR, &err, 1);
            return;
        }

        uint8_t resp[17] = {0};
        memcpy(resp, data, 8);

        if ((channel == 0xFFFFFFFF || !isChannelAllocated(channel)) && !newChannelAllowed()) {
            uint8_t err = 0x06;
            sendCtapResponse(channel, CTAPHID_ERROR, &err, 1);
            return;
        }

        uint32_t newCid;
        if (channel == 0xFFFFFFFF) {
            newCid = esp_random();
            while (newCid == 0 || newCid == 0xFFFFFFFF || newCid == FIDO_BLE_CHANNEL || newCid == FIDO_TUNNEL_CHANNEL || newCid == FIDO_NFC_CHANNEL) newCid = esp_random();
        } else {
            newCid = channel;
            if (ctapExpectedLen > 0 && ctapCurrentChannel == channel) {
                ctapExpectedLen = 0;
                ctapReceivedLen = 0;
                ctapExpectedSeq = 0;
            }
        }
        activeChannelID = newCid;
        rememberChannel(newCid, ctapExpectedLen > 0 ? ctapCurrentChannel : 0);

        resp[8] = (newCid >> 24) & 0xFF;
        resp[9] = (newCid >> 16) & 0xFF;
        resp[10] = (newCid >> 8) & 0xFF;
        resp[11] = newCid & 0xFF;

        resp[12] = 0x02;
        resp[13] = 0x01;
        resp[14] = 0x01;
        resp[15] = 0x00;
        resp[16] = 0x05;

        sendCtapResponse(channel, CTAPHID_INIT, resp, 17);
    }
    else if (cmd == CTAPHID_PING) {
        sendCtapResponse(channel, CTAPHID_PING, data, len);
    }
    else if (cmd == CTAPHID_WINK && isChannelAllocated(channel)) {
        sendCtapResponse(channel, CTAPHID_WINK, nullptr, 0);
    }
    else if (cmd == CTAPHID_CANCEL && isChannelAllocated(channel)) {
        return;
    }
    else if (cmd == CTAPHID_MSG && isChannelAllocated(channel)) {
        processU2fCommand(channel, data, len);
    }
    else if (cmd == CTAPHID_CBOR && isChannelAllocated(channel)) {
        if (len == 0) {
            uint8_t err = 0x03;
            sendCtapResponse(channel, CTAPHID_ERROR, &err, 1);
            return;
        }
        processCborCommand(channel, data, len);
    }
    else {
        uint8_t err = 0x01;
        sendCtapResponse(channel, CTAPHID_ERROR, &err, 1);
    }
}

static bool parseCoseKeyPubXY(CborParser &parser, uint8_t xyOut[64]) {
    uint8_t mapType;
    uint64_t mapLen;
    if (!parser.readTypeAndValue(mapType, mapLen) || mapType != 5) return false;

    bool gotX = false, gotY = false;
    for (uint64_t i = 0; i < mapLen; i++) {
        uint8_t keyType;
        uint64_t keyVal;
        if (!parser.readTypeAndValue(keyType, keyVal)) return false;

        if (keyType == 1 && keyVal == 1) {
            uint8_t xBuf[32];
            size_t xLen = 0;
            if (parser.readByteString(xBuf, sizeof(xBuf), xLen) && xLen == 32) {
                memcpy(xyOut, xBuf, 32);
                gotX = true;
            } else {
                parser.skipValue();
            }
        } else if (keyType == 1 && keyVal == 2) {
            uint8_t yBuf[32];
            size_t yLen = 0;
            if (parser.readByteString(yBuf, sizeof(yBuf), yLen) && yLen == 32) {
                memcpy(xyOut + 32, yBuf, 32);
                gotY = true;
            } else {
                parser.skipValue();
            }
        } else {
            parser.skipValue();
        }
    }
    return gotX && gotY;
}

static uint8_t hmacSecretPrepare(bool kaPresent, const uint8_t *keyAgreement, size_t kaLen,
                                 bool saltEncPresent, const uint8_t *saltEnc, size_t saltEncLen,
                                 bool saltAuthPresent, const uint8_t *saltAuth, size_t saltAuthLen,
                                 uint64_t protocol, uint8_t shared[32], uint8_t salts[64], size_t &saltsLen) {
    saltsLen = 0;
    if (!kaPresent || !saltEncPresent || !saltAuthPresent) return 0x14;
    if (kaLen != 64) return 0x12;
    if (saltEncLen != 32 && saltEncLen != 64) return 0x03;
    if (saltAuthLen != 16) return 0x03;
    if (protocol != 1) return 0x33;
    if (!sessionKeyValid || !fidoEcdhSharedSecret(sessionPrivateKey, keyAgreement, shared)) return 0xE0;
    uint8_t expected[32];
    hmacSha256Raw(shared, saltEnc, saltEncLen, expected);
    uint8_t diff = 0;
    for (size_t i = 0; i < 16; i++) diff |= expected[i] ^ saltAuth[i];
    if (diff != 0) return 0xE0;
    if (!aesCbcZeroIvDecrypt(shared, saltEnc, saltEncLen, salts)) return 0xE0;
    saltsLen = saltEncLen;
    return 0;
}

static bool hmacSecretCompute(const uint8_t shared[32], const uint8_t *salts, size_t saltsLen,
                              const String &privateKeyHex, bool uvPerformed, uint8_t *encOut, size_t &outLen) {
    uint8_t keyHash[32];
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
    mbedtls_md_starts(&ctx);
    mbedtls_md_update(&ctx, (const unsigned char*)privateKeyHex.c_str(), privateKeyHex.length());
    mbedtls_md_finish(&ctx, keyHash);
    mbedtls_md_free(&ctx);

    uint8_t credRandom[32];
    const char *label = uvPerformed ? "CredRandomWithUV" : "CredRandomWithoutUV";
    hmacSha256Raw(keyHash, (const uint8_t*)label, strlen(label), credRandom);
    memset(keyHash, 0, sizeof(keyHash));

    uint8_t plain[64];
    for (size_t off = 0; off < saltsLen; off += 32) {
        hmacSha256Raw(credRandom, salts + off, 32, plain + off);
    }
    memset(credRandom, 0, sizeof(credRandom));
    bool ok = aesCbcZeroIvEncrypt(shared, plain, saltsLen, encOut);
    memset(plain, 0, sizeof(plain));
    outLen = ok ? saltsLen : 0;
    return ok;
}

static size_t buildAssertionExtensions(uint8_t *out, size_t cap, const uint8_t *hmacEnc, size_t hmacLen,
                                       const uint8_t *blob, size_t blobLen, bool hasBlob) {
    size_t count = (hmacLen > 0 ? 1 : 0) + (hasBlob ? 1 : 0);
    if (count == 0) return 0;
    CborEncoder enc(out, cap);
    enc.writeMapHeader(count);
    if (hasBlob) {
        enc.writeTextString("credBlob");
        enc.writeByteString(blob, blobLen);
    }
    if (hmacLen > 0) {
        enc.writeTextString("hmac-secret");
        enc.writeByteString(hmacEnc, hmacLen);
    }
    return enc.getOffset();
}

static void writeCosePublicKey(CborEncoder &enc, int algId, const uint8_t *pk, size_t pkLen) {
    if (algId == -7 && pkLen == 64) {
        enc.writeMapHeader(5);
        enc.writeUnsignedInt(1); enc.writeUnsignedInt(2);
        enc.writeUnsignedInt(3); enc.writeNegativeInt(-7);
        enc.writeNegativeInt(-1); enc.writeUnsignedInt(1);
        enc.writeNegativeInt(-2); enc.writeByteString(pk, 32);
        enc.writeNegativeInt(-3); enc.writeByteString(pk + 32, 32);
    } else {
        enc.writeMapHeader(4);
        enc.writeUnsignedInt(1); enc.writeUnsignedInt(1);
        enc.writeUnsignedInt(3); enc.writeNegativeInt(-8);
        enc.writeNegativeInt(-1); enc.writeUnsignedInt(6);
        enc.writeNegativeInt(-2); enc.writeByteString(pk, 32);
    }
}

static void forgetChannelState(uint32_t channel) {
    if (nextAssertionChannel == channel) clearNextAssertion();
    if (uvPresenceChannel == channel) uvPresencePending = false;
    if (enumChannel == channel) {
        enumRpActive = false;
        enumCredActive = false;
    }
    if (largeBlobChannel == channel && largeBlobWriteBuffer) {
        free(largeBlobWriteBuffer);
        largeBlobWriteBuffer = nullptr;
        largeBlobWriteBufferCapacity = 0;
        largeBlobExpectedTotalLen = 0;
        largeBlobReceivedLen = 0;
    }
}

static void clearNextAssertion() {
    nextAssertionCreds.clear();
    nextAssertionIdx = 0;
    nextAssertionRpId = "";
    memset(nextAssertionShared, 0, sizeof(nextAssertionShared));
    memset(nextAssertionSalts, 0, sizeof(nextAssertionSalts));
    nextAssertionSaltsLen = 0;
    nextAssertionExtReq = false;
    nextAssertionLargeBlobReq = false;
    nextAssertionCredBlobReq = false;
}

static uint8_t waitForUserTouch(FIDO2HIDDevice &device, uint32_t channel) {
    if (channel == FIDO_NFC_CHANNEL) return 0x00;
    FidoTouchGuard touchGuard;
    if (touchGuard.isRefused()) return CTAP2_ERR_TOUCH_CONFLICT;
    showDisplayMessage(2, operationLabel("SELECT KEY"), UI_PROMPT_TOUCH, 0);
    unsigned long start = millis();
    unsigned long lastKeepAlive = 0;
    while (millis() - start < 15000) {
        if (device.interrupted(channel)) {
            showDisplayMessage(1, "CANCELLED", "", 0);
            return 0x2D;
        }
        if (lastKeepAlive == 0 || millis() - lastKeepAlive > 500) {
            uint8_t status = 0x02;
            device.sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
            lastKeepAlive = millis();
        }
        if (fidoVerifyFingerprint(true, true)) return 0x00;
        delay(50);
    }
    showDisplayMessage(1, "TIMEOUT", "", 0);
    return 0x2F;
}

struct AsyncPinChange {
    const uint8_t *oldPinHash;
    const String *newPin;
    volatile bool done;
    PinChangeResult result;
};

static PinChangeResult changePinWithKeepAlive(FIDO2HIDDevice &device, uint32_t channel, const uint8_t oldPinHash[16], const String &newPin) {
    AsyncPinChange context = {oldPinHash, &newPin, false, PIN_CHANGE_FAILED};
    BaseType_t created = xTaskCreatePinnedToCore([](void *p) {
        AsyncPinChange *c = (AsyncPinChange *)p;
        c->result = changePinFromHash(c->oldPinHash, *(c->newPin));
        c->done = true;
        vTaskDelete(NULL);
    }, "PinChange", 16384, &context, 1, NULL, 1);
    if (created != pdPASS) return changePinFromHash(oldPinHash, newPin);

    unsigned long lastKeepAlive = 0;
    while (!context.done) {
        if (lastKeepAlive == 0 || millis() - lastKeepAlive > 100) {
            uint8_t status = 0x01;
            device.sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
            lastKeepAlive = millis();
        }
        vTaskDelay(10 / portTICK_PERIOD_MS);
    }
    return context.result;
}

void FIDO2HIDDevice::processCborCommand(uint32_t channel, uint8_t* data, uint16_t len) {
    if (len == 0) return;
    uint8_t ctap2Cmd = data[0];
    fidoLogf("RX", "ctap2 cmd=0x%02X len=%u", ctap2Cmd, (unsigned)len);
    if (channel == FIDO_NFC_CHANNEL && ctap2Cmd != 0x01 && ctap2Cmd != 0x02 && ctap2Cmd != 0x04 && ctap2Cmd != 0x06 &&
        ctap2Cmd != 0x08 && ctap2Cmd != 0x0B) {
        uint8_t err = CTAP2_ERR_NOT_ALLOWED;
        sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
        return;
    }
    if (ctap2Cmd != 0x0A && ctap2Cmd != 0x41) {
        enumRpActive = false;
        enumCredActive = false;
    }

    if (ctap2Cmd != 0x08) clearNextAssertion();

    if (isStorageTampered() && ctap2Cmd != 0x04 && ctap2Cmd != 0x07) {
        showDisplayMessage(2, "STORAGE TAMPERED", "RESET REQUIRED", 0);
        uint8_t err = CTAP2_ERR_NOT_ALLOWED;
        sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
        return;
    }

    uint8_t* responseBuffer = (uint8_t*)malloc(8192);
    if (!responseBuffer) {
        uint8_t err = 0x01;
        sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
        return;
    }
    responseBuffer[0] = 0x00;


    if (ctap2Cmd == 0x04) {
        responseBuffer[0] = 0x00;
        CborEncoder encoder(&responseBuffer[1], 8191);

        bool forcePinChange = getForcePinChange();
        if (channel == FIDO_NFC_CHANNEL) {
            encoder.writeMapHeader(forcePinChange ? 9 : 8);
            encoder.writeUnsignedInt(1);
            encoder.writeArrayHeader(2);
            encoder.writeTextString("FIDO_2_0");
            encoder.writeTextString("FIDO_2_1");
            encoder.writeUnsignedInt(2);
            encoder.writeArrayHeader(3);
            encoder.writeTextString("hmac-secret");
            encoder.writeTextString("credProtect");
            encoder.writeTextString("credBlob");
            encoder.writeUnsignedInt(3);
            encoder.writeByteString(POLKEY_AAGUID, 16);
            encoder.writeUnsignedInt(4);
            encoder.writeMapHeader(5);
            encoder.writeTextString("rk"); encoder.writeBoolean(true);
            encoder.writeTextString("up"); encoder.writeBoolean(true);
            encoder.writeTextString("uv"); encoder.writeBoolean(false);
            encoder.writeTextString("clientPin"); encoder.writeBoolean(isFidoPinSet());
            encoder.writeTextString("pinUvAuthToken"); encoder.writeBoolean(true);
            encoder.writeUnsignedInt(6);
            encoder.writeArrayHeader(1);
            encoder.writeUnsignedInt(1);
            encoder.writeUnsignedInt(8); encoder.writeUnsignedInt(MAX_CREDENTIAL_ID_LEN);
            encoder.writeUnsignedInt(9);
            encoder.writeArrayHeader(1);
            encoder.writeTextString("nfc");
            encoder.writeUnsignedInt(10);
            encoder.writeArrayHeader(1);
            encoder.writeMapHeader(2);
            encoder.writeTextString("alg"); encoder.writeNegativeInt(-7);
            encoder.writeTextString("type"); encoder.writeTextString("public-key");
            if (forcePinChange) {
                encoder.writeUnsignedInt(0x0C);
                encoder.writeBoolean(true);
            }
            encoder.writeUnsignedInt(0x0F);
            encoder.writeUnsignedInt(MAX_CRED_BLOB_LEN);
            sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
            free(responseBuffer);
            return;
        }
        encoder.writeMapHeader(forcePinChange ? 13 : 12);

        encoder.writeUnsignedInt(1);
        encoder.writeArrayHeader(3);
        encoder.writeTextString("FIDO_2_0");
        encoder.writeTextString("FIDO_2_1_PRE");
        encoder.writeTextString("FIDO_2_1");

        encoder.writeUnsignedInt(2);
        encoder.writeArrayHeader(4);
        encoder.writeTextString("hmac-secret");
        encoder.writeTextString("credProtect");
        encoder.writeTextString("largeBlobKey");
        encoder.writeTextString("credBlob");

        encoder.writeUnsignedInt(3);
        encoder.writeByteString(POLKEY_AAGUID, 16);

        encoder.writeUnsignedInt(4);
#if AUTH_BUTTON_ONLY
        encoder.writeMapHeader(7);
#else
        encoder.writeMapHeader(10);
#endif

        bool hasBioEnrollments = (!AUTH_BUTTON_ONLY && getEnrolledFingerprintCount() > 0) || getBioTemplateCount() > 0;

        encoder.writeTextString("rk"); encoder.writeBoolean(true);
        encoder.writeTextString("up"); encoder.writeBoolean(true);
#if !AUTH_BUTTON_ONLY
        encoder.writeTextString("uv"); encoder.writeBoolean(hasBioEnrollments);
#endif
        encoder.writeTextString("credMgmt"); encoder.writeBoolean(true);

#if !AUTH_BUTTON_ONLY
        encoder.writeTextString("bioEnroll"); encoder.writeBoolean(hasBioEnrollments);
#endif
        encoder.writeTextString("clientPin"); encoder.writeBoolean(isFidoPinSet());

        encoder.writeTextString("largeBlobs"); encoder.writeBoolean(true);

        encoder.writeTextString("pinUvAuthToken"); encoder.writeBoolean(true);

        encoder.writeTextString("credentialMgmtPreview"); encoder.writeBoolean(true);

#if !AUTH_BUTTON_ONLY
        encoder.writeTextString("userVerificationMgmtPreview"); encoder.writeBoolean(hasBioEnrollments);
#endif

        encoder.writeUnsignedInt(5); encoder.writeUnsignedInt(8192);

        encoder.writeUnsignedInt(6);
        encoder.writeArrayHeader(1);
        encoder.writeUnsignedInt(1);

        encoder.writeUnsignedInt(7); encoder.writeUnsignedInt(8);

        encoder.writeUnsignedInt(8); encoder.writeUnsignedInt(MAX_CREDENTIAL_ID_LEN);

        encoder.writeUnsignedInt(9);
        encoder.writeArrayHeader(1 + (bleRunning() ? 1 : 0) + (nfcRunning() ? 1 : 0));
        if (bleRunning()) encoder.writeTextString("ble");
        if (nfcRunning()) encoder.writeTextString("nfc");
        encoder.writeTextString("usb");

        encoder.writeUnsignedInt(10);
        encoder.writeArrayHeader(6);

        encoder.writeMapHeader(2);
        encoder.writeTextString("alg"); encoder.writeNegativeInt(-7);
        encoder.writeTextString("type"); encoder.writeTextString("public-key");

        encoder.writeMapHeader(2);
        encoder.writeTextString("alg"); encoder.writeNegativeInt(-8);
        encoder.writeTextString("type"); encoder.writeTextString("public-key");

        encoder.writeMapHeader(2);
        encoder.writeTextString("alg"); encoder.writeNegativeInt(-257);
        encoder.writeTextString("type"); encoder.writeTextString("public-key");

        encoder.writeMapHeader(2);
        encoder.writeTextString("alg"); encoder.writeNegativeInt(-48);
        encoder.writeTextString("type"); encoder.writeTextString("public-key");

        encoder.writeMapHeader(2);
        encoder.writeTextString("alg"); encoder.writeNegativeInt(-49);
        encoder.writeTextString("type"); encoder.writeTextString("public-key");

        encoder.writeMapHeader(2);
        encoder.writeTextString("alg"); encoder.writeNegativeInt(-50);
        encoder.writeTextString("type"); encoder.writeTextString("public-key");

        encoder.writeUnsignedInt(0x0B);
        encoder.writeUnsignedInt(MAX_LARGE_BLOB_ARRAY);

        if (forcePinChange) {
            encoder.writeUnsignedInt(0x0C);
            encoder.writeBoolean(true);
        }

        // Key 0x0F (maxCredBlobLength), not 0x0E (firmwareVersion - unused,
        // optional, fine to omit). Chromium's parser requires this exact
        // key whenever "credBlob" is advertised in the extensions list
        // above (key 2) - without it, (key-present != credBlob-advertised)
        // and the ENTIRE GetInfo response is rejected outright, which is
        // silent from the UI's perspective: it just falls back to treating
        // the device as U2F-only. Confirmed via Chromium's own source
        // (device/fido/device_response_converter.cc) after
        // chrome://device-log showed "only supports the U2F protocol"
        // despite the CBOR itself parsing and printing fine.
        encoder.writeUnsignedInt(0x0F);
        encoder.writeUnsignedInt(MAX_CRED_BLOB_LEN);

        sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x0B) {
        responseBuffer[0] = waitForUserTouch(*this, channel);
        sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1);
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x01) {
        bool optionRK = false;
        bool mcOptionUV = false;
        char targetRpId[128] = {0};
        uint8_t clientDataHash[32] = {0};
        size_t clientDataHashLen = 0;
        uint8_t userIdRaw[64] = {0};
        size_t userIdLen = 0;
        char userName[128] = {0};
        bool hmacSecretRequested = false;
        int selectedAlgId = defaultCryptoAlg;
        int requestedCredProtect = 1;
        bool credProtectRequested = false;
        bool largeBlobKeyRequested = false;
        bool credBlobRequested = false;
        uint8_t credBlobRaw[MAX_CRED_BLOB_LEN] = {0};
        size_t credBlobRawLen = 0;
        uint8_t mcPinUvAuthParam[32] = {0};
        size_t mcPinUvAuthParamLen = 0;
        uint64_t mcPinProtocol = 0;
        bool mcPinParamPresent = false;

        static const size_t MAX_EXCLUDE_CREDENTIALS = 16;
        uint8_t excludeCredentialIds[MAX_EXCLUDE_CREDENTIALS][MAX_CREDENTIAL_ID_LEN];
        size_t excludeCredentialIdLens[MAX_EXCLUDE_CREDENTIALS] = {0};
        size_t excludeCredentialCount = 0;

        uint8_t mcValidation = ctapValidateMakeCredential(data + 1, len - 1);
        if (mcValidation != 0) {
            fidoLogf("MC", "request rejected by validation: 0x%02X", mcValidation);
            sendCtapResponse(channel, CTAPHID_CBOR, &mcValidation, 1);
            free(responseBuffer);
            return;
        }

        CborParser parser(data + 1, len - 1);
        uint8_t rootType;
        uint64_t rootElements;

        if (parser.readTypeAndValue(rootType, rootElements) && rootType == 5) {
            for (uint64_t i = 0; i < rootElements; i++) {
                uint8_t keyType;
                uint64_t mapKey;
                if (!parser.readTypeAndValue(keyType, mapKey) || keyType != 0) {
                    parser.skipValue();
                    continue;
                }
                if (mapKey == 0x01) {
                    parser.readByteString(clientDataHash, sizeof(clientDataHash), clientDataHashLen);
                }
                else if (mapKey == 0x02) {
                    uint8_t subType; uint64_t subElements;
                    if (parser.readTypeAndValue(subType, subElements) && subType == 5) {
                        for (uint64_t j = 0; j < subElements; j++) {
                            char subKey[32] = {0};
                            if (parser.readTextString(subKey, sizeof(subKey))) {
                                if (strcmp(subKey, "id") == 0) {
                                    parser.readTextString(targetRpId, sizeof(targetRpId));
                                } else { parser.skipValue(); }
                            }
                        }
                    }
                }
                else if (mapKey == 0x03) {
                    uint8_t subType; uint64_t subElements;
                    if (parser.readTypeAndValue(subType, subElements) && subType == 5) {
                        for (uint64_t j = 0; j < subElements; j++) {
                            char subKey[32] = {0};
                            if (parser.readTextString(subKey, sizeof(subKey))) {
                                if (strcmp(subKey, "id") == 0) {
                                    parser.readByteString(userIdRaw, sizeof(userIdRaw), userIdLen);
                                } else if (strcmp(subKey, "name") == 0) {
                                    parser.readTextString(userName, sizeof(userName));
                                } else { parser.skipValue(); }
                            }
                        }
                    }
                }
                else if (mapKey == 0x04) {
                    uint8_t arrType; uint64_t arrCount;
                    if (parser.readTypeAndValue(arrType, arrCount) && arrType == 4) {
                        int nfcAlgId = 0;
                        if (channel == FIDO_NFC_CHANNEL) selectedAlgId = 0;
                        bool foundDefault = false;
                        bool foundPQC = false;
                        bool foundES256 = false;

                        for (uint64_t a = 0; a < arrCount; a++) {
                            uint8_t mapType; uint64_t mapElements;
                            int currentAlgId = 0;

                            if (parser.readTypeAndValue(mapType, mapElements) && mapType == 5) {
                                for (uint64_t j = 0; j < mapElements; j++) {
                                    char paramKey[32] = {0};
                                    if (!parser.readTextString(paramKey, sizeof(paramKey))) {
                                        parser.skipValue(); continue;
                                    }
                                    if (strcmp(paramKey, "alg") == 0) {
                                        uint8_t typeVal; uint64_t rawVal;
                                        if (parser.readTypeAndValue(typeVal, rawVal)) {
                                            if (typeVal == 0) currentAlgId = (int)rawVal;
                                            else if (typeVal == 1) currentAlgId = -1 -(int)rawVal;
                                        }
                                    } else { parser.skipValue(); }
                                }

                                if (channel == FIDO_NFC_CHANNEL) {
                                    if (!nfcAlgorithmFits(currentAlgId)) continue;
                                    bool better = nfcAlgId == 0 || currentAlgId == defaultCryptoAlg ||
                                                  (currentAlgId == -7 && nfcAlgId != defaultCryptoAlg);
                                    if (better) nfcAlgId = currentAlgId;
                                    selectedAlgId = nfcAlgId;
                                    continue;
                                }
                                if (currentAlgId == defaultCryptoAlg) {
                                    selectedAlgId = defaultCryptoAlg;
                                    foundDefault = true;
                                } else if (!foundDefault) {
                                    if (currentAlgId == -48 || currentAlgId == -49 || currentAlgId == -50) {
                                        selectedAlgId = currentAlgId;
                                        foundPQC = true;
                                    } else if (!foundPQC && currentAlgId == -7) {
                                        selectedAlgId = -7;
                                        foundES256 = true;
                                    } else if (!foundPQC && !foundES256 && (currentAlgId == -8 || currentAlgId == -257)) {
                                        selectedAlgId = currentAlgId;
                                    }
                                }
                            } else { parser.skipValue(); }
                        }
                    } else { parser.skipValue(); }
                }
                else if (mapKey == 0x06) {
                    uint8_t extType; uint64_t extElements;
                    if (parser.readTypeAndValue(extType, extElements) && extType == 5) {
                        for (uint64_t j = 0; j < extElements; j++) {
                            char extKey[32] = {0};
                            if (parser.readTextString(extKey, sizeof(extKey))) {
                                if (strcmp(extKey, "hmac-secret") == 0) {
                                    uint8_t valType; uint64_t valVal;
                                    if (parser.readTypeAndValue(valType, valVal) && valType == 7) {
                                        hmacSecretRequested = (valVal == 21);
                                    } else { parser.skipValue(); }
                                }

                                else if (strcmp(extKey, "credProtect") == 0) {
                                    uint8_t valType; uint64_t valVal;
                                    if (parser.readTypeAndValue(valType, valVal) && valType == 0 &&
                                        valVal >= 1 && valVal <= 3) {
                                        requestedCredProtect = (int)valVal;
                                        credProtectRequested = true;
                                    } else { parser.skipValue(); }
                                }

                                else if (strcmp(extKey, "largeBlobKey") == 0) {
                                    uint8_t valType; uint64_t valVal;
                                    if (parser.readTypeAndValue(valType, valVal) && valType == 7) {
                                        largeBlobKeyRequested = (valVal == 21);
                                    } else { parser.skipValue(); }
                                }

                                else if (strcmp(extKey, "credBlob") == 0) {
                                    if (parser.readByteString(credBlobRaw, sizeof(credBlobRaw), credBlobRawLen)) {
                                        credBlobRequested = true;
                                    } else {
                                        credBlobRequested = true;
                                        credBlobRawLen = 0;
                                        parser.skipValue();
                                    }
                                } else { parser.skipValue(); }
                            } else { parser.skipValue(); }
                        }
                    } else { parser.skipValue(); }
                }
                else if (mapKey == 0x05) {
                    uint8_t arrType; uint64_t arrCount;
                    if (parser.readTypeAndValue(arrType, arrCount) && arrType == 4) {
                        for (uint64_t a = 0; a < arrCount; a++) {
                            uint8_t mapType; uint64_t mapElements;
                            if (parser.readTypeAndValue(mapType, mapElements) && mapType == 5) {
                                for (uint64_t j = 0; j < mapElements; j++) {
                                    char key[32] = {0};
                                    if (!parser.readTextString(key, sizeof(key))) {
                                        parser.skipValue(); continue;
                                    }
                                    if (strcmp(key, "id") == 0) {
                                        if (excludeCredentialCount < MAX_EXCLUDE_CREDENTIALS &&
                                            parser.readByteString(excludeCredentialIds[excludeCredentialCount],
                                                                  sizeof(excludeCredentialIds[excludeCredentialCount]),
                                                                  excludeCredentialIdLens[excludeCredentialCount])) {
                                            excludeCredentialCount++;
                                        } else { parser.skipValue(); }
                                    } else { parser.skipValue(); }
                                }
                            } else { parser.skipValue(); }
                        }
                    } else { parser.skipValue(); }
                }
                else if (mapKey == 0x08) {
                    mcPinParamPresent = true;
                    if (!parser.readByteString(mcPinUvAuthParam, sizeof(mcPinUvAuthParam), mcPinUvAuthParamLen)) {
                        parser.skipValue();
                        mcPinUvAuthParamLen = sizeof(mcPinUvAuthParam) + 1;
                    }
                }
                else if (mapKey == 0x09) {
                    uint8_t pvType; uint64_t pvVal;
                    if (parser.readTypeAndValue(pvType, pvVal) && pvType == 0) mcPinProtocol = pvVal;
                    else parser.skipValue();
                }
                else if (mapKey == 0x07) {
                    uint8_t optType; uint64_t optElements;
                    if (parser.readTypeAndValue(optType, optElements) && optType == 5) {
                        for (uint64_t j = 0; j < optElements; j++) {
                            char optKey[32] = {0};
                            if (parser.readTextString(optKey, sizeof(optKey))) {
                                if (strcmp(optKey, "rk") == 0) {
                                    uint8_t valType; uint64_t valVal;
                                    if (parser.readTypeAndValue(valType, valVal) && valType == 7) {
                                        optionRK = (valVal == 21);
                                    } else { parser.skipValue(); }
                                } else if (strcmp(optKey, "uv") == 0) {
                                    uint8_t valType; uint64_t valVal;
                                    if (parser.readTypeAndValue(valType, valVal) && valType == 7) {
                                        mcOptionUV = (valVal == 21);
                                    } else { parser.skipValue(); }
                                } else { parser.skipValue(); }
                            } else { parser.skipValue(); }
                        }
                    } else { parser.skipValue(); }
                }
                else {
                    parser.skipValue();
                }
            }
        }

#if AUTH_BUTTON_ONLY
        if (mcOptionUV) {
            uint8_t err = 0x2B;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
#endif
        if (strlen(targetRpId) == 0 || userIdLen == 0 || clientDataHashLen != 32) {
            uint8_t err = 0x0A;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        bool pinVerified = false;
        PinTokenKind mcTokenKind = PIN_TOKEN_NONE;
        if (mcPinParamPresent) {
            uint8_t err = 0;
            if (mcPinUvAuthParamLen == 0) {
                err = waitForUserTouch(*this, channel);
                if (err == 0) err = isFidoPinSet() ? 0x33 : 0x35;
            }
            else if (!isFidoPinSet() && !pinTokens.anyValid(millis())) err = 0x35;
            else if (mcPinProtocol != 1) err = 0x33;
            else {
                uint8_t rpHash[32];
                sha256Bytes((const uint8_t *)targetRpId, strlen(targetRpId), rpHash);
                mcTokenKind = verifyTokenParam(clientDataHash, 32, mcPinUvAuthParam, mcPinUvAuthParamLen, PIN_PERM_MC, rpHash);
                if (mcTokenKind == PIN_TOKEN_NONE) err = 0x33;
            }
            if (err != 0) {
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            pinVerified = true;
        } else if (isFidoPinSet() && !mcOptionUV) {
            uint8_t err = 0x36;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        if (fingerprintRequiredButMissing()) {
            showDisplayMessage(2, "NO FINGER", "ENROLLED", 1500);
            uint8_t err = CTAP2_ERR_NOT_ALLOWED;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        if (excludeCredentialCount > 0) {
            for (size_t i = 0; i < excludeCredentialCount; i++) {
                String candidateIdHex = toHex(excludeCredentialIds[i], excludeCredentialIdLens[i]);
                {
                    String eUid, eName, ePriv;
                    int eAlg = 0;
                    int eLevel = 1;
                    if (unwrapStatelessCredential(excludeCredentialIds[i], excludeCredentialIdLens[i], String(targetRpId), eUid, eName, ePriv, eAlg, &eLevel) &&
                        !(eLevel == 3 && !pinVerified)) {
                        uint8_t err = 0x19;
                        sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                        free(responseBuffer);
                        return;
                    }
                }
                String dummyRpId, dummyUserId, dummyUser, dummyKey, dummyLargeBlob;
                int dummyAlgId;
                int dummyCredProtect = 1;
                if (getPasskeyRecord(candidateIdHex, dummyRpId, dummyUserId, dummyUser, dummyKey, dummyAlgId, dummyCredProtect, dummyLargeBlob)) {
                    if (dummyCredProtect == 3 && !pinVerified) continue;
                    if (rpFieldMatchesPlainRpId(dummyRpId, String(targetRpId))) {
                        uint8_t err = 0x19;
                        sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                        free(responseBuffer);
                        return;
                    }
                }
            }
        }

        if (channel == FIDO_NFC_CHANNEL && !nfcAlgorithmFits(selectedAlgId)) {
            uint8_t err = 0x26;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        fidoLogf("MC", "request accepted pinVerified=%d, waiting for user presence", pinVerified ? 1 : 0);

        if (channel == FIDO_NFC_CHANNEL && mcOptionUV) {
            uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        bool biometricVerified = proximityPresence(channel) || (pinVerified && consumeUvPresence(channel, mcTokenKind));
        bool biometricCanceled = false;
        FidoTouchGuard touchGuard(!biometricVerified);
        if (touchGuard.isRefused()) {
            uint8_t err = CTAP2_ERR_TOUCH_CONFLICT;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        if (!biometricVerified) showDisplayMessage(2, operationLabel("REGISTER"), targetRpId, 0);
        unsigned long authStart = millis();
        unsigned long lastKeepAlive = 0;

        while (!biometricVerified && millis() - authStart < 15000) {
            if (interrupted(channel)) {
                biometricCanceled = true;
                break;
            }
            if (millis() - lastKeepAlive > 500) {
                uint8_t status = 0x02;
                sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                lastKeepAlive = millis();
            }
            if (fidoVerifyFingerprint()) {
                biometricVerified = true;
                break;
            }
            delay(50);
        }

        if (biometricCanceled) {
            showDisplayMessage(1, "CANCELLED", "", 0);
            uint8_t err = 0x2D;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        fidoLogf("MC", "user presence result: verified=%d canceled=%d", biometricVerified ? 1 : 0, biometricCanceled ? 1 : 0);
        if (!biometricVerified) {
            showDisplayMessage(1, "VERIFICATION FAILED", "", 0);
            uint8_t err = 0x2F;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        if (pinVerified) pinTokens.userPresenceUsed(mcTokenKind);

        String privateKeyHex = "";
        uint8_t* pubKeyData = nullptr;
        size_t pubKeyLen = 0;
        uint8_t* rsaE = nullptr;
        size_t rsaELen = 0;
        bool keygenSuccess = false;

        if (selectedAlgId == -7) {
            pubKeyData = (uint8_t*)malloc(65);
            uint8_t* private_key_d = (uint8_t*)malloc(32);
            if (pubKeyData && private_key_d) {
                keygenSuccess = generateKeypairP256(private_key_d, pubKeyData);
                if (keygenSuccess) {
                    privateKeyHex = toHex(private_key_d, 32);
                }
            }
            if (private_key_d) free(private_key_d);
            pubKeyLen = 65;
        } else if (selectedAlgId == -8) {
            pubKeyData = (uint8_t*)malloc(32);
            if (pubKeyData) {
                keygenSuccess = generateEd25519KeyPair(privateKeyHex, pubKeyData);
                pubKeyLen = 32;
            }
        } else if (selectedAlgId == -257) {
            pubKeyData = (uint8_t*)malloc(256);
            rsaE = (uint8_t*)malloc(3);
            if (pubKeyData && rsaE) {
                struct AsyncRsaKeygen {
                    String* pk;
                    uint8_t* pub;
                    size_t* pLen;
                    uint8_t* e;
                    size_t* eLen;
                    volatile bool done;
                    bool res;
                } ctx = {&privateKeyHex, pubKeyData, &pubKeyLen, rsaE, &rsaELen, false, false};

                bool taskRc = cryptoJobStart([](void* p) {
                    AsyncRsaKeygen* c = (AsyncRsaKeygen*)p;
                    c->res = generateRsa2048KeyPair(*(c->pk), c->pub, c->pLen, c->e, c->eLen);
                    c->done = true;
                }, &ctx, "RSA_Keygen", CRYPTO_STACK_BYTES);
                if (!taskRc) ctx.done = true;

                unsigned long lastKeepAlive = millis();
                unsigned long keygenStart = millis();
                while (!ctx.done) {
                    if (millis() - lastKeepAlive > 300) {
                        uint8_t status = 0x01;
                        sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                        lastKeepAlive = millis();
                    }
                    vTaskDelay(10 / portTICK_PERIOD_MS);
                }
                keygenSuccess = ctx.res;
            }
        } else if (selectedAlgId == -48 || selectedAlgId == -49 || selectedAlgId == -50) {
            if (selectedAlgId == -48) pubKeyLen = 1312;
            else if (selectedAlgId == -49) pubKeyLen = 1952;
            else if (selectedAlgId == -50) pubKeyLen = 2592;

            const size_t privKeyLen = 32;

            pubKeyData = (uint8_t*)malloc(pubKeyLen);
            uint8_t* privKeyData = (uint8_t*)malloc(privKeyLen);

            if (pubKeyData && privKeyData) {
                struct AsyncKeygen {
                    int alg; uint8_t* priv; uint8_t* pub; volatile bool done; bool res;
                } ctx = {selectedAlgId, privKeyData, pubKeyData, false, false};

                bool taskRc = cryptoJobStart([](void* p){
                    AsyncKeygen* c = (AsyncKeygen*)p;
                    c->res = generateMlDsaKeyPair(c->alg, c->priv, c->pub);
                    c->done = true;
                }, &ctx, "PQC_Keygen", cryptoStackBytes(selectedAlgId));
                if (!taskRc) ctx.done = true;

                unsigned long lastKeepAlive = millis();
                unsigned long keygenStart = millis();
                while (!ctx.done) {
                    if (millis() - lastKeepAlive > 300) {
                        uint8_t status = 0x01;
                        sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                        lastKeepAlive = millis();
                    }
                    vTaskDelay(10 / portTICK_PERIOD_MS);
                }
                keygenSuccess = ctx.res;

                if (keygenSuccess) {
                    privateKeyHex = toHex(privKeyData, privKeyLen);
                }
            }
            if (privKeyData) {
                memset(privKeyData, 0, privKeyLen);
                free(privKeyData);
            }
        }

        if (!keygenSuccess) {
            showDisplayMessage(1, "REGISTRATION FAILED", "", 0);
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            if (pubKeyData) free(pubKeyData);
            if (rsaE) free(rsaE);
            free(responseBuffer);
            return;
        }

        uint8_t rawCredId[MAX_CREDENTIAL_ID_LEN];
        size_t rawCredIdLen = 0;
        String userIdHex = toHex(userIdRaw, userIdLen);

        if (!optionRK && (selectedAlgId == -257 || selectedAlgId == -48 || selectedAlgId == -49 || selectedAlgId == -50)) {
            optionRK = true;
        }

        bool largeBlobKeyGenerated = false;
        String largeBlobKeyHex = "";
        if (largeBlobKeyRequested && optionRK) {
            uint8_t rawLargeBlobKey[32];
            esp_fill_random(rawLargeBlobKey, 32);
            largeBlobKeyHex = toHex(rawLargeBlobKey, 32);
            largeBlobKeyGenerated = true;
            memset(rawLargeBlobKey, 0, 32);
        }

        bool credBlobStored = false;
        String credBlobHex = "";
        if (credBlobRequested && optionRK && credBlobRawLen > 0 && credBlobRawLen <= MAX_CRED_BLOB_LEN) {
            credBlobHex = toHex(credBlobRaw, credBlobRawLen);
            credBlobStored = true;
        }

        if (optionRK) {
            rawCredIdLen = 16;
            for(int i = 0; i < 16; i++) rawCredId[i] = esp_random() & 0xFF;
            String credentialIdHex = toHex(rawCredId, 16);

            String existingCredIdHex = findCredentialIdByRpAndUser(String(targetRpId), userIdHex);
            if (existingCredIdHex.length() > 0) {
                bool deletedOk = deletePasskeyRecord(existingCredIdHex);
            }

            bool saveOk = savePasskeyRecord(credentialIdHex, String(targetRpId), userIdHex, String(userName), privateKeyHex, selectedAlgId, requestedCredProtect, largeBlobKeyHex, credBlobHex);
            if (!saveOk) {
                showDisplayMessage(1, "SAVE FAILED", "", 0);
                uint8_t err = 0x21;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                if (pubKeyData) free(pubKeyData);
                if (rsaE) free(rsaE);
                free(responseBuffer);
                return;
            }
        } else {
            bool wrapOk = wrapStatelessCredential(String(targetRpId), userIdRaw, userIdLen, String(userName),
                              privateKeyHex, selectedAlgId, rawCredId, sizeof(rawCredId), rawCredIdLen,
                              (requestedCredProtect >= 1 && requestedCredProtect <= 3) ? requestedCredProtect : 1);
            if (!wrapOk) {
                showDisplayMessage(1, "WRAP FAILED", "", 0);
                uint8_t err = 0x01;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                if (pubKeyData) free(pubKeyData);
                if (rsaE) free(rsaE);
                free(responseBuffer);
                return;
            }
        }

        responseBuffer[0] = 0x00;
        CborEncoder encoder(&responseBuffer[1], 8191);
        size_t makeCredMapItems = 3;
        if (largeBlobKeyGenerated) makeCredMapItems++;
        encoder.writeMapHeader(makeCredMapItems);

        encoder.writeUnsignedInt(1);
        encoder.writeTextString(channel == FIDO_NFC_CHANNEL ? "none" : "packed");

        encoder.writeUnsignedInt(2);
        uint8_t authData[280] = {0};

        mbedtls_md_context_t sha_ctx;
        mbedtls_md_init(&sha_ctx);
        mbedtls_md_setup(&sha_ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
        mbedtls_md_starts(&sha_ctx);
        mbedtls_md_update(&sha_ctx, (const unsigned char *)targetRpId, strlen(targetRpId));
        mbedtls_md_finish(&sha_ctx, &authData[0]);
        mbedtls_md_free(&sha_ctx);

        uint8_t authDataFlags = (pinVerified || (!AUTH_BUTTON_ONLY && mcOptionUV)) ? 0x45 : 0x41;
        if (hmacSecretRequested || credBlobRequested || credProtectRequested) {
            authDataFlags |= 0x80;
        }
        authData[32] = authDataFlags;

        uint32_t startingSignCount = 0;
        startCredentialSignCount(toHex(rawCredId, rawCredIdLen));
        authData[33] = (uint8_t)((startingSignCount >> 24) & 0xFF);
        authData[34] = (uint8_t)((startingSignCount >> 16) & 0xFF);
        authData[35] = (uint8_t)((startingSignCount >> 8) & 0xFF);
        authData[36] = (uint8_t)(startingSignCount & 0xFF);

        memcpy(&authData[37], POLKEY_AAGUID, 16);

        authData[53] = 0x00;
        authData[54] = 0x10;
        memcpy(&authData[55], rawCredId, 16);

        uint8_t* finalAuthData = (uint8_t*)malloc(8192);
        if (!finalAuthData) {
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            if (pubKeyData) free(pubKeyData);
            if (rsaE) free(rsaE);
            free(responseBuffer);
            return;
        }

        authData[53] = (uint8_t)((rawCredIdLen >> 8) & 0xFF);
        authData[54] = (uint8_t)(rawCredIdLen & 0xFF);
        memcpy(&authData[55], rawCredId, rawCredIdLen);

        int authDataOffset = 0;
        memcpy(&finalAuthData[authDataOffset], authData, 55 + rawCredIdLen);
        authDataOffset += 55 + rawCredIdLen;

        if (selectedAlgId == -7) {
            uint8_t coseHeader[10] = {0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20};
            uint8_t coseYHeader[3]  = {0x22, 0x58, 0x20};
            memcpy(&finalAuthData[authDataOffset], coseHeader, 10); authDataOffset += 10;
            memcpy(&finalAuthData[authDataOffset], pubKeyData + 1, 32); authDataOffset += 32;
            memcpy(&finalAuthData[authDataOffset], coseYHeader, 3); authDataOffset += 3;
            memcpy(&finalAuthData[authDataOffset], pubKeyData + 33, 32); authDataOffset += 32;
        } else if (selectedAlgId == -8) {
            uint8_t coseEdHeader[10] = {0xA4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20};
            memcpy(&finalAuthData[authDataOffset], coseEdHeader, 10); authDataOffset += 10;
            memcpy(&finalAuthData[authDataOffset], pubKeyData, 32); authDataOffset += 32;
        } else if (selectedAlgId == -257) {
            uint8_t coseRsaHeader[] = {0xA4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20, 0x59, 0x01, 0x00};
            memcpy(&finalAuthData[authDataOffset], coseRsaHeader, sizeof(coseRsaHeader));
            authDataOffset += sizeof(coseRsaHeader);
            memcpy(&finalAuthData[authDataOffset], pubKeyData, 256);
            authDataOffset += 256;
            uint8_t coseRsaEHeader[] = {0x21, 0x43};
            memcpy(&finalAuthData[authDataOffset], coseRsaEHeader, sizeof(coseRsaEHeader));
            authDataOffset += sizeof(coseRsaEHeader);
            memcpy(&finalAuthData[authDataOffset], rsaE, 3);
            authDataOffset += 3;
        } else if (selectedAlgId == -48 || selectedAlgId == -49 || selectedAlgId == -50) {
            uint8_t coseMlDsaHeader[] = {
                0xA3, 0x01, 0x07, 0x03, 0x38, (uint8_t)(-selectedAlgId - 1),
                0x20, 0x59, (uint8_t)(pubKeyLen >> 8), (uint8_t)(pubKeyLen & 0xFF)
            };
            memcpy(&finalAuthData[authDataOffset], coseMlDsaHeader, sizeof(coseMlDsaHeader));
            authDataOffset += sizeof(coseMlDsaHeader);
            memcpy(&finalAuthData[authDataOffset], pubKeyData, pubKeyLen);
            authDataOffset += pubKeyLen;
        }

        if (hmacSecretRequested || credBlobRequested || credProtectRequested) {
            CborEncoder extEncoder(&finalAuthData[authDataOffset], 8192 - authDataOffset);
            size_t makeCredExtCount = (hmacSecretRequested ? 1 : 0) + (credBlobRequested ? 1 : 0) + (credProtectRequested ? 1 : 0);
            extEncoder.writeMapHeader(makeCredExtCount);
            if (credBlobRequested) {
                extEncoder.writeTextString("credBlob");
                extEncoder.writeBoolean(credBlobStored);
            }
            if (credProtectRequested) {
                extEncoder.writeTextString("credProtect");
                extEncoder.writeUnsignedInt(requestedCredProtect);
            }
            if (hmacSecretRequested) {
                extEncoder.writeTextString("hmac-secret");
                extEncoder.writeBoolean(true);
            }
            authDataOffset += extEncoder.getOffset();
        }

        encoder.writeByteString(finalAuthData, authDataOffset);
        if (pubKeyData) free(pubKeyData);
        if (rsaE) free(rsaE);

        uint8_t* attestationSig = nullptr;
        size_t attestationSigLen = 0;

        size_t rawMsgLen = authDataOffset + 32;
        uint8_t* rawMsg = (uint8_t*)malloc(rawMsgLen);
        memcpy(rawMsg, finalAuthData, authDataOffset);
        memcpy(rawMsg + authDataOffset, clientDataHash, 32);

        free(finalAuthData);

        const uint8_t* attLeafCert = nullptr;
        size_t attLeafCertLen = 0;
        bool useBasicAttestation = isBatchAttestationAvailable() &&
                                    getLeafAttestationCert(&attLeafCert, &attLeafCertLen);

        int attSigAlg = useBasicAttestation ? -7 : selectedAlgId;
        String attSigningKeyHex = useBasicAttestation ? toHex(attestationPrivKeyCache, 32) : privateKeyHex;

        struct AsyncSign {
            int alg; String pk; uint8_t* msg; size_t mLen;
            uint8_t** sig; size_t* sLen; volatile bool done; bool res;
        } sCtx = {attSigAlg, attSigningKeyHex, rawMsg, rawMsgLen, &attestationSig, &attestationSigLen, false, false};

        bool signTaskRc = cryptoJobStart([](void* p){
            AsyncSign* c = (AsyncSign*)p;
            c->res = generateAlgSignature(c->alg, c->pk, c->msg, c->mLen, c->sig, c->sLen);
            c->done = true;
        }, &sCtx, "PQC_Sign", cryptoStackBytes(attSigAlg));
        if (!signTaskRc) sCtx.done = true;

        unsigned long lastKeepAliveSig = millis();
        unsigned long signStart = millis();
        while (!sCtx.done) {
            if (millis() - lastKeepAliveSig > 300) {
                uint8_t status = 0x01;
                sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                lastKeepAliveSig = millis();
            }
            vTaskDelay(10 / portTICK_PERIOD_MS);
        }
        bool sigSuccess = sCtx.res;
        free(rawMsg);
        secureWipe(attSigningKeyHex);

        if (!sigSuccess) {
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        encoder.writeUnsignedInt(3);
        if (channel == FIDO_NFC_CHANNEL) {
            encoder.writeMapHeader(0);
        } else {
            encoder.writeMapHeader(useBasicAttestation ? 3 : 2);
            encoder.writeTextString("alg");
            encoder.writeNegativeInt(attSigAlg);
            encoder.writeTextString("sig");
            encoder.writeByteString(attestationSig, attestationSigLen);
            if (useBasicAttestation) {
                encoder.writeTextString("x5c");
                encoder.writeArrayHeader(1);
                encoder.writeByteString(attLeafCert, attLeafCertLen);
            }
        }

        free(attestationSig);

        if (largeBlobKeyGenerated) {
            encoder.writeUnsignedInt(5);
            uint8_t rawLargeBlobKeyOut[32];
            fromHex(largeBlobKeyHex, rawLargeBlobKeyOut, 32);
            encoder.writeByteString(rawLargeBlobKeyOut, 32);
            memset(rawLargeBlobKeyOut, 0, 32);
        }

        sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
        showDisplayMessage(1, "REGISTRATION SUCCESS", "", 0);
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x02) {
        char targetRpId[128] = {0};
        uint8_t clientDataHash[32] = {0};
        size_t clientDataHashLen = 0;
        bool optionUP = true;
        bool optionUV = false;
        bool clientRequestedUv = false;
        uint8_t gaPinUvAuthParam[32] = {0};
        size_t gaPinUvAuthParamLen = 0;
        uint64_t gaPinProtocol = 0;
        bool gaPinParamPresent = false;

        bool extensionRequested = false;
        bool hmacKaPresent = false, hmacSaltEncPresent = false, hmacSaltAuthPresent = false;
        uint8_t hmacKeyAgreement[64] = {0};
        size_t hmacKaLen = 0;
        uint8_t hmacSaltEnc[64] = {0};
        size_t hmacSaltEncLen = 0;
        uint8_t hmacSaltAuth[32] = {0};
        size_t hmacSaltAuthLen = 0;
        uint64_t hmacProtocol = 1;
        bool largeBlobKeyRequested = false;
        bool credBlobRequested = false;

        static const size_t MAX_ALLOW_CREDENTIALS = 32;
        uint8_t allowCredentialIds[MAX_ALLOW_CREDENTIALS][MAX_CREDENTIAL_ID_LEN] = {0};
        size_t allowCredentialIdLens[MAX_ALLOW_CREDENTIALS] = {0};
        size_t allowCredentialCount = 0;

        uint8_t gaValidation = ctapValidateGetAssertion(data + 1, len - 1);
        if (gaValidation != 0) {
            fidoLogf("GA", "request rejected by validation: 0x%02X", gaValidation);
            sendCtapResponse(channel, CTAPHID_CBOR, &gaValidation, 1);
            free(responseBuffer);
            return;
        }

        CborParser parser(data + 1, len - 1);
        uint8_t rootType;
        uint64_t rootElements;

        if (!parser.readTypeAndValue(rootType, rootElements) || rootType != 5) {
            uint8_t err = 0x12;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        for (uint64_t i = 0; i < rootElements; i++) {
            uint8_t keyType;
            uint64_t mapKey;

            if (!parser.readTypeAndValue(keyType, mapKey) || keyType != 0) {
                parser.skipValue();
                continue;
            }

            if (mapKey == 0x01) {
                parser.readTextString(targetRpId, sizeof(targetRpId));
            }
            else if (mapKey == 0x02) {
                parser.readByteString(clientDataHash, sizeof(clientDataHash), clientDataHashLen);
            }
            else if (mapKey == 0x03) {
                uint8_t arrType; uint64_t arrCount;
                if (parser.readTypeAndValue(arrType, arrCount) && arrType == 4) {
                    for (uint64_t a = 0; a < arrCount; a++) {
                        uint8_t mapType; uint64_t mapElements;
                        if (parser.readTypeAndValue(mapType, mapElements) && mapType == 5) {
                            for (uint64_t j = 0; j < mapElements; j++) {
                                char key[32] = {0};
                                if (!parser.readTextString(key, sizeof(key))) {
                                    parser.skipValue(); continue;
                                }
                                if (strcmp(key, "id") == 0) {
                                    if (allowCredentialCount < MAX_ALLOW_CREDENTIALS &&
                                        parser.readByteString(allowCredentialIds[allowCredentialCount],
                                                              sizeof(allowCredentialIds[allowCredentialCount]),
                                                              allowCredentialIdLens[allowCredentialCount])) {
                                        allowCredentialCount++;
                                    } else { parser.skipValue(); }
                                } else { parser.skipValue(); }
                            }
                        }
                    }
                }
            }
            else if (mapKey == 0x05) {
                uint8_t optType; uint64_t optElements;
                if (parser.readTypeAndValue(optType, optElements) && optType == 5) {
                    for (uint64_t j = 0; j < optElements; j++) {
                        char optKey[32] = {0};
                        if (parser.readTextString(optKey, sizeof(optKey))) {
                            if (strcmp(optKey, "up") == 0) {
                                uint8_t valType; uint64_t valVal;
                                if (parser.readTypeAndValue(valType, valVal) && valType == 7) {
                                    optionUP = (valVal == 21);
                                } else { parser.skipValue(); }
                            }
                            else if (strcmp(optKey, "uv") == 0) {
                                uint8_t valType; uint64_t valVal;
                                if (parser.readTypeAndValue(valType, valVal) && valType == 7) {
                                    optionUV = (valVal == 21);
                                    clientRequestedUv = optionUV;
                                } else { parser.skipValue(); }
                            } else { parser.skipValue(); }
                        } else { parser.skipValue(); }
                    }
                } else { parser.skipValue(); }
            }

            else if (mapKey == 0x04) {
                if (parser.peekMajorType() == 5) {
                    uint8_t extType; uint64_t extElements;
                    parser.readTypeAndValue(extType, extElements);
                    for (uint64_t j = 0; j < extElements; j++) {
                        char extKey[32] = {0};
                        if (parser.readTextString(extKey, sizeof(extKey))) {
                            if (strcmp(extKey, "hmac-secret") == 0 && parser.peekMajorType() == 5) {
                                uint8_t subMapType; uint64_t subMapElements;
                                parser.readTypeAndValue(subMapType, subMapElements);
                                extensionRequested = true;
                                for (uint64_t k = 0; k < subMapElements; k++) {
                                    uint8_t saltKeyType; uint64_t saltMapKey;
                                    if (parser.readTypeAndValue(saltKeyType, saltMapKey) && saltKeyType == 0) {
                                        if (saltMapKey == 1) {
                                            hmacKaPresent = true;
                                            hmacKaLen = parseCoseKeyPubXY(parser, hmacKeyAgreement) ? 64 : 0;
                                        } else if (saltMapKey == 2) {
                                            hmacSaltEncPresent = true;
                                            if (!parser.readByteString(hmacSaltEnc, sizeof(hmacSaltEnc), hmacSaltEncLen)) {
                                                parser.skipValue();
                                                hmacSaltEncLen = sizeof(hmacSaltEnc) + 1;
                                            }
                                        } else if (saltMapKey == 3) {
                                            hmacSaltAuthPresent = true;
                                            if (!parser.readByteString(hmacSaltAuth, sizeof(hmacSaltAuth), hmacSaltAuthLen)) {
                                                parser.skipValue();
                                                hmacSaltAuthLen = sizeof(hmacSaltAuth) + 1;
                                            }
                                        } else if (saltMapKey == 4) {
                                            uint8_t pvType; uint64_t pvVal;
                                            if (parser.readTypeAndValue(pvType, pvVal) && pvType == 0) hmacProtocol = pvVal;
                                            else parser.skipValue();
                                        } else { parser.skipValue(); }
                                    } else { parser.skipValue(); }
                                }
                            }

                            else if (strcmp(extKey, "largeBlobKey") == 0) {
                                uint8_t valType; uint64_t valVal;
                                if (parser.readTypeAndValue(valType, valVal) && valType == 7) {
                                    largeBlobKeyRequested = (valVal == 21);
                                } else { parser.skipValue(); }
                            }
                            else if (strcmp(extKey, "credBlob") == 0) {
                                uint8_t valType; uint64_t valVal;
                                if (parser.readTypeAndValue(valType, valVal) && valType == 7) {
                                    credBlobRequested = (valVal == 21);
                                } else { parser.skipValue(); }
                            }
                            else {
                                parser.skipValue();
                            }
                        } else { parser.skipValue(); }
                    }
                } else { parser.skipValue(); }
            }
            else if (mapKey == 0x06) {
                gaPinParamPresent = true;
                if (!parser.readByteString(gaPinUvAuthParam, sizeof(gaPinUvAuthParam), gaPinUvAuthParamLen)) {
                    parser.skipValue();
                    gaPinUvAuthParamLen = sizeof(gaPinUvAuthParam) + 1;
                }
            }
            else if (mapKey == 0x07) {
                uint8_t pvType; uint64_t pvVal;
                if (parser.readTypeAndValue(pvType, pvVal) && pvType == 0) gaPinProtocol = pvVal;
                else parser.skipValue();
            }
            else {
                parser.skipValue();
            }
        }

        if (strlen(targetRpId) == 0 || clientDataHashLen != 32) {
            uint8_t err = 0x0A;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        bool pinVerified = false;
        PinTokenKind gaTokenKind = PIN_TOKEN_NONE;
        if (gaPinParamPresent) {
            uint8_t err = 0;
            if (gaPinUvAuthParamLen == 0) {
                err = waitForUserTouch(*this, channel);
                if (err == 0) err = isFidoPinSet() ? 0x33 : 0x35;
            }
            else if (!isFidoPinSet() && !pinTokens.anyValid(millis())) err = 0x35;
            else if (gaPinProtocol != 1) err = 0x33;
            else {
                uint8_t rpHash[32];
                sha256Bytes((const uint8_t *)targetRpId, strlen(targetRpId), rpHash);
                gaTokenKind = verifyTokenParam(clientDataHash, 32, gaPinUvAuthParam, gaPinUvAuthParamLen, PIN_PERM_GA, rpHash);
                if (gaTokenKind == PIN_TOKEN_NONE) err = 0x33;
            }
            if (err != 0) {
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            pinVerified = true;
        }

        if (!optionUP) {
            if (extensionRequested) {
                uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            largeBlobKeyRequested = false;
            credBlobRequested = false;
        }

        if ((optionUP || optionUV) && fingerprintRequiredButMissing()) {
            showDisplayMessage(2, "NO FINGER", "ENROLLED", 1500);
            uint8_t err = CTAP2_ERR_NOT_ALLOWED;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        std::vector<String> matchedCreds;
        if (allowCredentialCount > 0) {
            for (size_t i = 0; i < allowCredentialCount; i++) {
                String candidateIdHex = toHex(allowCredentialIds[i], allowCredentialIdLens[i]);
                String candidateRpId, candidateUserIdHex, candidateUserName, candidatePrivateKeyHex;
                int candidateAlgId;

                if (unwrapStatelessCredential(allowCredentialIds[i], allowCredentialIdLens[i], String(targetRpId),
                               candidateUserIdHex, candidateUserName, candidatePrivateKeyHex, candidateAlgId)) {
                    matchedCreds.push_back(candidateIdHex);
                }

                else if (getPasskeyRecord(candidateIdHex, candidateRpId, candidateUserIdHex, candidateUserName, candidatePrivateKeyHex, candidateAlgId) && rpFieldMatchesPlainRpId(candidateRpId, String(targetRpId))) {
                    matchedCreds.push_back(candidateIdHex);
                }
            }
        } else {
            matchedCreds = findAllCredentialsByRp(String(targetRpId));
        }

        {
            bool uvSatisfied = pinVerified || (!AUTH_BUTTON_ONLY && clientRequestedUv);
            std::vector<String> visibleCreds;
            for (const String &candidateHex : matchedCreds) {
                uint8_t candBin[256];
                size_t candLen = candidateHex.length() / 2;
                if (candLen > sizeof(candBin)) continue;
                fromHex(candidateHex, candBin, candLen);
                String sUid, sName, sPriv, sRp, sLb;
                int sAlg = 0;
                int level = 1;
                if (!unwrapStatelessCredential(candBin, candLen, String(targetRpId), sUid, sName, sPriv, sAlg, &level)) {
                    String sBlob;
                    getPasskeyRecord(candidateHex, sRp, sUid, sName, sPriv, sAlg, level, sLb, sBlob);
                }
                if (channel == FIDO_NFC_CHANNEL && sAlg != 0 && !nfcAlgorithmFits(sAlg)) continue;
                bool hidden = (level == 3 && !uvSatisfied) || (level == 2 && !uvSatisfied && allowCredentialCount == 0);
                if (!hidden) visibleCreds.push_back(candidateHex);
            }
            matchedCreds = visibleCreds;
            if (allowCredentialCount == 0) {
                std::reverse(matchedCreds.begin(), matchedCreds.end());
            } else if (matchedCreds.size() > 1) {
                matchedCreds.resize(1);
            }
        }

        if (matchedCreds.empty()) {
            uint8_t err = 0x2E;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        String credentialIdHex = matchedCreds[0];

        String storedRpId, storedUserIdHex, storedUserName, storedPrivateKeyHex;
        int storedAlgId;
        int storedCredProtect = 1;
        String storedLargeBlobKeyHex = "";
        String storedCredBlobHex = "";

        uint8_t binCredId[256];
        size_t binCredLen = credentialIdHex.length() / 2;
        fromHex(credentialIdHex, binCredId, binCredLen);

        if (unwrapStatelessCredential(binCredId, binCredLen, String(targetRpId), storedUserIdHex, storedUserName,
                               storedPrivateKeyHex, storedAlgId, &storedCredProtect)) {
            storedRpId = String(targetRpId);
            if (storedUserName.length() == 0) storedUserName = "Stateless User";
            storedUserIdHex = "";

        } else if (!getPasskeyRecord(credentialIdHex, storedRpId, storedUserIdHex, storedUserName, storedPrivateKeyHex, storedAlgId, storedCredProtect, storedLargeBlobKeyHex, storedCredBlobHex)) {
            uint8_t err = 0x2E;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        bool resolvedViaAllowList = (allowCredentialCount > 0);
        bool credProtectRequiresUv = (storedCredProtect == 3) ||
                                      (storedCredProtect == 2 && !resolvedViaAllowList);

#if AUTH_BUTTON_ONLY
        if (optionUV) {
            uint8_t err = 0x2B;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        if (credProtectRequiresUv && !pinVerified) {
            uint8_t err = 0x2E;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
#else
        (void)credProtectRequiresUv;
#endif
        (void)clientRequestedUv;

        uint8_t hmacShared[32] = {0};
        uint8_t hmacSalts[64] = {0};
        size_t hmacSaltsLen = 0;
        if (extensionRequested) {
            uint8_t hmacErr = hmacSecretPrepare(hmacKaPresent, hmacKeyAgreement, hmacKaLen,
                                                hmacSaltEncPresent, hmacSaltEnc, hmacSaltEncLen,
                                                hmacSaltAuthPresent, hmacSaltAuth, hmacSaltAuthLen,
                                                hmacProtocol, hmacShared, hmacSalts, hmacSaltsLen);
            if (hmacErr != 0) {
                fidoLogf("GA", "hmac-secret rejected: 0x%02X", hmacErr);
                sendCtapResponse(channel, CTAPHID_CBOR, &hmacErr, 1);
                free(responseBuffer);
                return;
            }
        }

        nextAssertionCreds = matchedCreds;
        nextAssertionIdx = 1;
        nextAssertionRpId = String(targetRpId);
        memcpy(nextAssertionClientHash, clientDataHash, 32);
        nextAssertionOptionUV = pinVerified || (!AUTH_BUTTON_ONLY && clientRequestedUv);
        nextAssertionFullUser = pinVerified && matchedCreds.size() > 1;
        nextAssertionExtReq = extensionRequested;
        nextAssertionLargeBlobReq = largeBlobKeyRequested;
        nextAssertionCredBlobReq = credBlobRequested;

        nextAssertionSaltsLen = 0;
        if (extensionRequested) {
            memcpy(nextAssertionShared, hmacShared, 32);
            memcpy(nextAssertionSalts, hmacSalts, 64);
            nextAssertionSaltsLen = hmacSaltsLen;
        }

        bool biometricVerified = false;
        if (channel == FIDO_NFC_CHANNEL && optionUV) {
            clearNextAssertion();
            uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        if (optionUP || optionUV) {
            if (proximityPresence(channel)) {
                biometricVerified = true;
            } else if (optionUP && pinVerified && consumeUvPresence(channel, gaTokenKind)) {
                biometricVerified = true;
            } else {
                FidoTouchGuard touchGuard;
                if (touchGuard.isRefused()) {
                    clearNextAssertion();
                    uint8_t err = CTAP2_ERR_TOUCH_CONFLICT;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
                showDisplayMessage(2, operationLabel("SIGN IN"), targetRpId, 0);

                bool biometricCanceled = false;
                unsigned long authStart = millis();
                unsigned long lastKeepAlive = 0;

                while (millis() - authStart < 15000) {
                    if (interrupted(channel)) {
                        biometricCanceled = true;
                        break;
                    }

                    if (millis() - lastKeepAlive > 500) {
                        uint8_t status = 0x02;
                        sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                        lastKeepAlive = millis();
                    }
                    if (fidoVerifyFingerprint()) {
                        biometricVerified = true;
                        break;
                    }
                    delay(50);
                }

                if (biometricCanceled) {
                    showDisplayMessage(1, "CANCELLED", "", 0);
                    uint8_t err = 0x2D;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
            }
            if (!biometricVerified) {
                uint8_t err = 0x2F;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
        } else {
            biometricVerified = true;
        }
        if (pinVerified && optionUP) pinTokens.userPresenceUsed(gaTokenKind);
        nextAssertionChannel = channel;
        nextAssertionStartedMs = millis();

        bool uvPerformed = pinVerified || (!AUTH_BUTTON_ONLY && clientRequestedUv && biometricVerified);
        bool includeCredBlob = credBlobRequested && storedCredBlobHex.length() > 0;
        uint8_t hmacEnc[64] = {0};
        size_t hmacEncLen = 0;
        if (extensionRequested &&
            !hmacSecretCompute(hmacShared, hmacSalts, hmacSaltsLen, storedPrivateKeyHex, uvPerformed, hmacEnc, hmacEncLen)) {
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        uint8_t blobBytes[MAX_CRED_BLOB_LEN] = {0};
        size_t blobLen = 0;
        if (includeCredBlob) {
            blobLen = storedCredBlobHex.length() / 2;
            if (blobLen > MAX_CRED_BLOB_LEN) blobLen = MAX_CRED_BLOB_LEN;
            fromHex(storedCredBlobHex, blobBytes, blobLen);
        }
        uint8_t extBuf[160];
        size_t extLen = buildAssertionExtensions(extBuf, sizeof(extBuf), hmacEnc, hmacEncLen, blobBytes, blobLen, includeCredBlob);
        uint8_t authData[37 + 160] = {0};

        mbedtls_md_context_t sha_ctx;
        mbedtls_md_init(&sha_ctx);
        mbedtls_md_setup(&sha_ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
        mbedtls_md_starts(&sha_ctx);
        mbedtls_md_update(&sha_ctx, (const unsigned char*)targetRpId, strlen(targetRpId));
        mbedtls_md_finish(&sha_ctx, authData);
        mbedtls_md_free(&sha_ctx);

        uint8_t flags = 0x00;
        if (optionUP || optionUV) { flags |= 0x01; }
        if (pinVerified || (!AUTH_BUTTON_ONLY && clientRequestedUv && biometricVerified)) { flags |= 0x04; }
        if (extLen > 0) { flags |= 0x80; }
        authData[32] = flags;

        uint32_t currentSignCount = advanceSignCount(credentialIdHex);

        authData[33] = (currentSignCount >> 24) & 0xFF;
        authData[34] = (currentSignCount >> 16) & 0xFF;
        authData[35] = (currentSignCount >> 8) & 0xFF;
        authData[36] = (currentSignCount) & 0xFF;

        memcpy(authData + 37, extBuf, extLen);
        size_t authLen = 37 + extLen;
        uint8_t signBuffer[37 + 160 + 32];
        memcpy(signBuffer, authData, authLen);
        memcpy(signBuffer + authLen, clientDataHash, 32);
        size_t signLen = authLen + 32;

        uint8_t* signatureASN1 = nullptr;
        size_t finalSigLen = 0;

        struct AsyncSignAuth {
            int alg; String pk; uint8_t* msg; size_t mLen;
            uint8_t** sig; size_t* sLen; volatile bool done; bool res;
        } sCtx = {storedAlgId, storedPrivateKeyHex, signBuffer, signLen, &signatureASN1, &finalSigLen, false, false};

        bool gaSignTaskRc = cryptoJobStart([](void* p){
            AsyncSignAuth* c = (AsyncSignAuth*)p;
            c->res = generateAlgSignature(c->alg, c->pk, c->msg, c->mLen, c->sig, c->sLen);
            c->done = true;
        }, &sCtx, "PQC_SignAuth", cryptoStackBytes(storedAlgId));
        if (!gaSignTaskRc) sCtx.done = true;

        unsigned long lastKeepAliveAuth = millis();
        unsigned long gaSignStart = millis();
        while (!sCtx.done) {
            if (millis() - lastKeepAliveAuth > 300) {
                uint8_t status = 0x01;
                sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                lastKeepAliveAuth = millis();
            }
            vTaskDelay(10 / portTICK_PERIOD_MS);
        }

        if (!sCtx.res) {
            memset(signBuffer, 0, sizeof(signBuffer));

            showDisplayMessage(1, "SIGN FAILED", "", 0);

            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        uint8_t* localRespBuf = (uint8_t*)malloc(8192);
        if (!localRespBuf) {
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(signatureASN1);
            free(responseBuffer);
            return;
        }
        memset(localRespBuf, 0, 8192);
        localRespBuf[0] = 0x00;

        CborEncoder localEncoder(&localRespBuf[1], 8191);

        bool includeLargeBlobKey = largeBlobKeyRequested && storedLargeBlobKeyHex.length() == 64;
        bool userInfoFull = pinVerified && matchedCreds.size() > 1;
        bool includeUserEntity = storedUserIdHex.length() > 0;

        size_t mapItems = 3;
        if (includeUserEntity) mapItems++;
        if (matchedCreds.size() > 1) mapItems++;
        if (includeLargeBlobKey) mapItems++;
        localEncoder.writeMapHeader(mapItems);

        localEncoder.writeUnsignedInt(0x01);
        localEncoder.writeMapHeader(2);
        localEncoder.writeTextString("id");
        localEncoder.writeByteString(binCredId, binCredLen);
        localEncoder.writeTextString("type");
        localEncoder.writeTextString("public-key");

        localEncoder.writeUnsignedInt(0x02);
        localEncoder.writeByteString(authData, authLen);

        localEncoder.writeUnsignedInt(0x03);
        localEncoder.writeByteString(signatureASN1, finalSigLen);

        if (includeUserEntity) {
            localEncoder.writeUnsignedInt(0x04);
            localEncoder.writeMapHeader(userInfoFull ? 3 : 1);
            localEncoder.writeTextString("id");
            uint8_t rawUserIdBytes[64];
            size_t parsedUserIdLen = storedUserIdHex.length() / 2;
            fromHex(storedUserIdHex, rawUserIdBytes, parsedUserIdLen);
            localEncoder.writeByteString(rawUserIdBytes, parsedUserIdLen);
            if (userInfoFull) {
                localEncoder.writeTextString("name");
                localEncoder.writeTextString(storedUserName.c_str());
                localEncoder.writeTextString("displayName");
                localEncoder.writeTextString(storedUserName.c_str());
            }
        }

        if (matchedCreds.size() > 1) {
            localEncoder.writeUnsignedInt(0x05);
            localEncoder.writeUnsignedInt(matchedCreds.size());
        }

        if (includeLargeBlobKey) {
            localEncoder.writeUnsignedInt(0x07);
            uint8_t rawLargeBlobKeyOut[32];
            fromHex(storedLargeBlobKeyHex, rawLargeBlobKeyOut, 32);
            localEncoder.writeByteString(rawLargeBlobKeyOut, 32);
            memset(rawLargeBlobKeyOut, 0, 32);
        }

        sendCtapResponse(channel, CTAPHID_CBOR, localRespBuf, 1 + localEncoder.getOffset());
        showDisplayMessage(1, "ASSERTION SUCCESS", "", 0);

        free(signatureASN1);
        free(localRespBuf);
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x06) {
        CborParser parser(data + 1, len - 1);
        uint8_t rootType;
        uint64_t rootElements;

        if (!parser.readTypeAndValue(rootType, rootElements) || rootType != 5) {
            uint8_t err = 0x11;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        uint8_t pinProtocol = 0;
        uint64_t subCommand = 0;
        uint8_t keyAgreement[64];
        size_t keyAgreementLen = 0;
        uint8_t pinAuth[32];
        size_t pinAuthLen = 0;
        uint8_t newPinEnc[64];
        size_t newPinEncLen = 0;
        uint8_t pinHashEnc[64];
        size_t pinHashEncLen = 0;
        uint64_t permissions = 0;
        char rpIdBuf[256] = {0};

        for (uint64_t i = 0; i < rootElements; i++) {
            uint8_t keyType;
            uint64_t mapKey;

            if (parser.readTypeAndValue(keyType, mapKey) && keyType == 0) {
                if (mapKey == 0x01) {
                    uint8_t valType; uint64_t val;
                    if (!parser.readTypeAndValue(valType, val)) parser.skipValue();
                    else pinProtocol = val;
                } else if (mapKey == 0x02) {
                    uint8_t valType;
                    if (!parser.readTypeAndValue(valType, subCommand)) parser.skipValue();
                } else if (mapKey == 0x03) {
                    keyAgreementLen = parseCoseKeyPubXY(parser, keyAgreement) ? 64 : 0;
                } else if (mapKey == 0x04) {
                    if (!parser.readByteString(pinAuth, sizeof(pinAuth), pinAuthLen)) {
                        parser.skipValue();
                    }
                } else if (mapKey == 0x05) {
                    if (!parser.readByteString(newPinEnc, sizeof(newPinEnc), newPinEncLen)) {
                        parser.skipValue();
                    }
                } else if (mapKey == 0x06) {
                    if (!parser.readByteString(pinHashEnc, sizeof(pinHashEnc), pinHashEncLen)) {
                        parser.skipValue();
                    }
                } else if (mapKey == 0x09) {
                    uint8_t valType;
                    if (!parser.readTypeAndValue(valType, permissions)) parser.skipValue();
                } else if (mapKey == 0x0A) {
                    if (!parser.readTextString(rpIdBuf, sizeof(rpIdBuf))) {
                        parser.skipValue();
                    }
                } else {
                    parser.skipValue();
                }
            } else {
                parser.skipValue();
            }
        }

        fidoLogf("PIN", "clientPin sub=0x%02X proto=%u keyAgreementLen=%u pinHashEncLen=%u perms=0x%llX", (unsigned)subCommand, (unsigned)pinProtocol, (unsigned)keyAgreementLen, (unsigned)pinHashEncLen, (unsigned long long)permissions);
        if (channel == FIDO_NFC_CHANNEL && subCommand != 1 && subCommand != 2 && subCommand != 5 && subCommand != 7 && subCommand != 9) {
            uint8_t err = CTAP2_ERR_NOT_ALLOWED;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        if (channel == FIDO_TUNNEL_CHANNEL && !ctapTunnelPinSubcommandAllowed(subCommand)) {
            uint8_t err = CTAP2_ERR_NOT_ALLOWED;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        responseBuffer[0] = 0x00;
        CborEncoder encoder(&responseBuffer[1], 8191);

        if (subCommand == 0x01) {
            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x03);
            int pinRetries = 8 - getFailedFidoPinAttempts();
            if (pinRetries < 0) pinRetries = 0;
            encoder.writeUnsignedInt((uint64_t)pinRetries);
        }

        else if (subCommand == 0x02) {
            static uint8_t sessionPublicKey[65];
            if (!sessionKeyValid) {
                if (!generateKeypairP256(sessionPrivateKey, sessionPublicKey)) {
                    uint8_t err = 0x7F;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
                sessionKeyValid = true;
            }
            const uint8_t *pubKey = sessionPublicKey;

            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x01);
            encoder.writeMapHeader(5);
            encoder.writeUnsignedInt(0x01); encoder.writeUnsignedInt(0x02);
            encoder.writeUnsignedInt(0x03); encoder.writeNegativeInt(-25);
            encoder.writeNegativeInt(-1); encoder.writeUnsignedInt(0x01);
            encoder.writeNegativeInt(-2); encoder.writeByteString(pubKey + 1, 32);
            encoder.writeNegativeInt(-3); encoder.writeByteString(pubKey + 33, 32);
        }

        else if (subCommand == 0x03) {
            if (isFidoPinSet()) {
                uint8_t err = CTAP2_ERR_NOT_ALLOWED;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (!sessionKeyValid || keyAgreementLen != 64 || newPinEncLen != 64 || pinAuthLen < 16 ||
                !fidoEcdhSharedSecret(sessionPrivateKey, keyAgreement, sessionSharedSecret)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            uint8_t expectedAuth[32];
            hmacSha256Raw(sessionSharedSecret, newPinEnc, newPinEncLen, expectedAuth);
            if (!constantTimeEquals(expectedAuth, pinAuth, 16)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            uint8_t paddedPin[64];
            if (!aesCbcZeroIvDecrypt(sessionSharedSecret, newPinEnc, 64, paddedPin)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            size_t pinLen = 0;
            while (pinLen < 64 && paddedPin[pinLen] != 0x00) pinLen++;
            if (pinLen >= 64) {
                memset(paddedPin, 0, sizeof(paddedPin));
                uint8_t err = 0x37;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            String decryptedPin;
            decryptedPin.reserve(pinLen);
            for (size_t i = 0; i < pinLen; i++) decryptedPin += (char)paddedPin[i];
            memset(paddedPin, 0, sizeof(paddedPin));

            bool created = createFidoPin(decryptedPin);
            decryptedPin = "";
            if (!created) {
                uint8_t err = 0x37;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            showDisplayMessage(1, "PIN SET", "", 0);
        }

        else if (subCommand == 0x04) {
            if (!isFidoPinSet()) {
                uint8_t err = CTAP2_ERR_PIN_NOT_SET;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (getFailedFidoPinAttempts() >= 8) {
                uint8_t err = 0x32;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (consecutivePinFailures >= 3) {
                uint8_t err = 0x34;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (!sessionKeyValid || keyAgreementLen != 64 || newPinEncLen != 64 || pinHashEncLen != 16 || pinAuthLen < 16 ||
                !fidoEcdhSharedSecret(sessionPrivateKey, keyAgreement, sessionSharedSecret)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            uint8_t authMsg[80];
            memcpy(authMsg, newPinEnc, 64);
            memcpy(authMsg + 64, pinHashEnc, 16);
            uint8_t expectedAuth[32];
            hmacSha256Raw(sessionSharedSecret, authMsg, sizeof(authMsg), expectedAuth);
            if (!constantTimeEquals(expectedAuth, pinAuth, 16)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            uint8_t processingStatus = 0x01;
            sendCtapResponse(channel, CTAPHID_KEEPALIVE, &processingStatus, 1);

            uint8_t oldPinHash[16];
            if (!aesCbcZeroIvDecrypt(sessionSharedSecret, pinHashEnc, 16, oldPinHash) ||
                !verifyFidoPinHashInternal(oldPinHash)) {
                uint8_t err = registerFidoPinFailure();
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            resetFailedFidoPinAttempts();
            consecutivePinFailures = 0;

            uint8_t paddedPin[64];
            if (!aesCbcZeroIvDecrypt(sessionSharedSecret, newPinEnc, 64, paddedPin)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            size_t pinLen = 0;
            while (pinLen < 64 && paddedPin[pinLen] != 0x00) pinLen++;
            if (pinLen >= 64) {
                memset(paddedPin, 0, sizeof(paddedPin));
                uint8_t err = 0x37;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            String decryptedNewPin;
            decryptedNewPin.reserve(pinLen);
            for (size_t i = 0; i < pinLen; i++) decryptedNewPin += (char)paddedPin[i];
            memset(paddedPin, 0, sizeof(paddedPin));

            pinTokens.invalidateAll();
            uint8_t changeError = 0x00;
            if (pinMatchesForcedChange(oldPinHash, decryptedNewPin)) {
                changeError = 0x37;
            } else {
                unsigned long changeStart = millis();
                PinChangeResult result = changePinWithKeepAlive(*this, channel, oldPinHash, decryptedNewPin);
                fidoLogf("PIN", "changePIN vault result=%d took=%lu ms", (int)result, millis() - changeStart);
                if (result == PIN_CHANGE_TOO_SHORT) {
                    changeError = 0x37;
                } else if (result == PIN_CHANGE_VAULT_NOT_MIGRATED) {
                    changeError = CTAP2_ERR_NOT_ALLOWED;
                    showDisplayMessage(2, "LOG IN VIA", "DASHBOARD FIRST", 0);
                } else if (result == PIN_CHANGE_FAILED) {
                    changeError = 0x7F;
                }
            }
            decryptedNewPin = "";
            memset(oldPinHash, 0, sizeof(oldPinHash));
            if (changeError != 0x00) {
                sendCtapResponse(channel, CTAPHID_CBOR, &changeError, 1);
                free(responseBuffer);
                return;
            }
            showDisplayMessage(1, "PIN CHANGED", "", 0);
        }

        else if (subCommand == 0x05) {
            if (!isFidoPinSet()) {
                uint8_t err = CTAP2_ERR_PIN_NOT_SET;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (getFailedFidoPinAttempts() >= 8) {
                uint8_t err = 0x32;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (consecutivePinFailures >= 3) {
                uint8_t err = 0x34;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (!sessionKeyValid || keyAgreementLen != 64 || pinHashEncLen != 16 ||
                !fidoEcdhSharedSecret(sessionPrivateKey, keyAgreement, sessionSharedSecret)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            uint8_t suppliedPinHash[16];
            if (!aesCbcZeroIvDecrypt(sessionSharedSecret, pinHashEnc, 16, suppliedPinHash) ||
                !verifyFidoPinHashInternal(suppliedPinHash)) {
                memset(suppliedPinHash, 0, sizeof(suppliedPinHash));
                uint8_t err = registerFidoPinFailure();
                fidoLogf("PIN", "token request rejected: pin hash mismatch (0x%02X)", err);
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            memset(suppliedPinHash, 0, sizeof(suppliedPinHash));
            resetFailedFidoPinAttempts();
            consecutivePinFailures = 0;
            if (getForcePinChange()) {
                uint8_t err = 0x31;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x02);
            uint8_t tokenRandom[32];
            esp_fill_random(tokenRandom, 32);
            uint8_t mockToken[32];
            memcpy(mockToken, pinTokens.issueLegacy(tokenRandom, millis()), 32);
            uint8_t encToken[32];
            if (!aesCbcZeroIvEncrypt(sessionSharedSecret, mockToken, 32, encToken)) {
                pinTokens.invalidateAll();
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            encoder.writeByteString(encToken, 32);
        }
        else if (subCommand == 0x07) {
#if AUTH_BUTTON_ONLY
            uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
#else
            if (getEnrolledFingerprintCount() <= 0) {
                uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            int uvLeft = MAX_FAILED_UV_ATTEMPTS - getFailedUvAttempts();
            if (uvLeft < 0) uvLeft = 0;
            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x05);
            encoder.writeUnsignedInt((uint64_t)uvLeft);
#endif
        }
        else if (subCommand == 0x06) {
#if AUTH_BUTTON_ONLY
            uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
#else
            if (getEnrolledFingerprintCount() <= 0) {
                uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (permissions == 0 || ((permissions & (PIN_PERM_MC | PIN_PERM_GA)) && rpIdBuf[0] == '\0')) {
                uint8_t err = 0x14;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (permissions & (PIN_PERM_BIO_ENROLL | PIN_PERM_CONFIG)) {
                uint8_t err = 0x40;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (!sessionKeyValid || keyAgreementLen != 64 ||
                !fidoEcdhSharedSecret(sessionPrivateKey, keyAgreement, sessionSharedSecret)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (getFailedUvAttempts() >= MAX_FAILED_UV_ATTEMPTS) {
                uint8_t err = 0x3C;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            FidoTouchGuard touchGuard;
            if (touchGuard.isRefused()) {
                uint8_t err = CTAP2_ERR_TOUCH_CONFLICT;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            showDisplayMessage(2, operationLabel("VERIFY USER"), rpIdBuf[0] ? String(rpIdBuf) : String(UI_PROMPT_VERIFY), 0);
            bool uvDone = false;
            bool uvCanceled = false;
            unsigned long uvStart = millis();
            unsigned long uvKeepAlive = 0;
            while (millis() - uvStart < 15000) {
                if (interrupted(channel)) {
                    uvCanceled = true;
                    break;
                }
                if (millis() - uvKeepAlive > 500) {
                    uint8_t status = 0x02;
                    sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                    uvKeepAlive = millis();
                }
                if (fidoVerifyFingerprint()) {
                    uvDone = true;
                    break;
                }
                if (getFailedUvAttempts() >= MAX_FAILED_UV_ATTEMPTS) break;
                delay(50);
            }
            fidoLogf("PIN", "uv token request: verified=%d canceled=%d", uvDone ? 1 : 0, uvCanceled ? 1 : 0);
            if (uvCanceled || !uvDone) {
                uint8_t err = uvCanceled ? 0x2D : (getFailedUvAttempts() >= MAX_FAILED_UV_ATTEMPTS ? 0x3C : 0x2F);
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            uint8_t tokenRandom[32];
            esp_fill_random(tokenRandom, 32);
            uint8_t rpHash[32];
            sha256Bytes((const uint8_t *)rpIdBuf, strlen(rpIdBuf), rpHash);
            uint8_t uvToken[32];
            memcpy(uvToken, pinTokens.issueScoped(tokenRandom, (uint8_t)(permissions & 0xFF), rpIdBuf[0] ? rpHash : nullptr, millis()), 32);
            uvPresencePending = true;
            uvPresenceChannel = channel;
            uvPresenceGrantedAt = millis();
            uint8_t uvEncToken[32];
            if (!aesCbcZeroIvEncrypt(sessionSharedSecret, uvToken, 32, uvEncToken)) {
                pinTokens.invalidateAll();
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            memset(uvToken, 0, sizeof(uvToken));
            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x02);
            encoder.writeByteString(uvEncToken, 32);
#endif
        }
        else if (subCommand == 0x09) {
            if (!isFidoPinSet()) {
                uint8_t err = CTAP2_ERR_PIN_NOT_SET;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (getFailedFidoPinAttempts() >= 8) {
                uint8_t err = 0x32;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (consecutivePinFailures >= 3) {
                uint8_t err = 0x34;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (permissions == 0 || ((permissions & (PIN_PERM_MC | PIN_PERM_GA)) && rpIdBuf[0] == '\0')) {
                uint8_t err = 0x14;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (!sessionKeyValid || keyAgreementLen != 64 || pinHashEncLen != 16 ||
                !fidoEcdhSharedSecret(sessionPrivateKey, keyAgreement, sessionSharedSecret)) {
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            uint8_t suppliedPinHash[16];
            if (!aesCbcZeroIvDecrypt(sessionSharedSecret, pinHashEnc, 16, suppliedPinHash) ||
                !verifyFidoPinHashInternal(suppliedPinHash)) {
                memset(suppliedPinHash, 0, sizeof(suppliedPinHash));
                uint8_t err = registerFidoPinFailure();
                fidoLogf("PIN", "token request rejected: pin hash mismatch (0x%02X)", err);
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            memset(suppliedPinHash, 0, sizeof(suppliedPinHash));
            resetFailedFidoPinAttempts();
            consecutivePinFailures = 0;
            if (getForcePinChange()) {
                uint8_t err = 0x37;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x02);
            uint8_t tokenRandom[32];
            esp_fill_random(tokenRandom, 32);
            uint8_t rpHash[32];
            sha256Bytes((const uint8_t *)rpIdBuf, strlen(rpIdBuf), rpHash);
            uint8_t mockToken[32];
            memcpy(mockToken, pinTokens.issueScoped(tokenRandom, (uint8_t)(permissions & 0xFF), rpIdBuf[0] ? rpHash : nullptr, millis()), 32);
            uint8_t encToken[32];
            if (!aesCbcZeroIvEncrypt(sessionSharedSecret, mockToken, 32, encToken)) {
                pinTokens.invalidateAll();
                uint8_t err = 0x30;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            encoder.writeByteString(encToken, 32);
        }
        else {
            uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x07) {
        if (channel == FIDO_BLE_CHANNEL || channel == FIDO_NFC_CHANNEL) {
            uint8_t err = CTAP2_ERR_TOUCH_CONFLICT;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        if (millis() - fidoPowerUpMillis > 10000UL) {
            uint8_t err = CTAP2_ERR_NOT_ALLOWED;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        FidoTouchGuard touchGuard;
        if (touchGuard.isRefused()) {
            uint8_t err = CTAP2_ERR_TOUCH_CONFLICT;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        showDisplayMessage(2, "RESET FIDO2", UI_PROMPT_TOUCH, 0);

        bool biometricVerified = false;
        bool biometricCanceled = false;
        unsigned long authStart = millis();
        unsigned long lastKeepAlive = 0;

        while (millis() - authStart < 15000) {
            if (interrupted(channel)) {
                biometricCanceled = true;
                break;
            }
            if (millis() - lastKeepAlive > 500) {
                uint8_t status = 0x02;
                sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                lastKeepAlive = millis();
            }
            if (fidoVerifyFingerprint(true)) {
                biometricVerified = true;
                break;
            }
            delay(50);
        }

        if (biometricCanceled) {
            showDisplayMessage(1, "CANCELLED", "", 0);
            uint8_t err = 0x2D;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        if (!biometricVerified) {
            showDisplayMessage(1, "TIMEOUT", "", 0);
            uint8_t err = CTAP2_ERR_NOT_ALLOWED;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        resetFido2System();
        bleShutdownAfterReset();
        pinTokens.invalidateAll();
        sessionKeyValid = false;
        uvPresencePending = false;

        if (largeBlobWriteBuffer) { free(largeBlobWriteBuffer); largeBlobWriteBuffer = nullptr; }
        largeBlobWriteBufferCapacity = 0;
        largeBlobExpectedTotalLen = 0;
        largeBlobReceivedLen = 0;

        responseBuffer[0] = CTAP2_OK;
        sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1);
        showDisplayMessage(1, "RESET SUCCESS", "", 0);
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x08) {
        if (!nextAssertionCreds.empty() &&
            (channel != nextAssertionChannel || millis() - nextAssertionStartedMs > NEXT_ASSERTION_WINDOW_MS)) {
            clearNextAssertion();
            uint8_t err = CTAP2_ERR_NOT_ALLOWED;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        if (nextAssertionIdx >= nextAssertionCreds.size()) {
            uint8_t err = 0x2C;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        String credentialIdHex = nextAssertionCreds[nextAssertionIdx];
        nextAssertionIdx++;
        nextAssertionStartedMs = millis();

        String storedRpId, storedUserIdHex, storedUserName, storedPrivateKeyHex;
        int storedAlgId;
        int storedCredProtect = 1;
        String storedLargeBlobKeyHex = "";
        String storedCredBlobHex = "";

        uint8_t binCredId[256];
        size_t binCredLen = credentialIdHex.length() / 2;
        fromHex(credentialIdHex, binCredId, binCredLen);

        if (!unwrapStatelessCredential(binCredId, binCredLen, nextAssertionRpId, storedUserIdHex, storedUserName,
                                storedPrivateKeyHex, storedAlgId)) {
            if (!getPasskeyRecord(credentialIdHex, storedRpId, storedUserIdHex, storedUserName, storedPrivateKeyHex, storedAlgId, storedCredProtect, storedLargeBlobKeyHex, storedCredBlobHex)) {
                uint8_t err = 0x2E;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
        } else {
            storedRpId = nextAssertionRpId;
            if (storedUserName.length() == 0) storedUserName = "Stateless User";
            storedUserIdHex = "";
        }

        bool nextIncludeCredBlob = nextAssertionCredBlobReq && storedCredBlobHex.length() > 0;
        uint8_t hmacEnc[64] = {0};
        size_t hmacEncLen = 0;
        if (nextAssertionExtReq && nextAssertionSaltsLen > 0 &&
            !hmacSecretCompute(nextAssertionShared, nextAssertionSalts, nextAssertionSaltsLen, storedPrivateKeyHex, nextAssertionOptionUV, hmacEnc, hmacEncLen)) {
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        uint8_t blobBytes[MAX_CRED_BLOB_LEN] = {0};
        size_t blobLen = 0;
        if (nextIncludeCredBlob) {
            blobLen = storedCredBlobHex.length() / 2;
            if (blobLen > MAX_CRED_BLOB_LEN) blobLen = MAX_CRED_BLOB_LEN;
            fromHex(storedCredBlobHex, blobBytes, blobLen);
        }
        uint8_t extBuf[160];
        size_t extLen = buildAssertionExtensions(extBuf, sizeof(extBuf), hmacEnc, hmacEncLen, blobBytes, blobLen, nextIncludeCredBlob);
        uint8_t authData[37 + 160] = {0};
        mbedtls_md_context_t sha_ctx;
        mbedtls_md_init(&sha_ctx);
        mbedtls_md_setup(&sha_ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
        mbedtls_md_starts(&sha_ctx);
        mbedtls_md_update(&sha_ctx, (const unsigned char*)nextAssertionRpId.c_str(), nextAssertionRpId.length());
        mbedtls_md_finish(&sha_ctx, authData);
        mbedtls_md_free(&sha_ctx);

        uint8_t flags = 0x01;
        if (nextAssertionOptionUV) flags |= 0x04;
        if (extLen > 0) flags |= 0x80;
        authData[32] = flags;

        uint32_t currentSignCount = advanceSignCount(credentialIdHex);

        authData[33] = (currentSignCount >> 24) & 0xFF;
        authData[34] = (currentSignCount >> 16) & 0xFF;
        authData[35] = (currentSignCount >> 8) & 0xFF;
        authData[36] = (currentSignCount) & 0xFF;

        memcpy(authData + 37, extBuf, extLen);
        size_t authLen = 37 + extLen;
        uint8_t signBuffer[37 + 160 + 32];
        memcpy(signBuffer, authData, authLen);
        memcpy(signBuffer + authLen, nextAssertionClientHash, 32);
        size_t signLen = authLen + 32;

        uint8_t* signatureASN1 = nullptr;
        size_t finalSigLen = 0;

        struct AsyncSignAuth {
            int alg; String pk; uint8_t* msg; size_t mLen;
            uint8_t** sig; size_t* sLen; volatile bool done; bool res;
        } sCtx = {storedAlgId, storedPrivateKeyHex, signBuffer, signLen, &signatureASN1, &finalSigLen, false, false};

        bool gnaSignTaskRc = cryptoJobStart([](void* p){
            AsyncSignAuth* c = (AsyncSignAuth*)p;
            c->res = generateAlgSignature(c->alg, c->pk, c->msg, c->mLen, c->sig, c->sLen);
            c->done = true;
        }, &sCtx, "PQC_SignAuthNext", cryptoStackBytes(storedAlgId));
        if (!gnaSignTaskRc) sCtx.done = true;

        unsigned long lastKeepAliveAuth = millis();
        unsigned long gnaSignStart = millis();
        while (!sCtx.done) {
            if (millis() - lastKeepAliveAuth > 300) {
                uint8_t status = 0x01;
                sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                lastKeepAliveAuth = millis();
            }
            vTaskDelay(10 / portTICK_PERIOD_MS);
        }

        if (!sCtx.res) {
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        uint8_t* localRespBuf = (uint8_t*)malloc(8192);
        if (!localRespBuf) {
            uint8_t err = 0x01;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(signatureASN1);
            free(responseBuffer);
            return;
        }
        memset(localRespBuf, 0, 8192);
        localRespBuf[0] = 0x00;

        bool includeLargeBlobKey = nextAssertionLargeBlobReq && storedLargeBlobKeyHex.length() == 64;
        bool userInfoFull = nextAssertionFullUser;
        bool includeUserEntity = storedUserIdHex.length() > 0;

        CborEncoder localEncoder(&localRespBuf[1], 8191);
        size_t mapItems = 3;
        if (includeUserEntity) mapItems++;
        if (includeLargeBlobKey) mapItems++;
        localEncoder.writeMapHeader(mapItems);

        localEncoder.writeUnsignedInt(0x01);
        localEncoder.writeMapHeader(2);
        localEncoder.writeTextString("id");
        localEncoder.writeByteString(binCredId, binCredLen);
        localEncoder.writeTextString("type");
        localEncoder.writeTextString("public-key");

        localEncoder.writeUnsignedInt(0x02);
        localEncoder.writeByteString(authData, authLen);

        localEncoder.writeUnsignedInt(0x03);
        localEncoder.writeByteString(signatureASN1, finalSigLen);

        if (includeUserEntity) {
            localEncoder.writeUnsignedInt(0x04);
            localEncoder.writeMapHeader(userInfoFull ? 3 : 1);
            localEncoder.writeTextString("id");
            uint8_t rawUserIdBytes[64];
            size_t parsedUserIdLen = storedUserIdHex.length() / 2;
            fromHex(storedUserIdHex, rawUserIdBytes, parsedUserIdLen);
            localEncoder.writeByteString(rawUserIdBytes, parsedUserIdLen);
            if (userInfoFull) {
                localEncoder.writeTextString("name");
                localEncoder.writeTextString(storedUserName.c_str());
                localEncoder.writeTextString("displayName");
                localEncoder.writeTextString(storedUserName.c_str());
            }
        }

        if (includeLargeBlobKey) {
            localEncoder.writeUnsignedInt(0x07);
            uint8_t rawLargeBlobKeyOut[32];
            fromHex(storedLargeBlobKeyHex, rawLargeBlobKeyOut, 32);
            localEncoder.writeByteString(rawLargeBlobKeyOut, 32);
            memset(rawLargeBlobKeyOut, 0, 32);
        }

        sendCtapResponse(channel, CTAPHID_CBOR, localRespBuf, 1 + localEncoder.getOffset());
        free(signatureASN1);
        free(localRespBuf);
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x0C) {
        CborParser parser(data + 1, len - 1);
        uint8_t rootType;
        uint64_t rootElements;

        if (!parser.readTypeAndValue(rootType, rootElements) || rootType != 5) {
            uint8_t err = 0x12;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        bool hasGet = false;
        uint64_t requestedGetLen = 0;

        static const size_t MAX_FRAGMENT_LEN = 1200;
        uint8_t setFragment[MAX_FRAGMENT_LEN];
        size_t setFragmentLen = 0;
        bool hasSet = false;

        uint64_t fragmentOffset = 0;
        bool hasLength = false;
        uint64_t declaredTotalLength = 0;
        uint8_t blobPinParam[32] = {0};
        size_t blobPinParamLen = 0;
        uint64_t blobPinProtocol = 0;

        for (uint64_t i = 0; i < rootElements; i++) {
            uint8_t keyType;
            uint64_t mapKey;
            if (!parser.readTypeAndValue(keyType, mapKey) || keyType != 0) {
                parser.skipValue();
                continue;
            }

            if (mapKey == 0x01) {
                uint8_t t; uint64_t v;
                if (parser.readTypeAndValue(t, v) && t == 0) { hasGet = true; requestedGetLen = v; }
                else { parser.skipValue(); }
            }
            else if (mapKey == 0x02) {
                if (parser.readByteString(setFragment, sizeof(setFragment), setFragmentLen)) {
                    hasSet = true;
                } else { parser.skipValue(); }
            }
            else if (mapKey == 0x03) {
                uint8_t t; uint64_t v;
                if (parser.readTypeAndValue(t, v) && t == 0) { fragmentOffset = v; }
                else { parser.skipValue(); }
            }
            else if (mapKey == 0x04) {
                uint8_t t; uint64_t v;
                if (parser.readTypeAndValue(t, v) && t == 0) { hasLength = true; declaredTotalLength = v; }
                else { parser.skipValue(); }
            }
            else if (mapKey == 0x05) {
                if (!parser.readByteString(blobPinParam, sizeof(blobPinParam), blobPinParamLen)) { parser.skipValue(); }
            }
            else if (mapKey == 0x06) {
                uint8_t t; uint64_t v;
                if (parser.readTypeAndValue(t, v) && t == 0) { blobPinProtocol = v; }
                else { parser.skipValue(); }
            }
            else {
                parser.skipValue();
            }
        }

        if (hasGet) {
            if (requestedGetLen == 0 || requestedGetLen > MAX_FRAGMENT_LEN) {
                uint8_t err = 0x0A;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            static const uint8_t emptyLargeBlobArray[17] = {
                0x80, 0x76, 0xbe, 0x8b, 0x52, 0x8d, 0x00, 0x75,
                0xf7, 0xaa, 0xe9, 0x8d, 0x6f, 0xa5, 0x7a, 0x6d, 0x3c
            };

            uint8_t* stored = nullptr;
            size_t storedLen = 0;
            bool haveStored = getLargeBlobArray(&stored, storedLen);
            if (!haveStored || storedLen == 0) {
                if (stored) free(stored);
                stored = (uint8_t*)malloc(sizeof(emptyLargeBlobArray));
                if (!stored) {
                    uint8_t err = 0x01;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
                memcpy(stored, emptyLargeBlobArray, sizeof(emptyLargeBlobArray));
                storedLen = sizeof(emptyLargeBlobArray);
            }

            size_t fragLen = 0;
            if (fragmentOffset < storedLen) {
                fragLen = storedLen - fragmentOffset;
                if (fragLen > requestedGetLen) fragLen = requestedGetLen;
            }

            responseBuffer[0] = 0x00;
            CborEncoder encoder(&responseBuffer[1], 8191);
            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x01);
            encoder.writeByteString(stored + fragmentOffset, fragLen);

            free(stored);
            sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
            free(responseBuffer);
            return;
        }

        if (hasSet) {
            if (isFidoPinSet() || (!AUTH_BUTTON_ONLY && getEnrolledFingerprintCount() > 0)) {
                uint8_t authError = 0x00;
                if (blobPinParamLen == 0) {
                    authError = 0x36;
                } else if (blobPinProtocol != 1) {
                    authError = blobPinProtocol == 0 ? 0x14 : 0x02;
                } else {
                    uint8_t message[32 + 2 + 4 + 32];
                    memset(message, 0xFF, 32);
                    message[32] = 0x0C;
                    message[33] = 0x00;
                    for (int i = 0; i < 4; i++) message[34 + i] = (uint8_t)(fragmentOffset >> (8 * i));
                    sha256Bytes(setFragment, setFragmentLen, message + 38);
                    if (verifyTokenParam(message, sizeof(message), blobPinParam, blobPinParamLen, PIN_PERM_LARGE_BLOB) == PIN_TOKEN_NONE) {
                        authError = 0x33;
                    }
                }
                if (authError != 0x00) {
                    sendCtapResponse(channel, CTAPHID_CBOR, &authError, 1);
                    free(responseBuffer);
                    return;
                }
            }
            if (fragmentOffset != 0 && largeBlobWriteBuffer &&
                (channel != largeBlobChannel || millis() - largeBlobLastMs > LARGE_BLOB_WINDOW_MS)) {
                free(largeBlobWriteBuffer);
                largeBlobWriteBuffer = nullptr;
                largeBlobWriteBufferCapacity = 0;
                largeBlobExpectedTotalLen = 0;
                largeBlobReceivedLen = 0;
            }
            largeBlobChannel = channel;
            largeBlobLastMs = millis();
            if (fragmentOffset == 0) {
                if (!hasLength || declaredTotalLength == 0 || declaredTotalLength > MAX_LARGE_BLOB_ARRAY) {
                    uint8_t err = 0x0A;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }

                FidoTouchGuard touchGuard;
                if (touchGuard.isRefused()) {
                    uint8_t err = CTAP2_ERR_TOUCH_CONFLICT;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
                showDisplayMessage(2, operationLabel("WRITE BLOB"), UI_PROMPT_VERIFY, 0);
                if (!fidoVerifyFingerprint()) {
                    showDisplayMessage(1, "VERIFICATION FAILED", "", 1500);
                    uint8_t err = 0x2F;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }

                if (largeBlobWriteBuffer) { free(largeBlobWriteBuffer); largeBlobWriteBuffer = nullptr; }
                largeBlobWriteBuffer = (uint8_t*)malloc(declaredTotalLength);
                if (!largeBlobWriteBuffer) {
                    uint8_t err = 0x01;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
                largeBlobWriteBufferCapacity = declaredTotalLength;
                largeBlobExpectedTotalLen = declaredTotalLength;
                largeBlobReceivedLen = 0;
            }

            if (!largeBlobWriteBuffer || fragmentOffset != largeBlobReceivedLen ||
                fragmentOffset + setFragmentLen > largeBlobWriteBufferCapacity) {
                if (largeBlobWriteBuffer) { free(largeBlobWriteBuffer); largeBlobWriteBuffer = nullptr; }
                largeBlobWriteBufferCapacity = 0;
                largeBlobExpectedTotalLen = 0;
                largeBlobReceivedLen = 0;

                uint8_t err = 0x0A;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            memcpy(largeBlobWriteBuffer + fragmentOffset, setFragment, setFragmentLen);
            largeBlobReceivedLen += setFragmentLen;

            if (largeBlobReceivedLen < largeBlobExpectedTotalLen) {
                responseBuffer[0] = 0x00;
                CborEncoder encoder(&responseBuffer[1], 8191);
                encoder.writeMapHeader(0);
                sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
                free(responseBuffer);
                return;
            }

            bool integrityOk = false;
            if (largeBlobExpectedTotalLen >= 17) {
                size_t contentLen = largeBlobExpectedTotalLen - 16;
                uint8_t computedHash[32];
                mbedtls_md_context_t md_ctx;
                mbedtls_md_init(&md_ctx);
                mbedtls_md_setup(&md_ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
                mbedtls_md_starts(&md_ctx);
                mbedtls_md_update(&md_ctx, largeBlobWriteBuffer, contentLen);
                mbedtls_md_finish(&md_ctx, computedHash);
                mbedtls_md_free(&md_ctx);

                integrityOk = constantTimeEquals(computedHash, largeBlobWriteBuffer + contentLen, 16);
            }

            if (!integrityOk) {
                free(largeBlobWriteBuffer);
                largeBlobWriteBuffer = nullptr;
                largeBlobWriteBufferCapacity = 0;
                largeBlobExpectedTotalLen = 0;
                largeBlobReceivedLen = 0;

                uint8_t err = 0x33;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            bool saveOk = setLargeBlobArray(largeBlobWriteBuffer, largeBlobExpectedTotalLen);
            free(largeBlobWriteBuffer);
            largeBlobWriteBuffer = nullptr;
            largeBlobWriteBufferCapacity = 0;
            largeBlobExpectedTotalLen = 0;
            largeBlobReceivedLen = 0;

            if (!saveOk) {
                uint8_t err = 0x01;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            showDisplayMessage(1, "BLOB SAVED", "", 1500);
            responseBuffer[0] = 0x00;
            CborEncoder encoder(&responseBuffer[1], 8191);
            encoder.writeMapHeader(0);
            sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
            free(responseBuffer);
            return;
        }

        uint8_t err = 0x0A;
        sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x0A || ctap2Cmd == 0x41) {
        CborParser parser(data + 1, len - 1);
        uint8_t rootType;
        uint64_t rootElements;

        if (!parser.readTypeAndValue(rootType, rootElements) || rootType != 5) {
            uint8_t err = 0x11;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        uint64_t subCommand = 0;
        uint8_t targetRpIdHash[32] = {0};
        size_t targetRpIdHashLen = 0;
        uint8_t targetCredId[64] = {0};
        size_t targetCredIdLen = 0;
        size_t cmParamStart = 0, cmParamEnd = 0;
        bool cmHasParams = false;
        uint64_t cmProtocol = 0;
        uint8_t cmPinParam[32] = {0};
        size_t cmPinParamLen = 0;
        bool cmPinParamPresent = false;

        for (uint64_t i = 0; i < rootElements; i++) {
            uint8_t keyType;
            uint64_t mapKey;
            if (!parser.readTypeAndValue(keyType, mapKey) || keyType != 0) {
                parser.skipValue();
                continue;
            }

            size_t cmValueStart = parser.getOffset();
            if (mapKey == 0x01) {
                uint8_t valType;
                parser.readTypeAndValue(valType, subCommand);
            } else if (mapKey == 0x02) {
                uint8_t subType; uint64_t subElements;
                if (parser.readTypeAndValue(subType, subElements) && subType == 5) {
                    for (uint64_t j = 0; j < subElements; j++) {
                        uint8_t paramKeyType; uint64_t paramKey;
                        if (parser.readTypeAndValue(paramKeyType, paramKey) && paramKeyType == 0) {
                            if (paramKey == 0x01) {
                                parser.readByteString(targetRpIdHash, sizeof(targetRpIdHash), targetRpIdHashLen);
                            } else if (paramKey == 0x02) {
                                uint8_t credMapType; uint64_t credMapElem;
                                if (parser.readTypeAndValue(credMapType, credMapElem) && credMapType == 5) {
                                    for (uint64_t k = 0; k < credMapElem; k++) {
                                        char keyStr[16] = {0};
                                        if (parser.readTextString(keyStr, sizeof(keyStr))) {
                                            if (strcmp(keyStr, "id") == 0) {
                                                parser.readByteString(targetCredId, sizeof(targetCredId), targetCredIdLen);
                                            } else { parser.skipValue(); }
                                        } else { parser.skipValue(); }
                                    }
                                } else { parser.skipValue(); }
                            } else { parser.skipValue(); }
                        } else { parser.skipValue(); }
                    }
                } else { parser.skipValue(); }
            } else if (mapKey == 0x03) {
                uint8_t pvType; uint64_t pvVal;
                if (parser.readTypeAndValue(pvType, pvVal) && pvType == 0) cmProtocol = pvVal;
                else parser.skipValue();
            } else if (mapKey == 0x04) {
                cmPinParamPresent = true;
                if (!parser.readByteString(cmPinParam, sizeof(cmPinParam), cmPinParamLen)) {
                    parser.skipValue();
                    cmPinParamLen = sizeof(cmPinParam) + 1;
                }
            } else {
                parser.skipValue();
            }
            if (mapKey == 0x02) {
                cmParamStart = cmValueStart;
                cmParamEnd = parser.getOffset();
                cmHasParams = true;
            }
        }

        bool cmNeedsAuth = (subCommand == 0x01 || subCommand == 0x02 || subCommand == 0x04 || subCommand == 0x06 || subCommand == 0x07);
        if (cmNeedsAuth) {
            uint8_t authErr = 0;
            if (getFailedFidoPinAttempts() >= 8) authErr = 0x32;
            else if (consecutivePinFailures >= 3) authErr = 0x34;
            else if (!cmPinParamPresent) authErr = isFidoPinSet() ? 0x36 : 0x35;
            else if (!isFidoPinSet() && !pinTokens.anyValid(millis())) authErr = 0x35;
            else if (cmProtocol != 1) authErr = 0x33;
            else {
                uint8_t cmMsg[256];
                size_t cmMsgLen = 0;
                cmMsg[cmMsgLen++] = (uint8_t)subCommand;
                bool usesParams = (subCommand == 0x04 || subCommand == 0x06 || subCommand == 0x07);
                if (usesParams && cmHasParams) {
                    size_t paramLen = cmParamEnd - cmParamStart;
                    if (paramLen > sizeof(cmMsg) - 1) authErr = 0x33;
                    else {
                        memcpy(cmMsg + cmMsgLen, data + 1 + cmParamStart, paramLen);
                        cmMsgLen += paramLen;
                    }
                }
                if (authErr == 0) {
                    uint8_t scopeHash[32] = {0};
                    const uint8_t *scope = nullptr;
                    bool unboundOnly = (subCommand == 0x01 || subCommand == 0x02);
                    if (subCommand == 0x04 && targetRpIdHashLen == 32) {
                        scope = targetRpIdHash;
                    } else if (subCommand == 0x06 || subCommand == 0x07) {
                        String storedRp, uid, userName, privateKey;
                        int algId = 0;
                        if (getPasskeyRecord(toHex(targetCredId, targetCredIdLen), storedRp, uid, userName, privateKey, algId)) {
                            sha256Bytes((const uint8_t *)storedRp.c_str(), storedRp.length(), scopeHash);
                        }
                        secureWipe(privateKey);
                        scope = scopeHash;
                    }
                    bool tagRecognised = false;
                    if (verifyTokenParam(cmMsg, cmMsgLen, cmPinParam, cmPinParamLen, PIN_PERM_CM, scope, unboundOnly, &tagRecognised) != PIN_TOKEN_NONE) {
                        consecutivePinFailures = 0;
                    } else if (tagRecognised) {
                        authErr = 0x33;
                    } else {
                        uint8_t failCode = registerFidoPinFailure(false);
                        authErr = (failCode == 0x31) ? 0x33 : failCode;
                    }
                }
            }
            if (authErr != 0) {
                fidoLogf("CM", "credMgmt sub=0x%02X rejected: 0x%02X", (unsigned)subCommand, authErr);
                sendCtapResponse(channel, CTAPHID_CBOR, &authErr, 1);
                free(responseBuffer);
                return;
            }
        }

        responseBuffer[0] = CTAP2_OK;
        CborEncoder encoder(&responseBuffer[1], 8191);

        if (subCommand == 0x01) {
            std::vector<String> allCreds = getAllStoredCredentialIds();
            encoder.writeMapHeader(2);
            encoder.writeUnsignedInt(0x01);
            encoder.writeUnsignedInt(allCreds.size());
            encoder.writeUnsignedInt(0x02);
            encoder.writeUnsignedInt(1000 - allCreds.size());
        }

        else if (subCommand == 0x02) {
            enumRpList = getAllStoredRpIds();
            enumRpIdx = 0;

            if (enumRpList.empty()) {
                uint8_t err = 0x2E;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            enumRpActive = true;
            enumChannel = channel;
            enumStartedMs = millis();
            String currentRp = enumRpList[enumRpIdx++];
            uint8_t rpHash[32];
            mbedtls_md_context_t sha_ctx;
            mbedtls_md_init(&sha_ctx);
            mbedtls_md_setup(&sha_ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
            mbedtls_md_starts(&sha_ctx);
            mbedtls_md_update(&sha_ctx, (const unsigned char*)currentRp.c_str(), currentRp.length());
            mbedtls_md_finish(&sha_ctx, rpHash);
            mbedtls_md_free(&sha_ctx);

            encoder.writeMapHeader(3);
            encoder.writeUnsignedInt(0x03);
            encoder.writeMapHeader(1);
            encoder.writeTextString("id");
            encoder.writeTextString(currentRp.c_str());

            encoder.writeUnsignedInt(0x04);
            encoder.writeByteString(rpHash, 32);

            encoder.writeUnsignedInt(0x05);
            encoder.writeUnsignedInt(enumRpList.size());
        }

        else if (subCommand == 0x03) {
            if (!enumerationUsable(enumRpActive, channel)) {
                uint8_t err = CTAP2_ERR_NOT_ALLOWED;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            enumStartedMs = millis();
            if (enumRpIdx >= enumRpList.size()) {
                uint8_t err = 0x2E;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            String currentRp = enumRpList[enumRpIdx++];
            uint8_t rpHash[32];
            mbedtls_md_context_t sha_ctx;
            mbedtls_md_init(&sha_ctx);
            mbedtls_md_setup(&sha_ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
            mbedtls_md_starts(&sha_ctx);
            mbedtls_md_update(&sha_ctx, (const unsigned char*)currentRp.c_str(), currentRp.length());
            mbedtls_md_finish(&sha_ctx, rpHash);
            mbedtls_md_free(&sha_ctx);

            encoder.writeMapHeader(2);
            encoder.writeUnsignedInt(0x03);
            encoder.writeMapHeader(1);
            encoder.writeTextString("id");
            encoder.writeTextString(currentRp.c_str());

            encoder.writeUnsignedInt(0x04);
            encoder.writeByteString(rpHash, 32);
        }

        else if (subCommand == 0x04) {
            enumCredList.clear();
            enumCredIdx = 0;

            std::vector<String> allCreds = getAllStoredCredentialIds();
            for (const String &credHex : allCreds) {
                String rpId, userIdHex, userName, privKeyHex;
                int algId;
                int credProtectLevel = 1;
                String largeBlobKeyHex;
                if (getPasskeyRecord(credHex, rpId, userIdHex, userName, privKeyHex, algId, credProtectLevel, largeBlobKeyHex)) {
                    uint8_t rpHash[32];
                    mbedtls_md_context_t sha_ctx;
                    mbedtls_md_init(&sha_ctx);
                    mbedtls_md_setup(&sha_ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 0);
                    mbedtls_md_starts(&sha_ctx);
                    mbedtls_md_update(&sha_ctx, (const unsigned char*)rpId.c_str(), rpId.length());
                    mbedtls_md_finish(&sha_ctx, rpHash);
                    mbedtls_md_free(&sha_ctx);

                    if (constantTimeEquals(rpHash, targetRpIdHash, 32)) {
                        enumCredList.push_back(credHex);
                    }
                }
            }

            if (enumCredList.empty()) {
                uint8_t err = 0x2E;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            enumCredActive = true;
            enumChannel = channel;
            enumStartedMs = millis();

            String credHex = enumCredList[enumCredIdx++];
            String rpId, userIdHex, userName, privKeyHex;
            int algId;
            int credProtectLevel = 1;
            String largeBlobKeyHex;
            getPasskeyRecord(credHex, rpId, userIdHex, userName, privKeyHex, algId, credProtectLevel, largeBlobKeyHex);

            uint8_t binCredId[64];
            size_t credLen = credHex.length() / 2;
            fromHex(credHex, binCredId, credLen);

            uint8_t binUserId[64];
            size_t userLen = userIdHex.length() / 2;
            fromHex(userIdHex, binUserId, userLen);

            uint8_t credPub[64];
            size_t credPubLen = 0;
            bool hasCredPub = deriveCredentialPublicKey(algId, privKeyHex, credPub, credPubLen);
            encoder.writeMapHeader(hasCredPub ? 5 : 4);
            encoder.writeUnsignedInt(0x06);
            encoder.writeMapHeader(2);
            encoder.writeTextString("id");
            encoder.writeByteString(binUserId, userLen);
            encoder.writeTextString("name");
            encoder.writeTextString(userName.c_str());

            encoder.writeUnsignedInt(0x07);
            encoder.writeMapHeader(2);
            encoder.writeTextString("id");
            encoder.writeByteString(binCredId, credLen);
            encoder.writeTextString("type");
            encoder.writeTextString("public-key");

            if (hasCredPub) {
                encoder.writeUnsignedInt(0x08);
                writeCosePublicKey(encoder, algId, credPub, credPubLen);
            }

            encoder.writeUnsignedInt(0x09);
            encoder.writeUnsignedInt(enumCredList.size());

            encoder.writeUnsignedInt(0x0A);
            encoder.writeUnsignedInt(credProtectLevel);
        }

        else if (subCommand == 0x05) {
            if (!enumerationUsable(enumCredActive, channel)) {
                uint8_t err = CTAP2_ERR_NOT_ALLOWED;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            enumStartedMs = millis();
            if (enumCredIdx >= enumCredList.size()) {
                uint8_t err = 0x2E;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            String credHex = enumCredList[enumCredIdx++];
            String rpId, userIdHex, userName, privKeyHex;
            int algId;
            int credProtectLevel = 1;
            String largeBlobKeyHex;
            getPasskeyRecord(credHex, rpId, userIdHex, userName, privKeyHex, algId, credProtectLevel, largeBlobKeyHex);

            uint8_t binCredId[64];
            size_t credLen = credHex.length() / 2;
            fromHex(credHex, binCredId, credLen);

            uint8_t binUserId[64];
            size_t userLen = userIdHex.length() / 2;
            fromHex(userIdHex, binUserId, userLen);

            uint8_t credPub[64];
            size_t credPubLen = 0;
            bool hasCredPub = deriveCredentialPublicKey(algId, privKeyHex, credPub, credPubLen);
            encoder.writeMapHeader(hasCredPub ? 4 : 3);
            encoder.writeUnsignedInt(0x06);
            encoder.writeMapHeader(2);
            encoder.writeTextString("id");
            encoder.writeByteString(binUserId, userLen);
            encoder.writeTextString("name");
            encoder.writeTextString(userName.c_str());

            encoder.writeUnsignedInt(0x07);
            encoder.writeMapHeader(2);
            encoder.writeTextString("id");
            encoder.writeByteString(binCredId, credLen);
            encoder.writeTextString("type");
            encoder.writeTextString("public-key");

            if (hasCredPub) {
                encoder.writeUnsignedInt(0x08);
                writeCosePublicKey(encoder, algId, credPub, credPubLen);
            }

            encoder.writeUnsignedInt(0x0A);
            encoder.writeUnsignedInt(credProtectLevel);
        }

        else if (subCommand == 0x06) {
            String credHex = toHex(targetCredId, targetCredIdLen);
            if (deletePasskeyRecord(credHex)) {
                encoder.writeMapHeader(0);
            } else {
                uint8_t err = 0x2E;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
        }
        else {
            uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x0D) {
        CborParser parser(data + 1, len - 1);
        uint8_t rootType; uint64_t rootElements;

        if (!parser.readTypeAndValue(rootType, rootElements) || rootType != 5) {
            uint8_t err = 0x11;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        uint64_t subCommand = 0;
        uint64_t newMinPinLength = 0;
        bool haveNewMinPinLength = false;
        bool forceChangePin = false;
        size_t subParamsStart = 0;
        size_t subParamsEnd = 0;
        uint64_t pinUvAuthProtocol = 0;
        uint8_t pinUvAuthParam[32] = {0};
        size_t pinUvAuthParamLen = 0;

        for (uint64_t i = 0; i < rootElements; i++) {
            uint8_t keyType; uint64_t mapKey;
            if (parser.readTypeAndValue(keyType, mapKey) && keyType == 0) {
                if (mapKey == 0x01) {
                    uint8_t valType; parser.readTypeAndValue(valType, subCommand);
                } else if (mapKey == 0x02) {
                    subParamsStart = parser.getOffset();
                    uint8_t subType; uint64_t subElem;
                    if (parser.readTypeAndValue(subType, subElem) && subType == 5) {
                        for (uint64_t j = 0; j < subElem; j++) {
                            uint8_t pKeyType; uint64_t pMapKey;
                            if (parser.readTypeAndValue(pKeyType, pMapKey) && pKeyType == 0) {
                                if (pMapKey == 0x01) {
                                    uint8_t valType;
                                    haveNewMinPinLength = parser.readTypeAndValue(valType, newMinPinLength) && valType == 0;
                                } else if (pMapKey == 0x03) {
                                    uint8_t valType; uint64_t flag = 0;
                                    forceChangePin = parser.readTypeAndValue(valType, flag) && valType == 7 && flag == 21;
                                } else { parser.skipValue(); }
                            } else { parser.skipValue(); }
                        }
                    } else { parser.skipValue(); }
                    subParamsEnd = parser.getOffset();
                } else if (mapKey == 0x03) {
                    uint8_t valType; parser.readTypeAndValue(valType, pinUvAuthProtocol);
                } else if (mapKey == 0x04) {
                    if (!parser.readByteString(pinUvAuthParam, sizeof(pinUvAuthParam), pinUvAuthParamLen)) {
                        parser.skipValue();
                    }
                } else { parser.skipValue(); }
            } else { parser.skipValue(); }
        }

        bool deviceProtected = isFidoPinSet() || (!AUTH_BUTTON_ONLY && getEnrolledFingerprintCount() > 0);
        uint8_t configError = 0x00;
        if (deviceProtected) {
            if (pinUvAuthParamLen == 0) {
                configError = 0x36;
            } else if (pinUvAuthProtocol != 1) {
                configError = pinUvAuthProtocol == 0 ? 0x14 : 0x02;
            } else {
                std::vector<uint8_t> authMessage(32, 0xFF);
                authMessage.push_back(0x0D);
                authMessage.push_back((uint8_t)subCommand);
                if (subParamsEnd > subParamsStart) {
                    authMessage.insert(authMessage.end(), data + 1 + subParamsStart, data + 1 + subParamsEnd);
                }
                if (verifyTokenParam(authMessage.data(), authMessage.size(), pinUvAuthParam, pinUvAuthParamLen, PIN_PERM_CONFIG) == PIN_TOKEN_NONE) {
                    configError = 0x33;
                }
            }
        }
        if (configError != 0x00) {
            sendCtapResponse(channel, CTAPHID_CBOR, &configError, 1);
            free(responseBuffer);
            return;
        }

        if (subCommand == 0x03) {
            uint8_t currentMin = getMinPinLength();
            uint64_t requestedMin = haveNewMinPinLength ? newMinPinLength : currentMin;
            if (requestedMin < currentMin || (requestedMin > currentMin && requestedMin > MAX_CONFIGURABLE_MIN_PIN_LENGTH)) {
                configError = 0x37;
            } else if (forceChangePin && !isFidoPinSet()) {
                configError = CTAP2_ERR_PIN_NOT_SET;
            } else {
                setMinPinLength((uint8_t)requestedMin);
                if (isFidoPinSet() && (forceChangePin || requestedMin > currentMin)) {
                    setForcePinChange(true);
                    pinTokens.invalidateAll();
                }
            }
        } else if (subCommand != 0x01) {
            configError = 0x2B;
        }
        if (configError != 0x00) {
            sendCtapResponse(channel, CTAPHID_CBOR, &configError, 1);
            free(responseBuffer);
            return;
        }

        responseBuffer[0] = 0x00;
        sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1);
        free(responseBuffer);
        return;
    }
    else if (ctap2Cmd == 0x09 || ctap2Cmd == 0x40) {
#if AUTH_BUTTON_ONLY
        uint8_t err = 0x01;
        sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
        free(responseBuffer);
        return;
#endif
        static bool bioEnrollActive = false;
        static uint8_t bioEnrollTemplateId = 0;
        static uint8_t bioEnrollSamplesRequired = 2;
        static uint8_t bioEnrollSamplesRemaining = 0;

        auto captureBioSample = [this, channel](uint8_t sampleIndex, bool &outCanceled, bool &outFinished) -> uint8_t {
            outCanceled = false;
            outFinished = false;

            FidoTouchGuard touchGuard;
            if (touchGuard.isRefused()) {
                outCanceled = true;
                return 0x0A;
            }
            showDisplayMessage(2, operationLabel("BIO ENROLL"), sampleIndex == 1 ? "Place finger" : "Place again", 0);

            unsigned long waitStart = millis();
            unsigned long lastKeepAlive = 0;

#if AUTH_BUTTON_ONLY
            bool touched = false;
            while (millis() - waitStart < 15000) {
                if (interrupted(channel)) {
                    outCanceled = true;
                    return 0x0A;
                }
                if (millis() - lastKeepAlive > 500) {
                    uint8_t status = 0x02;
                    sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                    lastKeepAlive = millis();
                }
                if (digitalRead(AUTH_BUTTON_PIN) == LOW) {
                    while (digitalRead(AUTH_BUTTON_PIN) == LOW) { vTaskDelay(10 / portTICK_PERIOD_MS); }
                    touched = true;
                    break;
                }
                vTaskDelay(20 / portTICK_PERIOD_MS);
            }
            if (!touched) return 0x09;
#else
            fingerprintPowerOn();
            xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
            uint8_t img = finger.getImage();
            xSemaphoreGive(fingerprintMutex);

            while (img == FINGERPRINT_NOFINGER) {
                if (millis() - waitStart >= 15000) return 0x09;
                if (interrupted(channel)) {
                    outCanceled = true;
                    return 0x0A;
                }
                if (millis() - lastKeepAlive > 500) {
                    uint8_t status = 0x02;
                    sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                    lastKeepAlive = millis();
                }
                vTaskDelay(30 / portTICK_PERIOD_MS);
                fingerprintKeepAlive();
                xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
                img = finger.getImage();
                xSemaphoreGive(fingerprintMutex);
            }
            if (img != FINGERPRINT_OK) return 0x07;

            xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
            uint8_t tz = finger.image2Tz(sampleIndex);
            xSemaphoreGive(fingerprintMutex);
            if (tz != FINGERPRINT_OK) return 0x07;
#endif

            bioEnrollSamplesRemaining = (bioEnrollSamplesRemaining > 0) ? bioEnrollSamplesRemaining - 1 : 0;

            if (bioEnrollSamplesRemaining > 0) {
#if !AUTH_BUTTON_ONLY
                showDisplayMessage(1, "Remove finger", "", 0);
                uint8_t p = 0;
                unsigned long t0 = millis();
                while (p != FINGERPRINT_NOFINGER && millis() - t0 < 3000) {
                    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
                    p = finger.getImage();
                    xSemaphoreGive(fingerprintMutex);
                    fingerprintKeepAlive();
                    vTaskDelay(50 / portTICK_PERIOD_MS);
                }
#endif
                return 0x00;
            }

#if AUTH_BUTTON_ONLY
            outFinished = true;
            return 0x00;
#else
            xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
            uint8_t modelResult = finger.createModel();
            xSemaphoreGive(fingerprintMutex);
            if (modelResult != FINGERPRINT_OK) return 0x0A;

            xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
            uint8_t storeResult = finger.storeModel(bioEnrollTemplateId);
            invalidateFingerprintCount();
            xSemaphoreGive(fingerprintMutex);
            if (storeResult != FINGERPRINT_OK) return 0x0A;

            outFinished = true;
            return 0x00;
#endif
        };

        CborParser parser(data + 1, len - 1);
        uint8_t rootType;
        uint64_t rootElements;

        if (!parser.readTypeAndValue(rootType, rootElements) || rootType != 5) {
            uint8_t err = 0x11;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        bool haveSubCommand = false;
        uint64_t subCommand = 0;

        uint8_t paramTemplateId[16] = {0};
        size_t paramTemplateIdLen = 0;
        bool haveTemplateIdParam = false;

        char paramFriendlyName[64] = {0};
        bool haveFriendlyNameParam = false;

        uint8_t pinUvAuthParam[32] = {0};
        size_t pinUvAuthParamLen = 0;

        bool getModalityOnly = false;

        uint64_t modality = 0x01;
        size_t subParamsStart = 0;
        size_t subParamsEnd = 0;
        uint64_t pinUvAuthProtocol = 0;

        for (uint64_t i = 0; i < rootElements; i++) {
            uint8_t keyType;
            uint64_t mapKey;
            if (!parser.readTypeAndValue(keyType, mapKey) || keyType != 0) {
                parser.skipValue();
                continue;
            }

            if (mapKey == 0x01) {
                uint8_t vt;
                if (!parser.readTypeAndValue(vt, modality)) parser.skipValue();
            } else if (mapKey == 0x02) {
                uint8_t vt;
                if (parser.readTypeAndValue(vt, subCommand)) haveSubCommand = true;
                else parser.skipValue();
            } else if (mapKey == 0x03) {
                subParamsStart = parser.getOffset();
                uint8_t pt; uint64_t pElems;
                if (parser.readTypeAndValue(pt, pElems) && pt == 5) {
                    for (uint64_t j = 0; j < pElems; j++) {
                        uint8_t pkt; uint64_t pKey;
                        if (parser.readTypeAndValue(pkt, pKey) && pkt == 0) {
                            if (pKey == 0x01) {
                                if (parser.readByteString(paramTemplateId, sizeof(paramTemplateId), paramTemplateIdLen))
                                    haveTemplateIdParam = true;
                                else parser.skipValue();
                            } else if (pKey == 0x02) {
                                if (parser.readTextString(paramFriendlyName, sizeof(paramFriendlyName)))
                                    haveFriendlyNameParam = true;
                                else parser.skipValue();
                            } else {
                                parser.skipValue();
                            }
                        } else {
                            parser.skipValue();
                        }
                    }
                } else {
                    parser.skipValue();
                }
                subParamsEnd = parser.getOffset();
            } else if (mapKey == 0x04) {
                uint8_t vt;
                if (!parser.readTypeAndValue(vt, pinUvAuthProtocol)) parser.skipValue();
            } else if (mapKey == 0x05) {
                if (!parser.readByteString(pinUvAuthParam, sizeof(pinUvAuthParam), pinUvAuthParamLen)) {
                    parser.skipValue();
                }
            } else if (mapKey == 0x06) {
                uint8_t vt; uint64_t v;
                if (parser.readTypeAndValue(vt, v) && vt == 7) getModalityOnly = (v == 21);
                else parser.skipValue();
            } else {
                parser.skipValue();
            }
        }

        if (getModalityOnly && !haveSubCommand) {
            responseBuffer[0] = CTAP2_OK;
            CborEncoder encoder(&responseBuffer[1], 8191);
            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x01);
            encoder.writeUnsignedInt(0x01);
            sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
            free(responseBuffer);
            return;
        }

        if (!haveSubCommand) {
            uint8_t err = 0x14;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        responseBuffer[0] = CTAP2_OK;
        CborEncoder encoder(&responseBuffer[1], 8191);

        if (subCommand == 0x07) {
            encoder.writeMapHeader(3);
            encoder.writeUnsignedInt(0x02);
            encoder.writeUnsignedInt(0x01);
            encoder.writeUnsignedInt(0x03);
            encoder.writeUnsignedInt(bioEnrollSamplesRequired);
            encoder.writeUnsignedInt(0x08);
            encoder.writeUnsignedInt(32);
            sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
            free(responseBuffer);
            return;
        }

        if (!isFidoPinSet()) {
            uint8_t err = CTAP2_ERR_PIN_NOT_SET;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }
        PinTokenKind bioTokenKind = PIN_TOKEN_NONE;
        bool needsAuth = subCommand == 0x01 || subCommand == 0x02 || subCommand == 0x04 ||
                         subCommand == 0x05 || subCommand == 0x06;
        if (needsAuth) {
            uint8_t authError = 0x00;
            if (pinUvAuthParamLen == 0) {
                authError = 0x36;
            } else if (pinUvAuthProtocol != 1) {
                authError = pinUvAuthProtocol == 0 ? 0x14 : 0x02;
            } else {
                std::vector<uint8_t> authMessage;
                authMessage.push_back((uint8_t)modality);
                authMessage.push_back((uint8_t)subCommand);
                if (subParamsEnd > subParamsStart) {
                    authMessage.insert(authMessage.end(), data + 1 + subParamsStart, data + 1 + subParamsEnd);
                }
                uint8_t requiredPerm = (ctap2Cmd == 0x40) ? (PIN_PERM_BIO_ENROLL | PIN_PERM_BIO_PREVIEW) : PIN_PERM_BIO_ENROLL;
                bioTokenKind = verifyTokenParam(authMessage.data(), authMessage.size(), pinUvAuthParam, pinUvAuthParamLen, requiredPerm);
                if (bioTokenKind == PIN_TOKEN_NONE) {
                    authError = 0x33;
                }
            }
            if (authError != 0x00) {
                bioEnrollActive = false;
                sendCtapResponse(channel, CTAPHID_CBOR, &authError, 1);
                free(responseBuffer);
                return;
            }
        }

        if (subCommand == 0x01) {
            uint8_t freeSlot = findFreeFingerprintSlot();
            if (freeSlot == 0) {
                uint8_t err = 0x28;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            bioEnrollActive = true;
            bioEnrollTemplateId = freeSlot;
            bioEnrollSamplesRequired = 2;
            bioEnrollSamplesRemaining = bioEnrollSamplesRequired;

            bool canceled = false, finished = false;
            uint8_t status = captureBioSample(1, canceled, finished);

            if (canceled) {
                bioEnrollActive = false;
                showDisplayMessage(1, "CANCELLED", "", 0);
                uint8_t err = 0x2D;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (status != 0x00) {
                bioEnrollActive = false;
                showDisplayMessage(1, "ENROLL FAILED", "", 2000);
            } else if (finished) {
                bioEnrollActive = false;
                saveBioTemplateName(bioEnrollTemplateId, "Finger " + String(bioEnrollTemplateId));
                showDisplayMessage(1, "FINGER SAVED", "", 2000);
            }

            encoder.writeMapHeader(3);
            encoder.writeUnsignedInt(0x04);
            encoder.writeByteString(&bioEnrollTemplateId, 1);
            encoder.writeUnsignedInt(0x05);
            encoder.writeUnsignedInt(status);
            encoder.writeUnsignedInt(0x06);
            encoder.writeUnsignedInt(bioEnrollSamplesRemaining);
        }

        else if (subCommand == 0x02) {
            if (!bioEnrollActive || !haveTemplateIdParam || paramTemplateIdLen != 1 ||
                paramTemplateId[0] != bioEnrollTemplateId) {
                uint8_t err = 0x2A;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            uint8_t sampleIndex = bioEnrollSamplesRequired - bioEnrollSamplesRemaining + 1;
            bool canceled = false, finished = false;
            uint8_t status = captureBioSample(sampleIndex, canceled, finished);

            if (canceled) {
                bioEnrollActive = false;
                showDisplayMessage(1, "CANCELLED", "", 0);
                uint8_t err = 0x2D;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (status != 0x00) {
                bioEnrollActive = false;
                showDisplayMessage(1, "ENROLL FAILED", "", 2000);
            } else if (finished) {
                bioEnrollActive = false;
                saveBioTemplateName(bioEnrollTemplateId, "Finger " + String(bioEnrollTemplateId));
                showDisplayMessage(1, "FINGER SAVED", "", 2000);
            }

            encoder.writeMapHeader(2);
            encoder.writeUnsignedInt(0x05);
            encoder.writeUnsignedInt(status);
            encoder.writeUnsignedInt(0x06);
            encoder.writeUnsignedInt(bioEnrollSamplesRemaining);
        }

        else if (subCommand == 0x03) {
            bioEnrollActive = false;
            showDisplayMessage(1, "CANCELLED", "", 0);
            encoder.writeMapHeader(0);
        }

        else if (subCommand == 0x04) {
            bool verified = consumeUvPresence(channel, bioTokenKind);
            if (!verified) {
                FidoTouchGuard touchGuard;
                if (touchGuard.isRefused()) {
                    uint8_t err = CTAP2_ERR_TOUCH_CONFLICT;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
                showDisplayMessage(2, operationLabel("LIST FINGERS"), UI_PROMPT_VERIFY, 0);
                bool canceled = false;
                unsigned long authStart = millis();
                unsigned long lastKeepAlive = 0;
                while (millis() - authStart < 15000) {
                    if (interrupted(channel)) {
                        canceled = true;
                        break;
                    }
                    if (millis() - lastKeepAlive > 500) {
                        uint8_t status = 0x02;
                        sendCtapResponse(channel, CTAPHID_KEEPALIVE, &status, 1);
                        lastKeepAlive = millis();
                    }
                    if (fidoVerifyFingerprint()) {
                        verified = true;
                        break;
                    }
                    delay(50);
                }
                if (canceled) {
                    showDisplayMessage(1, "CANCELLED", "", 0);
                    uint8_t err = 0x2D;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
                if (!verified) {
                    uint8_t err = 0x3F;
                    sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                    free(responseBuffer);
                    return;
                }
            }

            std::vector<uint8_t> ids = getAllBioTemplateIds();
            if (ids.empty()) {
                uint8_t err = 0x2E;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }

            encoder.writeMapHeader(1);
            encoder.writeUnsignedInt(0x07);
            encoder.writeArrayHeader(ids.size());
            for (uint8_t id : ids) {
                String name = getBioTemplateName(id);
                if (name.length() == 0) name = "Finger " + String(id);
                encoder.writeMapHeader(2);
                encoder.writeUnsignedInt(0x01);
                encoder.writeByteString(&id, 1);
                encoder.writeUnsignedInt(0x02);
                encoder.writeTextString(name.c_str());
            }
        }

        else if (subCommand == 0x05) {
            if (!haveTemplateIdParam || paramTemplateIdLen != 1 || !haveFriendlyNameParam) {
                uint8_t err = 0x14;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            std::vector<uint8_t> ids = getAllBioTemplateIds();
            bool exists = false;
            for (uint8_t id : ids) { if (id == paramTemplateId[0]) { exists = true; break; } }
            if (!exists) {
                uint8_t err = 0x22;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            if (!saveBioTemplateName(paramTemplateId[0], String(paramFriendlyName))) {
                uint8_t err = 0x21;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            encoder.writeMapHeader(0);
        }

        else if (subCommand == 0x06) {
            if (!haveTemplateIdParam || paramTemplateIdLen != 1) {
                uint8_t err = 0x14;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
            uint8_t targetId = paramTemplateId[0];
            std::vector<uint8_t> ids = getAllBioTemplateIds();
            bool exists = false;
            for (uint8_t id : ids) { if (id == targetId) { exists = true; break; } }
            if (!exists) {
                uint8_t err = 0x22;
                sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
                free(responseBuffer);
                return;
            }
#if !AUTH_BUTTON_ONLY
            fingerprintPowerOn();
            xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
            finger.deleteModel(targetId);
            invalidateFingerprintCount();
            xSemaphoreGive(fingerprintMutex);
            fingerprintKeepAlive();
#endif
            deleteBioTemplateRecord(targetId);
            if (bioEnrollActive && bioEnrollTemplateId == targetId) {
                bioEnrollActive = false;
            }
            encoder.writeMapHeader(0);
        }

        else {
            uint8_t err = CTAP2_ERR_UNSUPPORTED_OPTION;
            sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
            free(responseBuffer);
            return;
        }

        sendCtapResponse(channel, CTAPHID_CBOR, responseBuffer, 1 + encoder.getOffset());
        free(responseBuffer);
        return;
    }
    else {
        uint8_t err = 0x11;
        sendCtapResponse(channel, CTAPHID_CBOR, &err, 1);
        free(responseBuffer);
    }
}

FIDO2HIDDevice::~FIDO2HIDDevice() {
    if (ctapBuffer) free(ctapBuffer);
    if (pendingData) free(pendingData);
    if (largeBlobWriteBuffer) free(largeBlobWriteBuffer);
}

static volatile bool hidInOutput = false;

struct HidOutputGuard {
    HidOutputGuard() { hidInOutput = true; }
    ~HidOutputGuard() { hidInOutput = false; }
};

bool FIDO2HIDDevice::admitUsbRequest(uint32_t channel, uint8_t cmd, const uint8_t *data, uint16_t len) {
    FidoTouchClass touch = FIDO_TOUCH_NONE;
    if (cmd == CTAPHID_CBOR) touch = fidoClassifyCtap2(data, len);
    else if (cmd == CTAPHID_MSG) touch = fidoClassifyU2f(data, len);
    if (fidoTransportAdmit(FIDO_TRANSPORT_USB, touch) || cmd == CTAPHID_INIT) return true;
    queueHidError(channel, 0x06);
    return false;
}

void FIDO2HIDDevice::_onOutput(uint8_t report_id, const uint8_t* buffer, uint16_t len) {
    if (len < 7) return;
    HidOutputGuard hidGuard;

#ifdef FIDO_TEST_AUTO_UP
    static const uint8_t softRebootMagic[64] = {
        0xac, 0x10, 0x52, 0xca, 0x95, 0xe5, 0x69, 0xde, 0x69, 0xe0, 0x2e, 0xbf,
        0xf3, 0x33, 0x48, 0x5f, 0x13, 0xf9, 0xb2, 0xda, 0x34, 0xc5, 0xa8, 0xa3,
        0x40, 0x52, 0x66, 0x97, 0xa9, 0xab, 0x2e, 0x0b, 0x39, 0x4d, 0x8d, 0x04,
        0x97, 0x3c, 0x13, 0x40, 0x05, 0xbe, 0x1a, 0x01, 0x40, 0xbf, 0xf6, 0x04,
        0x5b, 0xb2, 0x6e, 0xb7, 0x7a, 0x73, 0xea, 0xa4, 0x78, 0x13, 0xf6, 0xb4,
        0x9a, 0x72, 0x50, 0xdc};
    if (len >= 9 && memcmp(buffer, "FIDOTEST", 8) == 0) {
        testPresenceMode = buffer[8];
        return;
    }
    if (len >= 64 && memcmp(buffer, softRebootMagic, 64) == 0) {
        testPresenceMode = 0;
        uvPresencePending = false;
        fidoPowerUpMillis = millis();
        enumRpActive = false;
        enumCredActive = false;
        consecutivePinFailures = 0;
        sessionKeyValid = false;
        pinTokens.invalidateAll();
        clearNextAssertion();
        ctapExpectedLen = 0;
        ctapReceivedLen = 0;
        ctapExpectedSeq = 0;
        return;
    }
#endif

    if (ctapExpectedLen > 0 && (millis() - lastPacketTime > 500)) {
        ctapExpectedLen = 0;
        ctapReceivedLen = 0;
        ctapExpectedSeq = 0;
    }

    uint32_t channel = ((uint32_t)buffer[0] << 24) | ((uint32_t)buffer[1] << 16) | ((uint32_t)buffer[2] << 8) | buffer[3];
#ifdef FIDO_DEBUG_CDC
    fidoLogf("HID", "pkt ch=%08X b4=%02X len=%u exp=%u rcv=%u pend=%d", (unsigned)channel, buffer[4], (unsigned)len, (unsigned)ctapExpectedLen, (unsigned)ctapReceivedLen, hasPendingCommand ? 1 : 0);
#endif

    if (channel == 0 || channel == FIDO_BLE_CHANNEL || channel == FIDO_TUNNEL_CHANNEL || channel == FIDO_NFC_CHANNEL || (channel == 0xFFFFFFFF && buffer[4] != CTAPHID_INIT)) {
        queueHidError(channel, 0x0B);
        return;
    }

    if (buffer[4] & 0x80) {
        uint8_t cmd = buffer[4];

        if (cmd == CTAPHID_CANCEL) {
            pendingChannel = channel;
            pendingCmd = CTAPHID_CANCEL;
            pendingLen = 0;
            hasPendingCommand = true;
            return;
        }

        if (hasPendingCommand && channel == pendingChannel) {
            return;
        }

        if (hasPendingCommand) {
            queueHidError(channel, 0x06);
            return;
        }

        if (ctapExpectedLen > 0 && cmd != CTAPHID_INIT) {
            queueHidError(channel, (channel == ctapCurrentChannel) ? 0x04 : 0x06);
            if (channel == ctapCurrentChannel) {
                ctapExpectedLen = 0;
                ctapReceivedLen = 0;
                ctapExpectedSeq = 0;
            }
            return;
        }

        lastPacketTime = millis();
        ctapCurrentCmd = cmd;
        ctapCurrentChannel = channel;
        ctapExpectedLen = (buffer[5] << 8) | buffer[6];

        if (ctapExpectedLen > 7609) {
            queueHidError(channel, 0x03);
            ctapExpectedLen = 0;
            ctapReceivedLen = 0;
            return;
        }

        if (ctapExpectedLen == 0) {
            if (!admitUsbRequest(channel, cmd, nullptr, 0)) return;
            pendingChannel = channel;
            pendingCmd = cmd;
            pendingLen = 0;
            hasPendingCommand = true;
            return;
        }

        if (ctapExpectedLen > ctapBufferCapacity) {
            if (ctapBuffer) free(ctapBuffer);
            ctapBuffer = (uint8_t*)malloc(ctapExpectedLen);
            if (!ctapBuffer) {
                queueHidError(channel, 0x01);
                return;
            }
            ctapBufferCapacity = ctapExpectedLen;
        }

        ctapReceivedLen = (ctapExpectedLen > 57) ? 57 : ctapExpectedLen;

        if (len < 7 + ctapReceivedLen) {
            ctapExpectedLen = 0;
            ctapReceivedLen = 0;
            return;
        }

        memcpy(ctapBuffer, &buffer[7], ctapReceivedLen);
        ctapExpectedSeq = 0;
        lastPacketTime = millis();
    }
    else {
        if (ctapExpectedLen == 0) return;
        if (channel != ctapCurrentChannel) {
            queueHidError(channel, 0x06);
            return;
        }

        if (buffer[4] != ctapExpectedSeq) {
            queueHidError(channel, 0x04);
            ctapExpectedLen = 0;
            ctapReceivedLen = 0;
            return;
        }

        ctapExpectedSeq++;
        uint16_t chunk = (ctapExpectedLen - ctapReceivedLen > 59) ? 59 : (ctapExpectedLen - ctapReceivedLen);

        if (ctapReceivedLen > ctapBufferCapacity || chunk > ctapBufferCapacity - ctapReceivedLen) {
            queueHidError(channel, 0x01);
            ctapExpectedLen = 0;
            ctapReceivedLen = 0;
            return;
        }

        if (len < 5 + chunk) {
            queueHidError(channel, 0x01);
            ctapExpectedLen = 0;
            ctapReceivedLen = 0;
            return;
        }

        memcpy(ctapBuffer + ctapReceivedLen, &buffer[5], chunk);
        ctapReceivedLen += chunk;
        lastPacketTime = millis();
    }

    if (ctapExpectedLen > 0 && ctapReceivedLen >= ctapExpectedLen) {
        if (ctapExpectedLen > pendingDataCapacity) {
            if (pendingData) free(pendingData);
            pendingData = (uint8_t*)malloc(ctapExpectedLen);
            pendingDataCapacity = ctapExpectedLen;
        }

        if (pendingData && admitUsbRequest(channel, ctapCurrentCmd, ctapBuffer, ctapExpectedLen)) {
            pendingChannel = channel;
            pendingCmd = ctapCurrentCmd;
            memcpy(pendingData, ctapBuffer, ctapExpectedLen);
            pendingLen = ctapExpectedLen;
            hasPendingCommand = true;
        }

        ctapExpectedLen = 0;
        ctapReceivedLen = 0;
    }
}

static void finishUsbRequest(FIDO2HIDDevice &device) {
    if (!device.hasPendingCommand) fidoTransportFinish(FIDO_TRANSPORT_USB);
}

bool FIDO2HIDDevice::interrupted(uint32_t channel) {
    if (channel == FIDO_BLE_CHANNEL || channel == FIDO_TUNNEL_CHANNEL || channel == FIDO_NFC_CHANNEL) {
        if (hasPendingCommand && pendingCmd == CTAPHID_CANCEL) {
            hasPendingCommand = false;
        } else if (hasPendingCommand && pendingCmd == CTAPHID_INIT && pendingLen >= 8) {
            uint8_t nonce[8];
            memcpy(nonce, pendingData, sizeof(nonce));
            uint32_t initChannel = pendingChannel;
            hasPendingCommand = false;
            processCtapCommand(initChannel, CTAPHID_INIT, nonce, sizeof(nonce));
        }
        FidoTransportId own = channel == FIDO_BLE_CHANNEL ? FIDO_TRANSPORT_BLE
                              : channel == FIDO_NFC_CHANNEL ? FIDO_TRANSPORT_NFC : FIDO_TRANSPORT_TUNNEL;
        if (fidoTransportConflicted(own)) {
            interruptedByConflict = true;
            return true;
        }
        if (channel == FIDO_NFC_CHANNEL) return nfcCancelRequested(nfcRequestGeneration);
        return channel == FIDO_BLE_CHANNEL ? bleCancelRequested(bleRequestGeneration) : ctapTunnelCancelled();
    }
    if (hasPendingCommand && pendingCmd == CTAPHID_CANCEL && pendingChannel == channel) {
        hasPendingCommand = false;
        return true;
    }
    if (fidoTransportConflicted(FIDO_TRANSPORT_USB)) {
        interruptedByConflict = true;
        return true;
    }
    return false;
}

void FIDO2HIDDevice::pollBle() {
    static uint32_t seenGeneration = 0;
    uint32_t generation = bleConnectionGeneration();
    if (generation != seenGeneration) {
        seenGeneration = generation;
        forgetChannelState(FIDO_BLE_CHANNEL);
    }
    BleRequest request;
    if (!bleTakeRequest(request)) return;
    if (request.generation != seenGeneration) {
        seenGeneration = request.generation;
        forgetChannelState(FIDO_BLE_CHANNEL);
    }
    currentTransport = FIDO_TRANSPORT_BLE;
    interruptedByConflict = false;
    bleRequestGeneration = request.generation;

    if (request.command == FIDO_BLE_CMD_PING) {
        sendCtapResponse(FIDO_BLE_CHANNEL, CTAPHID_PING, request.data, request.length);
    } else if (fidoBleCarriesU2f(request.revision, request.data, request.length)) {
        processU2fCommand(FIDO_BLE_CHANNEL, request.data, request.length);
    } else if (bleCancelRequested(request.generation)) {
        uint8_t status = 0x2D;
        sendCtapResponse(FIDO_BLE_CHANNEL, CTAPHID_CBOR, &status, 1);
    } else {
        processCborCommand(FIDO_BLE_CHANNEL, request.data, request.length);
    }

    memset(request.data, 0, request.length);
    free(request.data);
    bleFinishRequest(request.generation);
    currentTransport = FIDO_TRANSPORT_USB;
    interruptedByConflict = false;
}

void FIDO2HIDDevice::pollNfc() {
    static uint32_t seenGeneration = 0;
    NfcRequest request;
    if (!nfcTakeRequest(request)) return;
    if (request.generation != seenGeneration) {
        seenGeneration = request.generation;
        forgetChannelState(FIDO_NFC_CHANNEL);
    }
    currentTransport = FIDO_TRANSPORT_NFC;
    interruptedByConflict = false;
    nfcRequestGeneration = request.generation;

    if (request.kind == FIDO_NFC_U2F) {
        processU2fCommand(FIDO_NFC_CHANNEL, request.data, request.length);
    } else {
        processCborCommand(FIDO_NFC_CHANNEL, request.data, request.length);
    }

    memset(request.data, 0, request.length);
    free(request.data);
    nfcFinishRequest(request.generation);
    currentTransport = FIDO_TRANSPORT_USB;
    interruptedByConflict = false;
}

void FIDO2HIDDevice::pollTunnel() {
    static uint32_t seenEpoch = 0;
    uint32_t epoch = tunnelEpoch();
    if (epoch != seenEpoch) {
        seenEpoch = epoch;
        forgetChannelState(FIDO_TUNNEL_CHANNEL);
    }
    CtapTunnelRequest request;
    if (!ctapTunnelTake(request)) return;
    currentTransport = FIDO_TRANSPORT_TUNNEL;
    interruptedByConflict = false;
    if (ctapTunnelCancelled()) {
        uint8_t status = 0x2D;
        sendCtapResponse(FIDO_TUNNEL_CHANNEL, CTAPHID_CBOR, &status, 1);
    } else {
        processCborCommand(FIDO_TUNNEL_CHANNEL, request.data, request.length);
    }
    ctapTunnelFinish();
    currentTransport = FIDO_TRANSPORT_USB;
    interruptedByConflict = false;
}

void FIDO2HIDDevice::poll() {
#ifdef FIDO_DEBUG_CDC
    if (hasPendingCommand) fidoLogf("HID", "poll dispatch ch=%08X cmd=%02X len=%u", (unsigned)pendingChannel, pendingCmd, (unsigned)pendingLen);
#endif
    if (!hidInOutput && !hasPendingCommand && ctapExpectedLen > 0 && millis() - lastPacketTime > 500) {
        uint8_t err = 0x05;
        sendCtapResponse(ctapCurrentChannel, CTAPHID_ERROR, &err, 1);
        ctapExpectedLen = 0;
        ctapReceivedLen = 0;
        ctapExpectedSeq = 0;
        return;
    }
    if (!hasPendingCommand) return;

    uint32_t ch   = pendingChannel;
    uint8_t  cmd  = pendingCmd;
    uint16_t dlen = pendingLen;

    currentTransport = FIDO_TRANSPORT_USB;
    interruptedByConflict = false;

    if (dlen == 0) {
        hasPendingCommand = false;
        processCtapCommand(ch, cmd, nullptr, 0);
        finishUsbRequest(*this);
        return;
    }

    uint8_t* data = (uint8_t*)malloc(dlen);
    if (!data) {
        hasPendingCommand = false;
        finishUsbRequest(*this);
        return;
    }

    memcpy(data, pendingData, dlen);
    hasPendingCommand = false;

    if ((cmd == CTAPHID_CBOR || cmd == CTAPHID_MSG) && !admitUsbRequest(ch, cmd, data, dlen)) {
        free(data);
        return;
    }

    processCtapCommand(ch, cmd, data, dlen);
    free(data);
    finishUsbRequest(*this);
}

FIDO2HIDDevice FidoHID;