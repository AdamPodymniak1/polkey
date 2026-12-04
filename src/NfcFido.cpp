#include "NfcFido.h"

#if FEATURE_NFC

#include <Arduino.h>
#include <new>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "Pn532.h"
#include "FidoTransport.h"

#ifdef FIDO_DEBUG_CDC
#define NFC_LOG(...) Serial.printf("[DBG][NFC] " __VA_ARGS__)
#else
#define NFC_LOG(...) do {} while (0)
#endif

#ifdef FIDO_DEBUG_CDC
static void nfcDump(const char *tag, const uint8_t *data, size_t length) {
    Serial.printf("[DBG][NFC] %s %u:", tag, (unsigned)length);
    for (size_t i = 0; i < length && i < 40; i++) Serial.printf(" %02X", data[i]);
    Serial.printf("%s\n", length > 40 ? " ..." : "");
}
#define NFC_DUMP(tag, data, length) nfcDump(tag, data, length)
#else
#define NFC_DUMP(tag, data, length) do {} while (0)
#endif

static const uint32_t IDLE_POLL_MS = 8000;
static const uint32_t INLINE_WAIT_MS = 120000;
static const uint8_t BUSY_STATUS = 0x27;

static FidoNfcSession *session = nullptr;
static SemaphoreHandle_t stateLock = nullptr;
static volatile NfcState currentState = NFC_STATE_OFF;
static bool inFlight = false;
static TaskHandle_t taskHandle = nullptr;

struct Locked {
    Locked() { xSemaphoreTake(stateLock, portMAX_DELAY); }
    ~Locked() { xSemaphoreGive(stateLock); }
};

static void releaseSlotIfIdle() {
    if (!session->busy() && !inFlight) fidoTransportFinish(FIDO_TRANSPORT_NFC);
}

static void admitIfReady() {
    if (!session->ready()) return;
    FidoTouchClass touch = session->kind() == FIDO_NFC_U2F ? fidoClassifyU2f(session->data(), session->length())
                                                          : fidoClassifyCtap2(session->data(), session->length());
    if (fidoTransportAdmit(FIDO_TRANSPORT_NFC, touch)) return;
    uint32_t generation = session->generation();
    bool u2f = session->kind() == FIDO_NFC_U2F;
    session->take();
    if (u2f) {
        static const uint8_t denied[2] = {0x69, 0x85};
        session->complete(generation, denied, sizeof(denied));
    } else {
        session->complete(generation, &BUSY_STATUS, 1);
    }
}

static size_t exchange(const uint8_t *apdu, size_t length, uint8_t *out, size_t outSize) {
    Locked guard;
    size_t produced = session->handle(apdu, length, out, outSize);
    admitIfReady();
    releaseSlotIfIdle();
    return produced;
}

static size_t waitInline(uint8_t *out, size_t outSize, uint32_t generation) {
    uint32_t started = millis();
    for (;;) {
        {
            Locked guard;
            if (session->generation() != generation) return 0;
            if (session->responseReady()) {
                size_t produced = session->takeInline(out, outSize);
                releaseSlotIfIdle();
                return produced;
            }
        }
        if (millis() - started > INLINE_WAIT_MS) return 0;
        vTaskDelay(5 / portTICK_PERIOD_MS);
    }
}

static void dropSession() {
    Locked guard;
    session->reset();
    releaseSlotIfIdle();
    currentState = NFC_STATE_READY;
}

static void serveReader(Pn532 &chip, const uint8_t *first, size_t firstLength) {
    uint8_t rx[FIDO_NFC_MAX_APDU + 8];
    uint8_t tx[FIDO_NFC_CHUNK + 16];
    size_t pending = firstLength;
    bool havePending = firstLength > 0 && first[0] != 0xE0;
    if (havePending) memcpy(rx, first, firstLength);
    currentState = NFC_STATE_ACTIVE;
    for (;;) {
        int received;
        if (havePending) {
            received = (int)pending;
            havePending = false;
        } else {
            received = chip.targetGetData(rx, sizeof(rx), IDLE_POLL_MS);
        }
        if (received < 0) break;
        if (received == 0) continue;
        NFC_DUMP("rx", rx, (size_t)received);
        uint32_t startedAt = millis();
        size_t produced = exchange(rx, (size_t)received, tx, sizeof(tx));
        if (produced == 0) {
            uint32_t generation;
            {
                Locked guard;
                generation = session->generation();
            }
            produced = waitInline(tx, sizeof(tx), generation);
            if (produced == 0) break;
        }
        NFC_DUMP("tx", tx, produced);
        NFC_LOG("handled in %lu ms\n", (unsigned long)(millis() - startedAt));
        uint32_t sentAt = millis();
        bool sent = chip.targetSetData(tx, produced);
        NFC_LOG("sent=%d in %lu ms\n", (int)sent, (unsigned long)(millis() - sentAt));
        if (!sent) break;
    }
    dropSession();
}

static void nfcTask(void *arg) {
    (void)arg;
    Pn532 chip(NFC_SCK_PIN, NFC_MISO_PIN, NFC_MOSI_PIN, NFC_SS_PIN, NFC_IRQ_PIN, NFC_RST_PIN);
    if (!chip.begin()) {
        NFC_LOG("PN532 not found\n");
        currentState = NFC_STATE_MISSING;
        taskHandle = nullptr;
        vTaskDelete(nullptr);
        return;
    }
    NFC_LOG("PN532 ready\n");
    currentState = NFC_STATE_READY;
    uint8_t first[FIDO_NFC_MAX_APDU + 8];
    uint8_t failures = 0;
    for (;;) {
        size_t firstLength = 0;
        if (!chip.configureTarget() || !chip.targetInit(first, sizeof(first), firstLength)) {
            if (chip.idleTimedOut()) {
                NFC_LOG("waiting for reader\n");
                chip.abort();
                continue;
            }
            NFC_LOG("target init failed\n");
            chip.abort();
            if (++failures >= 3) {
                failures = 0;
                if (!chip.begin()) vTaskDelay(2000 / portTICK_PERIOD_MS);
            }
            vTaskDelay(100 / portTICK_PERIOD_MS);
            continue;
        }
        failures = 0;
        NFC_LOG("reader activated\n");
        NFC_DUMP("init", first, firstLength);
        {
            Locked guard;
            session->reset();
        }
        serveReader(chip, first, firstLength);
        NFC_LOG("reader gone\n");
        vTaskDelay(20 / portTICK_PERIOD_MS);
    }
}

void nfcStart() {
    if (taskHandle != nullptr || session != nullptr) return;
    uint8_t *requestStorage = (uint8_t *)malloc(FIDO_NFC_MAX_REQUEST);
    uint8_t *responseStorage = (uint8_t *)malloc(FIDO_NFC_MAX_RESPONSE);
    session = (FidoNfcSession *)malloc(sizeof(FidoNfcSession));
    stateLock = xSemaphoreCreateMutex();
    if (requestStorage == nullptr || responseStorage == nullptr || session == nullptr || stateLock == nullptr) {
        free(requestStorage);
        free(responseStorage);
        free(session);
        session = nullptr;
        return;
    }
    session = new (session) FidoNfcSession(requestStorage, FIDO_NFC_MAX_REQUEST, responseStorage, FIDO_NFC_MAX_RESPONSE);
    xTaskCreatePinnedToCore(nfcTask, "NfcTask", 8192, nullptr, 2, &taskHandle, 1);
}

bool nfcRunning() {
    return currentState == NFC_STATE_READY || currentState == NFC_STATE_ACTIVE;
}

NfcState nfcState() {
    return currentState;
}

bool nfcTakeRequest(NfcRequest &request) {
    if (!nfcRunning()) return false;
    Locked guard;
    if (!session->take()) return false;
    size_t length = session->length();
    uint8_t *copy = (uint8_t *)malloc(length > 0 ? length : 1);
    if (copy == nullptr) {
        uint8_t code = 0x7F;
        session->complete(session->generation(), &code, 1);
        return false;
    }
    if (length > 0) memcpy(copy, session->data(), length);
    request.kind = session->kind();
    request.generation = session->generation();
    request.data = copy;
    request.length = (uint16_t)length;
    inFlight = true;
    return true;
}

void nfcSendResponse(uint32_t generation, const uint8_t *data, size_t length) {
    if (!nfcRunning()) return;
    Locked guard;
    session->complete(generation, data, length);
}

void nfcSetKeepaliveStatus(uint8_t status) {
    if (!nfcRunning()) return;
    Locked guard;
    session->setUserPresenceNeeded(status == 0x02);
}

bool nfcCancelRequested(uint32_t generation) {
    if (!nfcRunning()) return false;
    Locked guard;
    return generation != session->generation();
}

void nfcFinishRequest(uint32_t generation) {
    if (!nfcRunning()) return;
    Locked guard;
    if (generation == session->generation() && session->processing()) session->complete(generation, nullptr, 0);
    inFlight = false;
    if (!session->ready()) fidoTransportFinish(FIDO_TRANSPORT_NFC);
}

#else

void nfcStart() {}
bool nfcRunning() { return false; }
NfcState nfcState() { return NFC_STATE_OFF; }
bool nfcTakeRequest(NfcRequest &request) { (void)request; return false; }
void nfcSendResponse(uint32_t generation, const uint8_t *data, size_t length) {
    (void)generation; (void)data; (void)length;
}
void nfcSetKeepaliveStatus(uint8_t status) { (void)status; }
bool nfcCancelRequested(uint32_t generation) { (void)generation; return false; }
void nfcFinishRequest(uint32_t generation) { (void)generation; }

#endif
