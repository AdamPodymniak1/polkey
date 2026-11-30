#include "CtapTunnelPort.h"
#include <ArduinoJson.h>
#include <freertos/FreeRTOS.h>
#include "mbedtls/base64.h"
#include "CommsManager.h"
#include "CryptoManager.h"
#include "FidoTransport.h"

static CtapTunnelSlot slot;
static portMUX_TYPE slotLock = portMUX_INITIALIZER_UNLOCKED;
static uint8_t sentKeepalive = 0;

static void reportError(uint32_t id, const char *code) {
    JsonDocument data;
    data["id"] = id;
    CommsManager::sendEvent("CTAP", code, &data);
}

static CtapTunnelRequest currentRequest() {
    portENTER_CRITICAL(&slotLock);
    CtapTunnelRequest request = slot.current();
    portEXIT_CRITICAL(&slotLock);
    return request;
}

void ctapTunnelSubmit(uint32_t id, const char *encoded) {
    size_t encodedLength = encoded != nullptr ? strlen(encoded) : 0;
    if (encodedLength > (CTAP_TUNNEL_MAX_REQUEST + 2) / 3 * 4) {
        reportError(id, "TOO_LARGE");
        return;
    }
    size_t capacity = encodedLength / 4 * 3 + 3;
    uint8_t *data = (uint8_t *)malloc(capacity);
    size_t length = 0;
    if (data == nullptr || mbedtls_base64_decode(data, capacity, &length, (const unsigned char *)encoded, encodedLength) != 0) {
        free(data);
        reportError(id, "BAD_REQUEST");
        return;
    }
    CtapTunnelVerdict verdict = ctapTunnelCheck(data, length);
    if (verdict != CTAP_TUNNEL_OK) {
        free(data);
        reportError(id, verdict == CTAP_TUNNEL_TOO_LARGE ? "TOO_LARGE" : verdict == CTAP_TUNNEL_NOT_ALLOWED ? "NOT_ALLOWED" : "BAD_REQUEST");
        return;
    }
    CtapTunnelRequest request;
    request.id = id;
    request.epoch = tunnelEpoch();
    request.data = data;
    request.length = length;
    FidoTouchClass touch = fidoClassifyCtap2(data, length);

    portENTER_CRITICAL(&slotLock);
    bool free_ = !slot.occupied();
    portEXIT_CRITICAL(&slotLock);
    if (!free_ || !fidoTransportAdmit(FIDO_TRANSPORT_TUNNEL, touch)) {
        free(data);
        reportError(id, "BUSY");
        return;
    }
    portENTER_CRITICAL(&slotLock);
    slot.submit(request);
    portEXIT_CRITICAL(&slotLock);
}

void ctapTunnelCancel(uint32_t id) {
    portENTER_CRITICAL(&slotLock);
    slot.cancel(id);
    portEXIT_CRITICAL(&slotLock);
}

bool ctapTunnelBusy() {
    uint32_t epoch = tunnelEpoch();
    portENTER_CRITICAL(&slotLock);
    bool busy = slot.occupied() && slot.current().epoch == epoch;
    portEXIT_CRITICAL(&slotLock);
    return busy;
}

bool ctapTunnelTake(CtapTunnelRequest &out) {
    portENTER_CRITICAL(&slotLock);
    bool taken = slot.take(out);
    portEXIT_CRITICAL(&slotLock);
    if (taken) sentKeepalive = 0;
    return taken;
}

bool ctapTunnelCancelled() {
    uint32_t epoch = tunnelEpoch();
    portENTER_CRITICAL(&slotLock);
    bool cancelled = slot.cancelled(epoch);
    portEXIT_CRITICAL(&slotLock);
    return cancelled;
}

void ctapTunnelKeepalive(uint8_t status) {
    if (status == sentKeepalive) return;
    sentKeepalive = status;
    CtapTunnelRequest request = currentRequest();
    JsonDocument data;
    data["id"] = request.id;
    data["status"] = status;
    CommsManager::sendEventInTunnel(request.epoch, "CTAP", "KEEPALIVE", &data);
}

void ctapTunnelRespond(const uint8_t *data, size_t length) {
    CtapTunnelRequest request = currentRequest();
    char encoded[CTAP_TUNNEL_CHUNK / 3 * 4 + 4];
    size_t offset = 0;
    uint32_t sequence = 0;
    do {
        size_t take = length - offset < CTAP_TUNNEL_CHUNK ? length - offset : CTAP_TUNNEL_CHUNK;
        size_t written = 0;
        if (mbedtls_base64_encode((unsigned char *)encoded, sizeof(encoded), &written, data + offset, take) != 0) return;
        encoded[written] = 0;
        offset += take;
        JsonDocument chunk;
        chunk["id"] = request.id;
        chunk["seq"] = sequence++;
        chunk["last"] = offset >= length;
        chunk["data"] = (const char *)encoded;
        if (!CommsManager::sendEventInTunnel(request.epoch, "CTAP", "RESPONSE", &chunk)) break;
    } while (offset < length);
    memset(encoded, 0, sizeof(encoded));
}

void ctapTunnelFinish() {
    portENTER_CRITICAL(&slotLock);
    uint8_t *data = slot.current().data;
    size_t length = slot.current().length;
    slot.release();
    portEXIT_CRITICAL(&slotLock);
    if (data != nullptr) {
        memset(data, 0, length);
        free(data);
    }
    fidoTransportFinish(FIDO_TRANSPORT_TUNNEL);
}
