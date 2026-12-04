#include "CtapNfc.h"
#include <string.h>

static const uint8_t FIDO_AID[8] = {0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01};
static const uint8_t VERSION_STRING[6] = {'U', '2', 'F', '_', 'V', '2'};

struct Apdu {
    uint8_t cla, ins, p1, p2;
    const uint8_t *data;
    size_t length;
    size_t le;
    bool hasLe;
    bool extended;
};

static bool parseApdu(const uint8_t *raw, size_t size, Apdu &apdu) {
    if (raw == nullptr || size < 4) return false;
    apdu.cla = raw[0];
    apdu.ins = raw[1];
    apdu.p1 = raw[2];
    apdu.p2 = raw[3];
    apdu.data = nullptr;
    apdu.length = 0;
    apdu.le = 0;
    apdu.hasLe = false;
    apdu.extended = false;
    if (size == 4) return true;
    if (size == 5) {
        apdu.hasLe = true;
        apdu.le = raw[4] == 0 ? 256 : raw[4];
        return true;
    }
    if (raw[4] != 0) {
        size_t lc = raw[4];
        if (size != 5 + lc && size != 6 + lc) return false;
        apdu.data = raw + 5;
        apdu.length = lc;
        if (size == 6 + lc) {
            apdu.hasLe = true;
            apdu.le = raw[5 + lc] == 0 ? 256 : raw[5 + lc];
        }
        return true;
    }
    if (size == 7) {
        apdu.extended = true;
        apdu.hasLe = true;
        size_t le = ((size_t)raw[5] << 8) | raw[6];
        apdu.le = le == 0 ? 65536 : le;
        return true;
    }
    if (size < 7) return false;
    size_t lc = ((size_t)raw[5] << 8) | raw[6];
    if (lc == 0) return false;
    if (size != 7 + lc && size != 9 + lc) return false;
    apdu.extended = true;
    apdu.data = raw + 7;
    apdu.length = lc;
    if (size == 9 + lc) {
        apdu.hasLe = true;
        size_t le = ((size_t)raw[7 + lc] << 8) | raw[8 + lc];
        apdu.le = le == 0 ? 65536 : le;
    }
    return true;
}

FidoNfcSession::FidoNfcSession(uint8_t *requestStorage, size_t requestSize, uint8_t *responseStorage, size_t responseSize)
    : request(requestStorage), requestCapacity(requestSize), response(responseStorage), responseCapacity(responseSize) {}

void FidoNfcSession::clearBuffers() {
    volatile uint8_t *wipeRequest = request;
    for (size_t i = 0; i < requestLength; i++) wipeRequest[i] = 0;
    volatile uint8_t *wipeResponse = response;
    for (size_t i = 0; i < responseLength; i++) wipeResponse[i] = 0;
    requestLength = 0;
    responseLength = 0;
    responseSent = 0;
}

void FidoNfcSession::reset() {
    clearBuffers();
    state = STATE_IDLE;
    inlineWait = false;
    supportsGetResponse = false;
    keepaliveStatus = FIDO_NFC_SW_PROCESSING;
    finalStatus = FIDO_NFC_SW_OK;
    generationValue++;
}

size_t FidoNfcSession::status(uint8_t *out, uint16_t sw) {
    out[0] = (uint8_t)(sw >> 8);
    out[1] = (uint8_t)sw;
    return 2;
}

size_t FidoNfcSession::emit(uint8_t *out, size_t outSize, size_t limit) {
    size_t remaining = responseLength - responseSent;
    size_t take = remaining;
    if (take > limit) take = limit;
    if (take > FIDO_NFC_CHUNK) take = FIDO_NFC_CHUNK;
    if (outSize < 2) return 0;
    if (take > outSize - 2) take = outSize - 2;
    if (take > 0) memcpy(out, response + responseSent, take);
    responseSent += take;
    remaining -= take;
    uint16_t sw;
    if (remaining > 0) {
        sw = (uint16_t)(0x6100 | (remaining > 255 ? 0 : remaining));
        state = STATE_RESPONDING;
    } else {
        sw = finalStatus;
        clearBuffers();
        state = STATE_SELECTED;
    }
    out[take] = (uint8_t)(sw >> 8);
    out[take + 1] = (uint8_t)sw;
    return take + 2;
}

size_t FidoNfcSession::select(const uint8_t *data, size_t length, uint8_t *out, size_t outSize) {
    reset();
    if (length != sizeof(FIDO_AID) || memcmp(data, FIDO_AID, sizeof(FIDO_AID)) != 0) return status(out, FIDO_NFC_SW_NOT_FOUND);
    if (outSize < sizeof(VERSION_STRING) + 2) return 0;
    state = STATE_SELECTED;
    memcpy(out, VERSION_STRING, sizeof(VERSION_STRING));
    out[sizeof(VERSION_STRING)] = 0x90;
    out[sizeof(VERSION_STRING) + 1] = 0x00;
    return sizeof(VERSION_STRING) + 2;
}

size_t FidoNfcSession::message(uint8_t cla, uint8_t p1, const uint8_t *data, size_t length, size_t le, bool hasLe, bool extended, uint8_t *out) {
    if (busy()) return status(out, FIDO_NFC_SW_CONDITIONS);
    if (state == STATE_RESPONDING) {
        clearBuffers();
        state = STATE_SELECTED;
    }
    if (state == STATE_SELECTED) {
        requestLength = 0;
        requestKind = FIDO_NFC_CTAP2;
        supportsGetResponse = (p1 & 0x80) != 0;
        state = STATE_RECEIVING;
    }
    if (requestKind != FIDO_NFC_CTAP2 || requestLength + length > requestCapacity) {
        clearBuffers();
        state = STATE_SELECTED;
        return status(out, FIDO_NFC_SW_WRONG_LENGTH);
    }
    if (length > 0) memcpy(request + requestLength, data, length);
    requestLength += length;
    if (cla == 0x90) return status(out, FIDO_NFC_SW_OK);
    if (requestLength == 0) {
        state = STATE_SELECTED;
        return status(out, FIDO_NFC_SW_WRONG_LENGTH);
    }
    state = STATE_READY;
    inlineWait = !supportsGetResponse;
    inlineLimit = hasLe ? le : FIDO_NFC_CHUNK;
    keepaliveStatus = FIDO_NFC_SW_PROCESSING;
    if (inlineWait) return 0;
    return status(out, FIDO_NFC_SW_PROCESSING);
}

size_t FidoNfcSession::legacy(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t length, size_t le, bool hasLe, bool extended, uint8_t *out) {
    if (busy()) return status(out, FIDO_NFC_SW_CONDITIONS);
    clearBuffers();
    if (length + 9 > requestCapacity) {
        state = STATE_SELECTED;
        return status(out, FIDO_NFC_SW_WRONG_LENGTH);
    }
    request[0] = 0x00;
    request[1] = ins;
    request[2] = p1;
    request[3] = p2;
    request[4] = 0x00;
    request[5] = (uint8_t)(length >> 8);
    request[6] = (uint8_t)length;
    if (length > 0) memcpy(request + 7, data, length);
    request[7 + length] = 0x00;
    request[8 + length] = 0x00;
    requestLength = 9 + length;
    requestKind = FIDO_NFC_U2F;
    supportsGetResponse = false;
    inlineWait = true;
    inlineLimit = hasLe ? le : FIDO_NFC_CHUNK;
    keepaliveStatus = FIDO_NFC_SW_PROCESSING;
    state = STATE_READY;
    return 0;
}

size_t FidoNfcSession::handle(const uint8_t *raw, size_t size, uint8_t *out, size_t outSize) {
    if (outSize < 2) return 0;
    Apdu apdu;
    if (!parseApdu(raw, size, apdu)) return status(out, FIDO_NFC_SW_WRONG_LENGTH);
    if (apdu.cla == 0x00 && apdu.ins == 0xA4 && apdu.p1 == 0x04) return select(apdu.data, apdu.length, out, outSize);
    if (state == STATE_IDLE) return status(out, FIDO_NFC_SW_CONDITIONS);

    bool ctapClass = apdu.cla == 0x80 || apdu.cla == 0x90;
    if (ctapClass && apdu.ins == 0x10) return message(apdu.cla, apdu.p1, apdu.data, apdu.length, apdu.le, apdu.hasLe, apdu.extended, out);
    if (apdu.cla == 0x80 && apdu.ins == 0x11) {
        if (busy()) return status(out, keepaliveStatus);
        if (state == STATE_RESPONDING) return emit(out, outSize, apdu.hasLe ? apdu.le : FIDO_NFC_CHUNK);
        return status(out, FIDO_NFC_SW_CONDITIONS);
    }
    if (apdu.cla == 0x80 && apdu.ins == 0x12) {
        reset();
        state = STATE_IDLE;
        return status(out, FIDO_NFC_SW_OK);
    }
    if ((apdu.cla == 0x00 || apdu.cla == 0x80) && apdu.ins == 0xC0) {
        if (state == STATE_RESPONDING) return emit(out, outSize, apdu.hasLe ? apdu.le : FIDO_NFC_CHUNK);
        return status(out, FIDO_NFC_SW_CONDITIONS);
    }
    if (apdu.cla == 0x00 && (apdu.ins == 0x01 || apdu.ins == 0x02 || apdu.ins == 0x03)) {
        return legacy(apdu.ins, apdu.p1, apdu.p2, apdu.data, apdu.length, apdu.le, apdu.hasLe, apdu.extended, out);
    }
    if (ctapClass || apdu.cla == 0x00) return status(out, FIDO_NFC_SW_BAD_INS);
    return status(out, FIDO_NFC_SW_BAD_CLA);
}

size_t FidoNfcSession::takeInline(uint8_t *out, size_t outSize) {
    if (state != STATE_RESPONDING) return 0;
    inlineWait = false;
    return emit(out, outSize, inlineLimit);
}

bool FidoNfcSession::take() {
    if (state != STATE_READY) return false;
    state = STATE_PROCESSING;
    return true;
}

bool FidoNfcSession::complete(uint32_t forGeneration, const uint8_t *data, size_t length) {
    if (forGeneration != generationValue || state != STATE_PROCESSING) return false;
    volatile uint8_t *wipe = request;
    for (size_t i = 0; i < requestLength; i++) wipe[i] = 0;
    requestLength = 0;
    responseSent = 0;
    if (requestKind == FIDO_NFC_U2F) {
        if (data == nullptr || length < 2 || length - 2 > responseCapacity) {
            responseLength = 0;
            finalStatus = FIDO_NFC_SW_OTHER;
        } else {
            memcpy(response, data, length - 2);
            responseLength = length - 2;
            finalStatus = (uint16_t)(((uint16_t)data[length - 2] << 8) | data[length - 1]);
        }
    } else {
        finalStatus = FIDO_NFC_SW_OK;
        if (data == nullptr || length == 0 || length > responseCapacity) {
            response[0] = FIDO_NFC_CTAP_OTHER;
            responseLength = 1;
        } else {
            memcpy(response, data, length);
            responseLength = length;
        }
    }
    state = STATE_RESPONDING;
    return true;
}

void FidoNfcSession::setUserPresenceNeeded(bool needed) {
    keepaliveStatus = needed ? FIDO_NFC_SW_UP_NEEDED : FIDO_NFC_SW_PROCESSING;
}
