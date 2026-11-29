#include "CtapBle.h"
#include <string.h>

FidoBleResult FidoBleSession::fail(uint8_t error) {
    if (state == STATE_RECEIVING) reset();
    return {FIDO_BLE_SEND_ERROR, error};
}

FidoBleResult FidoBleSession::completeIfDone() {
    if (received < expected) return {FIDO_BLE_NOTHING, 0};
    state = STATE_READY_REQUEST;
    return {FIDO_BLE_REQUEST_READY, 0};
}

FidoBleResult FidoBleSession::write(const uint8_t *fragment, size_t length, uint32_t now) {
    if (fragment == nullptr || length == 0) return fail(FIDO_BLE_ERROR_INVALID_LEN);

    if (fragment[0] & 0x80) {
        uint8_t command = fragment[0];
        if (command == FIDO_BLE_CMD_CANCEL) {
            if (length != 3 || fragment[1] != 0 || fragment[2] != 0) return {FIDO_BLE_SEND_ERROR, FIDO_BLE_ERROR_INVALID_LEN};
            if (busy()) {
                cancelSeen = true;
                return {FIDO_BLE_CANCEL_SEEN, 0};
            }
            reset();
            return {FIDO_BLE_NOTHING, 0};
        }
        if (busy()) return {FIDO_BLE_SEND_ERROR, FIDO_BLE_ERROR_BUSY};
        if (state == STATE_RECEIVING) return fail(FIDO_BLE_ERROR_INVALID_SEQ);
        if (command != FIDO_BLE_CMD_PING && command != FIDO_BLE_CMD_MSG) return fail(FIDO_BLE_ERROR_INVALID_CMD);
        if (length < 3) return fail(FIDO_BLE_ERROR_INVALID_LEN);
        size_t declared = ((size_t)fragment[1] << 8) | fragment[2];
        size_t chunk = length - 3;
        if (declared > capacity || chunk > declared || (command == FIDO_BLE_CMD_MSG && declared == 0)) {
            return fail(FIDO_BLE_ERROR_INVALID_LEN);
        }
        reset();
        currentCommand = command;
        expected = declared;
        if (chunk > 0) memcpy(buffer, fragment + 3, chunk);
        received = chunk;
        lastFragmentAt = now;
        state = STATE_RECEIVING;
        return completeIfDone();
    }

    if (busy()) return {FIDO_BLE_SEND_ERROR, FIDO_BLE_ERROR_BUSY};
    if (state != STATE_RECEIVING) return {FIDO_BLE_SEND_ERROR, FIDO_BLE_ERROR_INVALID_SEQ};
    if (fragment[0] != nextSequence) return fail(FIDO_BLE_ERROR_INVALID_SEQ);
    size_t chunk = length - 1;
    if (chunk == 0 || chunk > expected - received) return fail(FIDO_BLE_ERROR_INVALID_LEN);
    memcpy(buffer + received, fragment + 1, chunk);
    received += chunk;
    nextSequence = (uint8_t)((nextSequence + 1) & 0x7F);
    lastFragmentAt = now;
    return completeIfDone();
}

bool FidoBleSession::expirePartial(uint32_t now) {
    if (state != STATE_RECEIVING || (uint32_t)(now - lastFragmentAt) < FIDO_BLE_FRAGMENT_TIMEOUT_MS) return false;
    reset();
    return true;
}

bool FidoBleSession::take() {
    if (state != STATE_READY_REQUEST) return false;
    state = STATE_PROCESSING_REQUEST;
    return true;
}

void FidoBleSession::finish() {
    if (busy()) reset();
}

void FidoBleSession::reset() {
    volatile uint8_t *wipe = buffer;
    for (size_t i = 0; i < received; i++) wipe[i] = 0;
    state = STATE_IDLE;
    currentCommand = 0;
    expected = 0;
    received = 0;
    nextSequence = 0;
    cancelSeen = false;
}

FidoBleFragmenter::FidoBleFragmenter(uint8_t commandByte, const uint8_t *payload, size_t payloadLength, size_t fragmentLimit)
    : command(commandByte), data(payload), length(payloadLength > 0xFFFF ? 0xFFFF : payloadLength),
      maxFragment(fragmentLimit < FIDO_BLE_MIN_FRAGMENT ? FIDO_BLE_MIN_FRAGMENT : fragmentLimit) {}

size_t FidoBleFragmenter::next(uint8_t *out) {
    if (!started) {
        started = true;
        out[0] = command;
        out[1] = (uint8_t)(length >> 8);
        out[2] = (uint8_t)length;
        size_t chunk = length < maxFragment - 3 ? length : maxFragment - 3;
        if (chunk > 0) memcpy(out + 3, data, chunk);
        sent = chunk;
        return 3 + chunk;
    }
    if (sent >= length) return 0;
    size_t chunk = length - sent < maxFragment - 1 ? length - sent : maxFragment - 1;
    out[0] = sequence;
    sequence = (uint8_t)((sequence + 1) & 0x7F);
    memcpy(out + 1, data + sent, chunk);
    sent += chunk;
    return 1 + chunk;
}

size_t fidoBleFragmentSize(uint16_t mtu) {
    if (mtu < FIDO_BLE_MIN_FRAGMENT + 3) return FIDO_BLE_MIN_FRAGMENT;
    size_t size = (size_t)mtu - 3;
    return size > FIDO_BLE_MAX_FRAGMENT ? FIDO_BLE_MAX_FRAGMENT : size;
}

bool fidoBleChooseRevision(const uint8_t *value, size_t length, uint8_t &revisionOut) {
    if (value == nullptr || length == 0) return false;
    for (size_t i = 1; i < length; i++) {
        if (value[i] != 0) return false;
    }
    if (value[0] != FIDO_BLE_REVISION_U2F_1_2 && value[0] != FIDO_BLE_REVISION_FIDO2) return false;
    revisionOut = value[0];
    return true;
}

bool fidoBleCarriesU2f(uint8_t revision, const uint8_t *data, size_t length) {
    if (revision == FIDO_BLE_REVISION_U2F_1_2) return true;
    return length >= 4 && data[0] == 0x00;
}
