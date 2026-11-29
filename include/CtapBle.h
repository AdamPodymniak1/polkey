#ifndef CTAP_BLE_H
#define CTAP_BLE_H

#include <stddef.h>
#include <stdint.h>

const uint8_t FIDO_BLE_CMD_PING = 0x81;
const uint8_t FIDO_BLE_CMD_KEEPALIVE = 0x82;
const uint8_t FIDO_BLE_CMD_MSG = 0x83;
const uint8_t FIDO_BLE_CMD_CANCEL = 0xBE;
const uint8_t FIDO_BLE_CMD_ERROR = 0xBF;

const uint8_t FIDO_BLE_STATUS_PROCESSING = 0x01;
const uint8_t FIDO_BLE_STATUS_UP_NEEDED = 0x02;

const uint8_t FIDO_BLE_ERROR_INVALID_CMD = 0x01;
const uint8_t FIDO_BLE_ERROR_INVALID_LEN = 0x03;
const uint8_t FIDO_BLE_ERROR_INVALID_SEQ = 0x04;
const uint8_t FIDO_BLE_ERROR_TIMEOUT = 0x05;
const uint8_t FIDO_BLE_ERROR_BUSY = 0x06;
const uint8_t FIDO_BLE_ERROR_OTHER = 0x7F;

const uint8_t FIDO_BLE_REVISION_U2F_1_2 = 0x40;
const uint8_t FIDO_BLE_REVISION_FIDO2 = 0x20;
const uint8_t FIDO_BLE_SUPPORTED_REVISIONS = FIDO_BLE_REVISION_U2F_1_2 | FIDO_BLE_REVISION_FIDO2;

const size_t FIDO_BLE_MIN_FRAGMENT = 20;
const size_t FIDO_BLE_MAX_FRAGMENT = 512;
const size_t FIDO_BLE_MAX_MESSAGE = 8192;
const uint32_t FIDO_BLE_FRAGMENT_TIMEOUT_MS = 3000;
const uint32_t FIDO_BLE_KEEPALIVE_MS = 400;

enum FidoBleAction { FIDO_BLE_NOTHING, FIDO_BLE_SEND_ERROR, FIDO_BLE_REQUEST_READY, FIDO_BLE_CANCEL_SEEN };

struct FidoBleResult {
    FidoBleAction action;
    uint8_t error;
};

class FidoBleSession {
public:
    FidoBleSession(uint8_t *storage, size_t storageSize) : buffer(storage), capacity(storageSize) {}

    FidoBleResult write(const uint8_t *fragment, size_t length, uint32_t now);
    bool expirePartial(uint32_t now);
    bool take();
    void finish();
    void reset();

    bool waiting() const { return state == STATE_READY_REQUEST; }
    bool busy() const { return state == STATE_READY_REQUEST || state == STATE_PROCESSING_REQUEST; }
    bool processing() const { return state == STATE_PROCESSING_REQUEST; }
    bool cancelled() const { return cancelSeen; }
    uint8_t command() const { return currentCommand; }
    const uint8_t *data() const { return buffer; }
    size_t length() const { return expected; }

private:
    enum State { STATE_IDLE, STATE_RECEIVING, STATE_READY_REQUEST, STATE_PROCESSING_REQUEST };

    FidoBleResult fail(uint8_t error);
    FidoBleResult completeIfDone();

    uint8_t *buffer;
    size_t capacity;
    State state = STATE_IDLE;
    uint8_t currentCommand = 0;
    size_t expected = 0;
    size_t received = 0;
    uint8_t nextSequence = 0;
    uint32_t lastFragmentAt = 0;
    bool cancelSeen = false;
};

class FidoBleFragmenter {
public:
    FidoBleFragmenter(uint8_t command, const uint8_t *data, size_t length, size_t maxFragment);
    size_t next(uint8_t *out);

private:
    uint8_t command;
    const uint8_t *data;
    size_t length;
    size_t maxFragment;
    size_t sent = 0;
    uint8_t sequence = 0;
    bool started = false;
};

size_t fidoBleFragmentSize(uint16_t mtu);
bool fidoBleChooseRevision(const uint8_t *value, size_t length, uint8_t &revisionOut);
bool fidoBleCarriesU2f(uint8_t revision, const uint8_t *data, size_t length);

#endif
