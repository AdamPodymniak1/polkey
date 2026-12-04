#ifndef CTAP_NFC_H
#define CTAP_NFC_H

#include <stddef.h>
#include <stdint.h>

const size_t FIDO_NFC_CHUNK = 240;
const size_t FIDO_NFC_MAX_APDU = 262;
const size_t FIDO_NFC_MAX_REQUEST = 8192;
const size_t FIDO_NFC_MAX_RESPONSE = 8192;

const uint16_t FIDO_NFC_SW_OK = 0x9000;
const uint16_t FIDO_NFC_SW_PROCESSING = 0x9100;
const uint16_t FIDO_NFC_SW_UP_NEEDED = 0x9101;
const uint16_t FIDO_NFC_SW_WRONG_LENGTH = 0x6700;
const uint16_t FIDO_NFC_SW_CONDITIONS = 0x6985;
const uint16_t FIDO_NFC_SW_NOT_FOUND = 0x6A82;
const uint16_t FIDO_NFC_SW_BAD_INS = 0x6D00;
const uint16_t FIDO_NFC_SW_BAD_CLA = 0x6E00;
const uint16_t FIDO_NFC_SW_OTHER = 0x6F00;

const uint8_t FIDO_NFC_CTAP_OTHER = 0x7F;

enum FidoNfcKind { FIDO_NFC_CTAP2, FIDO_NFC_U2F };

class FidoNfcSession {
public:
    FidoNfcSession(uint8_t *requestStorage, size_t requestSize, uint8_t *responseStorage, size_t responseSize);

    size_t handle(const uint8_t *apdu, size_t length, uint8_t *out, size_t outSize);
    size_t takeInline(uint8_t *out, size_t outSize);
    void reset();

    bool take();
    bool complete(uint32_t forGeneration, const uint8_t *data, size_t length);
    void setUserPresenceNeeded(bool needed);

    bool selected() const { return state != STATE_IDLE; }
    bool ready() const { return state == STATE_READY; }
    bool processing() const { return state == STATE_PROCESSING; }
    bool busy() const { return state == STATE_READY || state == STATE_PROCESSING; }
    bool waitingInline() const { return inlineWait && busy(); }
    bool responseReady() const { return state == STATE_RESPONDING; }
    bool current(uint32_t forGeneration) const { return forGeneration == generationValue && busy(); }
    uint32_t generation() const { return generationValue; }
    FidoNfcKind kind() const { return requestKind; }
    const uint8_t *data() const { return request; }
    size_t length() const { return requestLength; }

private:
    enum State { STATE_IDLE, STATE_SELECTED, STATE_RECEIVING, STATE_READY, STATE_PROCESSING, STATE_RESPONDING };

    size_t status(uint8_t *out, uint16_t sw);
    size_t emit(uint8_t *out, size_t outSize, size_t limit);
    size_t select(const uint8_t *data, size_t length, uint8_t *out, size_t outSize);
    size_t message(uint8_t cla, uint8_t p1, const uint8_t *data, size_t length, size_t le, bool hasLe, bool extended, uint8_t *out);
    size_t legacy(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t length, size_t le, bool hasLe, bool extended, uint8_t *out);
    void clearBuffers();

    uint8_t *request;
    size_t requestCapacity;
    uint8_t *response;
    size_t responseCapacity;
    State state = STATE_IDLE;
    FidoNfcKind requestKind = FIDO_NFC_CTAP2;
    size_t requestLength = 0;
    size_t responseLength = 0;
    size_t responseSent = 0;
    uint16_t finalStatus = FIDO_NFC_SW_OK;
    uint16_t keepaliveStatus = FIDO_NFC_SW_PROCESSING;
    bool inlineWait = false;
    bool supportsGetResponse = false;
    size_t inlineLimit = FIDO_NFC_CHUNK;
    uint32_t generationValue = 0;
};

#endif
