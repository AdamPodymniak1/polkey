#include "NfcLink.h"
#include <string.h>

static const uint8_t SW_OK[2] = {0x90, 0x00};
static const uint8_t SW_FULL[2] = {0x69, 0x85};
static const uint8_t SW_WRONG_LENGTH[2] = {0x67, 0x00};
static const uint8_t SW_BAD_INS[2] = {0x6D, 0x00};
static const uint8_t SELECT_ANSWER[4] = {'P', 'L', 'K', '1'};

static size_t status(uint8_t *out, size_t outSize, const uint8_t sw[2]) {
    if (outSize < 2) return 0;
    out[0] = sw[0];
    out[1] = sw[1];
    return 2;
}

bool nfcLinkIsSelect(const uint8_t *apdu, size_t length) {
    if (apdu == nullptr || length < 5 + sizeof(NFC_LINK_AID)) return false;
    if (apdu[0] != 0x00 || apdu[1] != 0xA4 || apdu[2] != 0x04) return false;
    size_t lc = apdu[4];
    if (lc != sizeof(NFC_LINK_AID) || length < 5 + lc) return false;
    return memcmp(apdu + 5, NFC_LINK_AID, sizeof(NFC_LINK_AID)) == 0;
}

size_t NfcLinkChannel::Ring::push(const uint8_t *data, size_t length) {
    if (length > free()) length = free();
    size_t tail = (head + count) % capacity;
    for (size_t i = 0; i < length; i++) store[(tail + i) % capacity] = data[i];
    count += length;
    return length;
}

size_t NfcLinkChannel::Ring::pop(uint8_t *out, size_t length) {
    if (length > count) length = count;
    for (size_t i = 0; i < length; i++) {
        out[i] = store[(head + i) % capacity];
        store[(head + i) % capacity] = 0;
    }
    head = (head + length) % capacity;
    count -= length;
    return length;
}

void NfcLinkChannel::Ring::clear() {
    for (size_t i = 0; i < capacity; i++) store[i] = 0;
    head = 0;
    count = 0;
}

NfcLinkChannel::NfcLinkChannel(uint8_t *inboundStorage, uint8_t *outboundStorage, size_t capacity)
    : inbound{inboundStorage, capacity, 0, 0}, outbound{outboundStorage, capacity, 0, 0} {}

size_t NfcLinkChannel::handle(const uint8_t *apdu, size_t length, uint8_t *out, size_t outSize) {
    if (nfcLinkIsSelect(apdu, length)) {
        selectedFlag = true;
        if (outSize < sizeof(SELECT_ANSWER) + 2) return 0;
        memcpy(out, SELECT_ANSWER, sizeof(SELECT_ANSWER));
        memcpy(out + sizeof(SELECT_ANSWER), SW_OK, 2);
        return sizeof(SELECT_ANSWER) + 2;
    }
    if (length >= 4 && apdu[0] == 0x00 && apdu[1] == 0xA4) {
        selectedFlag = false;
        return 0;
    }
    if (!selectedFlag) return 0;
    if (length < 4 || apdu[0] != 0x80) return status(out, outSize, SW_BAD_INS);
    uint8_t ins = apdu[1];
    if (ins == NFC_LINK_INS_WRITE) {
        if (length < 6) return status(out, outSize, SW_WRONG_LENGTH);
        size_t lc = apdu[4];
        if (lc == 0 || lc > NFC_LINK_CHUNK || length != 5 + lc) return status(out, outSize, SW_WRONG_LENGTH);
        if (inbound.free() < lc) return status(out, outSize, SW_FULL);
        inbound.push(apdu + 5, lc);
        return status(out, outSize, SW_OK);
    }
    if (ins == NFC_LINK_INS_READ) {
        if (outSize < NFC_LINK_CHUNK + 3) return 0;
        size_t take = outbound.pop(out + 1, NFC_LINK_CHUNK);
        out[0] = outbound.count > 0 ? 1 : 0;
        memcpy(out + 1 + take, SW_OK, 2);
        return 1 + take + 2;
    }
    if (ins == NFC_LINK_INS_CLOSE) {
        inbound.clear();
        outbound.clear();
        generationValue++;
        return status(out, outSize, SW_OK);
    }
    return status(out, outSize, SW_BAD_INS);
}

size_t NfcLinkChannel::receive(uint8_t *out, size_t capacity) {
    return inbound.pop(out, capacity);
}

size_t NfcLinkChannel::send(const uint8_t *data, size_t length) {
    return outbound.push(data, length);
}

void NfcLinkChannel::clearOutbound() {
    outbound.clear();
}
