#ifndef NFC_LINK_H
#define NFC_LINK_H

#include <stddef.h>
#include <stdint.h>

const uint8_t NFC_LINK_AID[8] = {0xF0, 'P', 'O', 'L', 'K', 'E', 'Y', 0x01};
const size_t NFC_LINK_CHUNK = 232;
const size_t NFC_LINK_RING = 4096;

const uint8_t NFC_LINK_INS_WRITE = 0x20;
const uint8_t NFC_LINK_INS_READ = 0x21;
const uint8_t NFC_LINK_INS_CLOSE = 0x22;

class NfcLinkChannel {
public:
    NfcLinkChannel(uint8_t *inboundStorage, uint8_t *outboundStorage, size_t capacity);

    size_t handle(const uint8_t *apdu, size_t length, uint8_t *out, size_t outSize);
    void deselect() { selectedFlag = false; }
    bool selected() const { return selectedFlag; }

    size_t receive(uint8_t *out, size_t capacity);
    size_t send(const uint8_t *data, size_t length);
    void clearOutbound();
    uint32_t generation() const { return generationValue; }

private:
    struct Ring {
        uint8_t *store;
        size_t capacity;
        size_t head;
        size_t count;
        size_t free() const { return capacity - count; }
        size_t push(const uint8_t *data, size_t length);
        size_t pop(uint8_t *out, size_t length);
        void clear();
    };

    Ring inbound;
    Ring outbound;
    bool selectedFlag = false;
    uint32_t generationValue = 1;
};

bool nfcLinkIsSelect(const uint8_t *apdu, size_t length);

#endif
