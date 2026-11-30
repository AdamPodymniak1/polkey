#include "TransportArbiter.h"
#include "CborEngine.h"
#include <string.h>

static bool assertionIsSilent(const uint8_t *body, size_t length) {
    CborParser parser(body, length);
    uint8_t type;
    uint64_t pairs;
    if (!parser.readTypeAndValue(type, pairs) || type != 5 || pairs > MAX_CBOR_ELEMENTS) return false;
    for (uint64_t i = 0; i < pairs; i++) {
        uint8_t keyType;
        uint64_t key;
        if (!parser.readTypeAndValue(keyType, key) || keyType != 0) return false;
        if (key != 5) {
            if (!parser.skipValue()) return false;
            continue;
        }
        uint8_t mapType;
        uint64_t options;
        if (!parser.readTypeAndValue(mapType, options) || mapType != 5 || options > MAX_CBOR_ELEMENTS) return false;
        for (uint64_t j = 0; j < options; j++) {
            char name[8] = {0};
            if (!parser.readTextString(name, sizeof(name))) return false;
            uint8_t valueType;
            uint64_t value;
            if (!parser.readTypeAndValue(valueType, value) || valueType != 7) return false;
            if (strcmp(name, "up") == 0) return value == 20;
        }
        return false;
    }
    return false;
}

uint64_t fidoClientPinSubcommand(const uint8_t *body, size_t length) {
    CborParser parser(body, length);
    uint8_t type;
    uint64_t pairs;
    if (!parser.readTypeAndValue(type, pairs) || type != 5 || pairs > MAX_CBOR_ELEMENTS) return 0;
    for (uint64_t i = 0; i < pairs; i++) {
        uint8_t keyType;
        uint64_t key;
        if (!parser.readTypeAndValue(keyType, key) || keyType != 0) return 0;
        if (key == 2) {
            uint8_t valueType;
            uint64_t value;
            return parser.readTypeAndValue(valueType, value) && valueType == 0 ? value : 0;
        }
        if (!parser.skipValue()) return 0;
    }
    return 0;
}

FidoTouchClass fidoClassifyCtap2(const uint8_t *request, size_t length) {
    if (request == nullptr || length == 0) return FIDO_TOUCH_NONE;
    switch (request[0]) {
        case 0x01:
        case 0x07:
        case 0x09:
        case 0x0C:
        case 0x40:
            return FIDO_TOUCH_OPERATION;
        case 0x02:
            return assertionIsSilent(request + 1, length - 1) ? FIDO_TOUCH_NONE : FIDO_TOUCH_OPERATION;
        case 0x06:
            return fidoClientPinSubcommand(request + 1, length - 1) == 6 ? FIDO_TOUCH_OPERATION : FIDO_TOUCH_NONE;
        case 0x0B:
            return FIDO_TOUCH_SELECTION;
        default:
            return FIDO_TOUCH_NONE;
    }
}

FidoTouchClass fidoClassifyU2f(const uint8_t *apdu, size_t length) {
    if (apdu == nullptr || length < 4) return FIDO_TOUCH_NONE;
    if (apdu[1] == 0x01) return FIDO_TOUCH_OPERATION;
    if (apdu[1] == 0x02 && apdu[2] != 0x07) return FIDO_TOUCH_OPERATION;
    return FIDO_TOUCH_NONE;
}

bool TransportArbiter::admit(FidoTransportId transport, FidoTouchClass touch) {
    Slot &own = slots[transport];
    bool refused = false;
    for (int i = 0; i < FIDO_TRANSPORT_COUNT; i++) {
        Slot &other = slots[i];
        if (i == transport || !other.active) continue;
        bool bothSelect = touch == FIDO_TOUCH_SELECTION && other.touch == FIDO_TOUCH_SELECTION;
        if (touch != FIDO_TOUCH_NONE && other.touch != FIDO_TOUCH_NONE && !bothSelect) other.conflicted = true;
        refused = true;
    }
    if (refused) return false;
    own.active = true;
    if (touch > own.touch) own.touch = touch;
    return true;
}

void TransportArbiter::finish(FidoTransportId transport) {
    slots[transport] = Slot();
}
