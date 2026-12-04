#ifndef TRANSPORT_ARBITER_H
#define TRANSPORT_ARBITER_H

#include <stddef.h>
#include <stdint.h>

enum FidoTransportId { FIDO_TRANSPORT_USB = 0, FIDO_TRANSPORT_BLE = 1, FIDO_TRANSPORT_TUNNEL = 2, FIDO_TRANSPORT_NFC = 3 };
const int FIDO_TRANSPORT_COUNT = 4;
enum FidoTouchClass { FIDO_TOUCH_NONE = 0, FIDO_TOUCH_SELECTION = 1, FIDO_TOUCH_OPERATION = 2 };

FidoTouchClass fidoClassifyCtap2(const uint8_t *request, size_t length);
uint64_t fidoClientPinSubcommand(const uint8_t *body, size_t length);
FidoTouchClass fidoClassifyU2f(const uint8_t *apdu, size_t length);

class TransportArbiter {
public:
    bool admit(FidoTransportId transport, FidoTouchClass touch);
    void finish(FidoTransportId transport);
    bool active(FidoTransportId transport) const { return slots[transport].active; }
    bool conflicted(FidoTransportId transport) const { return slots[transport].conflicted; }

private:
    struct Slot {
        bool active = false;
        bool conflicted = false;
        FidoTouchClass touch = FIDO_TOUCH_NONE;
    };

    Slot slots[FIDO_TRANSPORT_COUNT];
};

#endif
