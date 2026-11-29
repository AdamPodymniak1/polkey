#ifndef TRANSPORT_ARBITER_H
#define TRANSPORT_ARBITER_H

#include <stddef.h>
#include <stdint.h>

enum FidoTransportId { FIDO_TRANSPORT_USB = 0, FIDO_TRANSPORT_BLE = 1 };
enum FidoTouchClass { FIDO_TOUCH_NONE = 0, FIDO_TOUCH_SELECTION = 1, FIDO_TOUCH_OPERATION = 2 };

FidoTouchClass fidoClassifyCtap2(const uint8_t *request, size_t length);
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

    Slot slots[2];
};

#endif
