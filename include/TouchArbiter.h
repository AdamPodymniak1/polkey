#ifndef TOUCH_ARBITER_H
#define TOUCH_ARBITER_H

#include <stdint.h>

enum TouchSerialState { TOUCH_SERIAL_IDLE, TOUCH_SERIAL_ACTIVE, TOUCH_SERIAL_CONFLICT, TOUCH_SERIAL_EXPIRED };

class TouchArbiter {
public:
    bool beginSerial(uint32_t now, uint32_t timeoutMs);
    TouchSerialState serialState(uint32_t now) const;
    void endSerial();
    bool beginFido(uint32_t now);
    void endFido();
    bool fidoActive() const { return fidoHolders > 0; }

private:
    bool serialOpen = false;
    bool serialConflict = false;
    uint32_t serialStarted = 0;
    uint32_t serialTimeout = 0;
    uint16_t fidoHolders = 0;
};

#endif
