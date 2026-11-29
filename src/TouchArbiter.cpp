#include "TouchArbiter.h"

bool TouchArbiter::beginSerial(uint32_t now, uint32_t timeoutMs) {
    if (fidoHolders > 0 || serialState(now) == TOUCH_SERIAL_ACTIVE) return false;
    serialOpen = true;
    serialConflict = false;
    serialStarted = now;
    serialTimeout = timeoutMs;
    return true;
}

TouchSerialState TouchArbiter::serialState(uint32_t now) const {
    if (!serialOpen) return TOUCH_SERIAL_IDLE;
    if (serialConflict) return TOUCH_SERIAL_CONFLICT;
    if ((uint32_t)(now - serialStarted) >= serialTimeout) return TOUCH_SERIAL_EXPIRED;
    return TOUCH_SERIAL_ACTIVE;
}

void TouchArbiter::endSerial() {
    serialOpen = false;
    serialConflict = false;
}

bool TouchArbiter::beginFido(uint32_t now) {
    if (serialState(now) == TOUCH_SERIAL_ACTIVE) {
        serialConflict = true;
        return false;
    }
    fidoHolders++;
    return true;
}

void TouchArbiter::endFido() {
    if (fidoHolders > 0) fidoHolders--;
}
