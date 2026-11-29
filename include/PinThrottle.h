#ifndef PIN_THROTTLE_H
#define PIN_THROTTLE_H

#include <stdint.h>

const int PIN_FREE_ATTEMPTS = 3;
const int PIN_WIPE_ATTEMPTS = 10;
const uint32_t PIN_MAX_RETRY_DELAY_MS = 30000UL;

inline bool pinAttemptNeedsTouch(int failures) {
    return failures >= PIN_FREE_ATTEMPTS;
}

inline bool pinAttemptCanWipe(int failures) {
    return failures >= PIN_WIPE_ATTEMPTS - 1;
}

inline uint32_t pinRetryDelayMs(int failures) {
    if (failures < PIN_FREE_ATTEMPTS) return 0;
    int step = failures - PIN_FREE_ATTEMPTS;
    if (step >= 5) return PIN_MAX_RETRY_DELAY_MS;
    return 1000UL << step;
}

#endif
