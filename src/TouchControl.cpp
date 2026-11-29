#include "TouchControl.h"
#include <Arduino.h>
#include <freertos/FreeRTOS.h>

static TouchArbiter arbiter;
static portMUX_TYPE arbiterLock = portMUX_INITIALIZER_UNLOCKED;

bool touchBeginSerial(uint32_t timeoutMs) {
    uint32_t now = millis();
    portENTER_CRITICAL(&arbiterLock);
    bool ok = arbiter.beginSerial(now, timeoutMs);
    portEXIT_CRITICAL(&arbiterLock);
    return ok;
}

TouchSerialState touchSerialState() {
    uint32_t now = millis();
    portENTER_CRITICAL(&arbiterLock);
    TouchSerialState state = arbiter.serialState(now);
    portEXIT_CRITICAL(&arbiterLock);
    return state;
}

void touchEndSerial() {
    portENTER_CRITICAL(&arbiterLock);
    arbiter.endSerial();
    portEXIT_CRITICAL(&arbiterLock);
}

bool touchBeginFido() {
    uint32_t now = millis();
    portENTER_CRITICAL(&arbiterLock);
    bool ok = arbiter.beginFido(now);
    portEXIT_CRITICAL(&arbiterLock);
    return ok;
}

void touchEndFido() {
    portENTER_CRITICAL(&arbiterLock);
    arbiter.endFido();
    portEXIT_CRITICAL(&arbiterLock);
}
