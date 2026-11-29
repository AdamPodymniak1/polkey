#ifndef TOUCH_CONTROL_H
#define TOUCH_CONTROL_H

#include "TouchArbiter.h"

const uint32_t TOUCH_WAIT_MS = 15000;
const uint32_t TOUCH_ENROLL_MS = 60000;

bool touchBeginSerial(uint32_t timeoutMs = TOUCH_WAIT_MS);
TouchSerialState touchSerialState();
void touchEndSerial();
bool touchBeginFido();
void touchEndFido();

#endif
