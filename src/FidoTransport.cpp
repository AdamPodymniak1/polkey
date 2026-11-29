#include "FidoTransport.h"
#include <freertos/FreeRTOS.h>

static TransportArbiter arbiter;
static portMUX_TYPE arbiterLock = portMUX_INITIALIZER_UNLOCKED;

bool fidoTransportAdmit(FidoTransportId transport, FidoTouchClass touch) {
    portENTER_CRITICAL(&arbiterLock);
    bool admitted = arbiter.admit(transport, touch);
    portEXIT_CRITICAL(&arbiterLock);
    return admitted;
}

void fidoTransportFinish(FidoTransportId transport) {
    portENTER_CRITICAL(&arbiterLock);
    arbiter.finish(transport);
    portEXIT_CRITICAL(&arbiterLock);
}

bool fidoTransportActive(FidoTransportId transport) {
    portENTER_CRITICAL(&arbiterLock);
    bool active = arbiter.active(transport);
    portEXIT_CRITICAL(&arbiterLock);
    return active;
}

bool fidoTransportConflicted(FidoTransportId transport) {
    portENTER_CRITICAL(&arbiterLock);
    bool conflicted = arbiter.conflicted(transport);
    portEXIT_CRITICAL(&arbiterLock);
    return conflicted;
}
