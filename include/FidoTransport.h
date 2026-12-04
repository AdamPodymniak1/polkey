#ifndef FIDO_TRANSPORT_H
#define FIDO_TRANSPORT_H

#include "TransportArbiter.h"

const uint32_t FIDO_BLE_CHANNEL = 0xFFFFFFFE;
const uint32_t FIDO_TUNNEL_CHANNEL = 0xFFFFFFFD;
const uint32_t FIDO_NFC_CHANNEL = 0xFFFFFFFC;

bool fidoTransportAdmit(FidoTransportId transport, FidoTouchClass touch);
void fidoTransportFinish(FidoTransportId transport);
bool fidoTransportActive(FidoTransportId transport);
bool fidoTransportConflicted(FidoTransportId transport);

#endif
