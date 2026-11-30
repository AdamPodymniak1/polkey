#ifndef CTAP_TUNNEL_PORT_H
#define CTAP_TUNNEL_PORT_H

#include <Arduino.h>
#include "CtapTunnel.h"

void ctapTunnelSubmit(uint32_t id, const char *encoded);
void ctapTunnelCancel(uint32_t id);
bool ctapTunnelBusy();
bool ctapTunnelTake(CtapTunnelRequest &out);
bool ctapTunnelCancelled();
void ctapTunnelKeepalive(uint8_t status);
void ctapTunnelRespond(const uint8_t *data, size_t length);
void ctapTunnelFinish();

#endif
