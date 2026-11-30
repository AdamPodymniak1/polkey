#include "CtapTunnel.h"
#include "TransportArbiter.h"

bool ctapTunnelPinSubcommandAllowed(uint64_t subcommand) {
    return subcommand == 1 || subcommand == 2 || subcommand == 5 || subcommand == 6 || subcommand == 7 || subcommand == 9;
}

CtapTunnelVerdict ctapTunnelCheck(const uint8_t *request, size_t length) {
    if (request == nullptr || length == 0) return CTAP_TUNNEL_BAD_REQUEST;
    if (length > CTAP_TUNNEL_MAX_REQUEST) return CTAP_TUNNEL_TOO_LARGE;
    switch (request[0]) {
        case 0x01:
        case 0x02:
            return length > 1 ? CTAP_TUNNEL_OK : CTAP_TUNNEL_BAD_REQUEST;
        case 0x04:
        case 0x08:
        case 0x0B:
            return length == 1 ? CTAP_TUNNEL_OK : CTAP_TUNNEL_BAD_REQUEST;
        case 0x06:
            return ctapTunnelPinSubcommandAllowed(fidoClientPinSubcommand(request + 1, length - 1)) ? CTAP_TUNNEL_OK
                                                                                                      : CTAP_TUNNEL_NOT_ALLOWED;
        default:
            return CTAP_TUNNEL_NOT_ALLOWED;
    }
}

bool CtapTunnelSlot::submit(const CtapTunnelRequest &incoming) {
    if (state != STATE_IDLE) return false;
    request = incoming;
    cancelSeen = false;
    state = STATE_WAITING;
    return true;
}

bool CtapTunnelSlot::take(CtapTunnelRequest &out) {
    if (state != STATE_WAITING) return false;
    state = STATE_PROCESSING;
    out = request;
    return true;
}

bool CtapTunnelSlot::cancel(uint32_t id) {
    if (state == STATE_IDLE || request.id != id) return false;
    cancelSeen = true;
    return true;
}

bool CtapTunnelSlot::cancelled(uint32_t currentEpoch) const {
    return state == STATE_IDLE || cancelSeen || request.epoch != currentEpoch;
}

void CtapTunnelSlot::release() {
    state = STATE_IDLE;
    cancelSeen = false;
    request = CtapTunnelRequest();
}
