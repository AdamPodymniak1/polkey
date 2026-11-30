#ifndef CTAP_TUNNEL_H
#define CTAP_TUNNEL_H

#include <stddef.h>
#include <stdint.h>

const size_t CTAP_TUNNEL_MAX_REQUEST = 4096;
const size_t CTAP_TUNNEL_CHUNK = 768;

enum CtapTunnelVerdict { CTAP_TUNNEL_OK, CTAP_TUNNEL_BAD_REQUEST, CTAP_TUNNEL_TOO_LARGE, CTAP_TUNNEL_NOT_ALLOWED };

bool ctapTunnelPinSubcommandAllowed(uint64_t subcommand);
CtapTunnelVerdict ctapTunnelCheck(const uint8_t *request, size_t length);

struct CtapTunnelRequest {
    uint32_t id = 0;
    uint32_t epoch = 0;
    uint8_t *data = nullptr;
    size_t length = 0;
};

class CtapTunnelSlot {
public:
    bool submit(const CtapTunnelRequest &request);
    bool take(CtapTunnelRequest &out);
    bool cancel(uint32_t id);
    bool cancelled(uint32_t currentEpoch) const;
    bool occupied() const { return state != STATE_IDLE; }
    const CtapTunnelRequest &current() const { return request; }
    void release();

private:
    enum State { STATE_IDLE, STATE_WAITING, STATE_PROCESSING };

    State state = STATE_IDLE;
    bool cancelSeen = false;
    CtapTunnelRequest request;
};

#endif
