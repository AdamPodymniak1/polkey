#ifndef MANAGEMENT_POLICY_H
#define MANAGEMENT_POLICY_H

#include <stdint.h>

enum LinkId { LINK_NONE, LINK_USB, LINK_BLE, LINK_NFC };

const uint32_t LINK_TAKEOVER_IDLE_MS = 30000;

bool managementMayClaim(LinkId requester, LinkId owner, bool authenticated, bool busy, uint32_t idleMs);
bool managementCommandAllowed(LinkId link, const char *command);

#endif
