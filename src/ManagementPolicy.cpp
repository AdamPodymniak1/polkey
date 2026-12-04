#include "ManagementPolicy.h"
#include <string.h>

bool managementMayClaim(LinkId requester, LinkId owner, bool authenticated, bool busy, uint32_t idleMs) {
    if (requester == LINK_NONE) return false;
    if (owner == LINK_NONE || owner == requester || requester == LINK_USB) return true;
    return !authenticated && !busy && idleMs >= LINK_TAKEOVER_IDLE_MS;
}

bool managementCommandAllowed(LinkId link, const char *command) {
    if (link == LINK_USB) return true;
    if (link != LINK_BLE && link != LINK_NFC) return false;
    static const char *usbOnly[] = {"FACTORY_RESET", "CREATE_PIN", "set_pin", "PROVISION_ATTESTATION"};
    for (const char *name : usbOnly) {
        if (strcmp(command, name) == 0) return false;
    }
    return true;
}
