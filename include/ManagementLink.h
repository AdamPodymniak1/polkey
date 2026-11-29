#ifndef MANAGEMENT_LINK_H
#define MANAGEMENT_LINK_H

#include <Arduino.h>
#include "ManagementPolicy.h"

LinkId linkOwner();
void linkClaim(LinkId link);
void linkRelease();
bool linkLost();
void linkWrite(const String &line);
void linkSendError(LinkId link, const char *code);

#endif
