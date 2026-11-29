#include "ManagementLink.h"
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "BleFido.h"
#include "CryptoManager.h"

static LinkId owner = LINK_NONE;
static uint32_t ownerGeneration = 0;

static void lockTerminal() {
    if (terminalMutex != NULL) xSemaphoreTake(terminalMutex, portMAX_DELAY);
}

static void unlockTerminal() {
    if (terminalMutex != NULL) xSemaphoreGive(terminalMutex);
}

LinkId linkOwner() {
    return owner;
}

void linkClaim(LinkId link) {
    uint32_t generation = bleConnectionGeneration();
    lockTerminal();
    owner = link;
    ownerGeneration = generation;
    unlockTerminal();
}

void linkRelease() {
    lockTerminal();
    owner = LINK_NONE;
    ownerGeneration = 0;
    unlockTerminal();
}

bool linkLost() {
    return owner == LINK_BLE && ownerGeneration != bleConnectionGeneration();
}

void linkWrite(const String &line) {
    if (owner == LINK_BLE) {
        bleManagementSendLine(ownerGeneration, line.c_str(), line.length());
    } else {
        Serial.println(line);
    }
}

void linkSendError(LinkId link, const char *code) {
    String line = String("{\"type\":\"error\",\"module\":\"SYS\",\"error_code\":\"") + code + "\"}";
    uint32_t generation = bleConnectionGeneration();
    lockTerminal();
    if (link == LINK_BLE) bleManagementSendLine(generation, line.c_str(), line.length());
    else Serial.println(line);
    unlockTerminal();
}
