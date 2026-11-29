#ifndef BLE_FIDO_H
#define BLE_FIDO_H

#include <stddef.h>
#include <stdint.h>
#include "FeatureConfig.h"

struct BleStatus {
    bool enabled;
    bool running;
    bool connected;
    bool secured;
    bool pairing;
    int bonds;
    uint16_t mtu;
};

enum BleEventKind { BLE_EVENT_PASSKEY, BLE_EVENT_PAIRED, BLE_EVENT_PAIRING_FAILED, BLE_EVENT_PAIRING_ENDED };

struct BleEvent {
    BleEventKind kind;
    uint32_t passkey;
};

struct BleRequest {
    uint8_t command;
    uint8_t revision;
    uint32_t generation;
    uint8_t *data;
    uint16_t length;
};

bool bleEnabledSetting();
bool bleSaveEnabledSetting(bool enabled);
bool bleRequestPairingAtBoot();
bool bleTakeBootPairingRequest();

void bleStart();
bool bleRunning();
bool bleStartPairing();
void bleForgetAll();
void bleShutdownAfterReset();
void bleGetStatus(BleStatus &status);
bool blePollEvent(BleEvent &event);

bool bleTakeRequest(BleRequest &request);
void bleSendResponse(uint32_t generation, uint8_t command, const uint8_t *data, size_t length);
void bleSetKeepaliveStatus(uint8_t status);
bool bleCancelRequested(uint32_t generation);
void bleFinishRequest(uint32_t generation);
uint32_t bleConnectionGeneration();

size_t bleManagementReceive(uint8_t *out, size_t capacity, uint32_t &generation);
bool bleManagementSendLine(uint32_t generation, const char *data, size_t length);

#endif
