#ifndef NFC_FIDO_H
#define NFC_FIDO_H

#include <stddef.h>
#include <stdint.h>
#include "FeatureConfig.h"
#include "CtapNfc.h"
#include "NfcLink.h"

enum NfcState { NFC_STATE_OFF, NFC_STATE_MISSING, NFC_STATE_READY, NFC_STATE_ACTIVE };

struct NfcRequest {
    FidoNfcKind kind;
    uint32_t generation;
    uint8_t *data;
    uint16_t length;
};

void nfcStart();
bool nfcRunning();
NfcState nfcState();

bool nfcTakeRequest(NfcRequest &request);
void nfcSendResponse(uint32_t generation, const uint8_t *data, size_t length);
void nfcSetKeepaliveStatus(uint8_t status);
bool nfcCancelRequested(uint32_t generation);
void nfcFinishRequest(uint32_t generation);

size_t nfcLinkReceive(uint8_t *out, size_t capacity, uint32_t &generation);
bool nfcLinkSendLine(uint32_t generation, const char *data, size_t length);
uint32_t nfcLinkGeneration();
void nfcLinkClearOutbound();

#endif
