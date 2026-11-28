#ifndef GLOBALS_H
#define GLOBALS_H

#include <Arduino.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>

#include "FeatureConfig.h"

enum SystemState {
    STATE_READY,
    STATE_AWAITING_CREATE_WEBSITE,
    STATE_AWAITING_CREATE_LOGIN,
    STATE_AWAITING_AUTOGEN_CHOICE,
    STATE_AWAITING_CREATE_VAL,
    STATE_AWAITING_GET_WEBSITE,
    STATE_AWAITING_GET_LOGIN,
    STATE_AWAITING_DELETE_WEBSITE,
    STATE_AWAITING_DELETE_LOGIN,
    STATE_AWAITING_FINGERPRINT,
    STATE_AWAITING_FINGERPRINT_UPDATE,
    STATE_AWAITING_FINGERPRINT_SHOW,
    STATE_AWAITING_FIDO_GET_NAME,
    STATE_AWAITING_FIDO_DELETE_NAME,
    STATE_AWAITING_TOTP_NAME,
    STATE_AWAITING_TOTP_SECRET,
    STATE_AWAITING_TOTP_GET,
    STATE_AWAITING_TOTP_DELETE_NAME,
    STATE_AWAITING_CRYPTO_ALG
};

extern SystemState currentCommandState;
extern String pendingWebsite;
extern String pendingLogin;
extern bool authenticated;
extern String pendingPasswordToTransmit;
extern String pendingPasswordToSave;

extern SemaphoreHandle_t displayMutex;
extern SemaphoreHandle_t fingerprintMutex;
extern SemaphoreHandle_t storageMutex;

extern int defaultCryptoAlg;
extern uint16_t lastConfidenceScore;

#endif