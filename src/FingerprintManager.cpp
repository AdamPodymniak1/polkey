#include "FingerprintManager.h"
#include "DisplayManager.h"
#include "Globals.h"
#include "CryptoManager.h"
#include "StorageManager.h"
#include "CommsManager.h"
#include "FIDO2Manager.h"
#include "TouchControl.h"
#include <ArduinoJson.h>
#include <vector>

HardwareSerial mySerial(1);
Adafruit_Fingerprint finger = Adafruit_Fingerprint(&mySerial);

static bool fingerprintPowered = false;
static bool fingerprintReady = false;
static unsigned long fingerprintLastUseMs = 0;

void fingerprintKeepAlive() {
#if !AUTH_BUTTON_ONLY
    fingerprintLastUseMs = millis();
#endif
}

static void fingerprintRailOffLocked() {
#if !AUTH_BUTTON_ONLY
    if (!fingerprintPowered) return;

    mySerial.end();
    pinMode(FINGERPRINT_TX, OUTPUT);
    digitalWrite(FINGERPRINT_TX, LOW);
    pinMode(FINGERPRINT_RX, INPUT);

    digitalWrite(FINGERPRINT_POWER_PIN, LOW);
    fingerprintPowered = false;
    fingerprintReady = false;
#endif
}

bool fingerprintPowerOn() {
#if AUTH_BUTTON_ONLY
    return true;
#else
    fingerprintKeepAlive();
    if (fingerprintPowered) return fingerprintReady;

    pinMode(FINGERPRINT_POWER_PIN, OUTPUT);
    digitalWrite(FINGERPRINT_POWER_PIN, HIGH);
    fingerprintPowered = true;
    fingerprintReady = false;

    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    mySerial.begin(57600, SERIAL_8N1, FINGERPRINT_RX, FINGERPRINT_TX);
    finger.begin(57600);
    for (uint8_t attempt = 0; attempt < 3 && !fingerprintReady; attempt++) {
        if (attempt > 0) vTaskDelay(100 / portTICK_PERIOD_MS);
        fingerprintReady = finger.verifyPassword();
    }
    if (!fingerprintReady) {
        fingerprintRailOffLocked();
    }
    xSemaphoreGive(fingerprintMutex);

    fingerprintKeepAlive();

    if (!fingerprintReady) {
        Serial.println("[SYS:WARN] Fingerprint module did not answer after power-up");
    }
    return fingerprintReady;
#endif
}

void fingerprintPowerOff() {
#if !AUTH_BUTTON_ONLY
    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    fingerprintRailOffLocked();
    xSemaphoreGive(fingerprintMutex);
#endif
}

void fingerprintPowerIdleCheck() {
#if !AUTH_BUTTON_ONLY
    if (!fingerprintPowered) return;
    if (millis() - fingerprintLastUseMs < FINGERPRINT_IDLE_POWER_OFF_MS) return;

    if (xSemaphoreTake(fingerprintMutex, 0) != pdTRUE) return;
    if (fingerprintPowered &&
        millis() - fingerprintLastUseMs >= FINGERPRINT_IDLE_POWER_OFF_MS) {
        fingerprintRailOffLocked();
    }
    xSemaphoreGive(fingerprintMutex);
#endif
}

void setFingerprintLed(bool on) {
#if !AUTH_BUTTON_ONLY
    if (on) {
        fingerprintPowerOn();
    }
    if (!fingerprintPowered || !fingerprintReady) return;

    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    if (on) {
        finger.LEDcontrol(true);
        finger.LEDcontrol(FINGERPRINT_LED_ON, 0, FINGERPRINT_LED_BLUE, 0);
    } else {
        finger.LEDcontrol(false);
        finger.LEDcontrol(FINGERPRINT_LED_OFF, 0, 0, 0);
    }
    xSemaphoreGive(fingerprintMutex);
    fingerprintKeepAlive();
#endif
}

static int cachedTemplateCount = -1;

void invalidateFingerprintCount() {
    cachedTemplateCount = -1;
}

int getEnrolledFingerprintCount() {
#if AUTH_BUTTON_ONLY
    return 0;
#else
    if (cachedTemplateCount >= 0) return cachedTemplateCount;
    if (!fingerprintPowerOn()) return -1;
    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    uint8_t rc = finger.getTemplateCount();
    int n = (rc == FINGERPRINT_OK) ? (int)finger.templateCount : -1;
    xSemaphoreGive(fingerprintMutex);
    fingerprintKeepAlive();
    if (n >= 0) cachedTemplateCount = n;
    return n;
#endif
}

void fingerprintIndicate(bool success) {
#if !AUTH_BUTTON_ONLY
    if (!fingerprintPowered || !fingerprintReady) return;
    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    finger.LEDcontrol(FINGERPRINT_LED_FLASHING, 20, success ? FP_LED_SUCCESS_COLOR : FP_LED_FAILURE_COLOR, 2);
    xSemaphoreGive(fingerprintMutex);
    fingerprintKeepAlive();
#else
    (void)success;
#endif
}

void initFingerprintSensor() {
#ifdef FIDO_TEST_AUTO_UP
    Serial.println("[SYS:WARN] TEST BUILD: user presence and verification are bypassed");
#endif
#if AUTH_BUTTON_ONLY
    pinMode(AUTH_BUTTON_PIN, INPUT_PULLUP);
    CommsManager::sendEvent("SYS", "BUTTON_READY");
#else
    if (fingerprintPowerOn()) {
        getEnrolledFingerprintCount();
        CommsManager::sendEvent("SYS", "FP_READY");
    } else {
        showDisplayMessage(1, "SENSOR ERROR!", "", 2000);
        CommsManager::sendError("SYS", "FP_SENSOR_ERROR");
    }

    fingerprintPowerOff();
#endif
}

uint8_t findFreeFingerprintSlot() {
#if AUTH_BUTTON_ONLY
    return 0;
#else
    if (!fingerprintPowerOn()) return 0;
    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    uint16_t capacity = (finger.getParameters() == FINGERPRINT_OK) ? finger.capacity : 127;
    xSemaphoreGive(fingerprintMutex);
    if (capacity == 0 || capacity > 127) capacity = 127;

    std::vector<uint8_t> named = getAllBioTemplateIds();
    std::vector<uint8_t> unnamed;
    for (uint16_t id = 1; id < capacity; id++) {
        bool known = false;
        for (uint8_t used : named) {
            if (used == id) { known = true; break; }
        }
        if (known) continue;
        xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
        uint8_t rc = finger.loadModel(id);
        xSemaphoreGive(fingerprintMutex);
        fingerprintKeepAlive();
        if (rc == FINGERPRINT_PACKETRECIEVEERR || rc == FINGERPRINT_BADPACKET || rc == FINGERPRINT_TIMEOUT) return 0;
        if (rc == FINGERPRINT_OK) {
            unnamed.push_back((uint8_t)id);
            continue;
        }
        for (uint8_t found : unnamed) saveBioTemplateName(found, "Finger " + String(found));
        return (uint8_t)id;
    }
    return 0;
#endif
}

#if !AUTH_BUTTON_ONLY
static const unsigned long ENROLL_STEP_TIMEOUT_MS = 15000;

static bool waitForSensorState(uint8_t wanted) {
    unsigned long start = millis();
    while (millis() - start < ENROLL_STEP_TIMEOUT_MS) {
        xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
        uint8_t state = finger.getImage();
        xSemaphoreGive(fingerprintMutex);
        fingerprintKeepAlive();
        if (state == wanted) return true;
        if (touchSerialState() != TOUCH_SERIAL_ACTIVE) return false;
        vTaskDelay(50 / portTICK_PERIOD_MS);
    }
    return false;
}

static bool convertSample(uint8_t slot) {
    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    uint8_t rc = finger.image2Tz(slot);
    xSemaphoreGive(fingerprintMutex);
    return rc == FINGERPRINT_OK;
}

static bool failEnrollment(const char *message, const char *reason, String &errorOut) {
    errorOut = reason;
    touchEndSerial();
    setFingerprintLed(false);
    showDisplayMessage(1, message, "", 3000);
    return false;
}
#endif

bool enrollFingerprint(String &errorOut) {
#if AUTH_BUTTON_ONLY
    errorOut = "NO_SENSOR";
    return false;
#else
    if (!touchBeginSerial(TOUCH_ENROLL_MS)) {
        errorOut = "TOUCH_BUSY";
        return false;
    }
    if (!fingerprintPowerOn()) return failEnrollment("SENSOR ERROR!", "SENSOR_ERROR", errorOut);
    setFingerprintLed(true);

    uint8_t id = findFreeFingerprintSlot();
    if (id == 0) return failEnrollment("NO FREE SLOT", "NO_FREE_SLOT", errorOut);

    showDisplayMessage(1, "Place finger", "", 0);
    if (!waitForSensorState(FINGERPRINT_OK)) return failEnrollment("TIMEOUT", "TIMEOUT", errorOut);
    if (!convertSample(1)) return failEnrollment("BAD IMAGE", "BAD_IMAGE", errorOut);

    showDisplayMessage(1, "Remove finger", "", 0);
    vTaskDelay(1500 / portTICK_PERIOD_MS);
    if (!waitForSensorState(FINGERPRINT_NOFINGER)) return failEnrollment("TIMEOUT", "TIMEOUT", errorOut);

    showDisplayMessage(2, "Place SAME", "finger again", 0);
    if (!waitForSensorState(FINGERPRINT_OK)) return failEnrollment("TIMEOUT", "TIMEOUT", errorOut);
    if (!convertSample(2)) return failEnrollment("BAD IMAGE", "BAD_IMAGE", errorOut);

    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    uint8_t rc = finger.createModel();
    xSemaphoreGive(fingerprintMutex);
    if (rc != FINGERPRINT_OK) return failEnrollment("MISMATCH!", "MISMATCH", errorOut);

    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    rc = finger.storeModel(id);
    xSemaphoreGive(fingerprintMutex);
    invalidateFingerprintCount();
    if (rc != FINGERPRINT_OK) return failEnrollment("STORE FAILED", "STORE_FAILED", errorOut);

    saveBioTemplateName(id, "Finger " + String(id));
    touchEndSerial();
    setFingerprintLed(false);
    showDisplayMessage(1, "STORED OK", "", 2000);
    return true;
#endif
}

static bool awaitingRelease() {
    return currentCommandState == STATE_AWAITING_FINGERPRINT ||
           currentCommandState == STATE_AWAITING_FINGERPRINT_UPDATE ||
           currentCommandState == STATE_AWAITING_FINGERPRINT_SHOW;
}

void cancelPendingRelease() {
    if (!awaitingRelease()) return;
    secureWipe(pendingPasswordToTransmit);
    secureWipe(pendingPasswordToSave);
    secureWipe(pendingWebsite);
    secureWipe(pendingLogin);
    currentCommandState = STATE_READY;
    touchEndSerial();
    setFingerprintLed(false);
}

static void completePendingRelease() {
    if (currentCommandState == STATE_AWAITING_FINGERPRINT_UPDATE) {
        deletePassword(pendingWebsite, pendingLogin);
        if (savePassword(pendingWebsite, pendingLogin, pendingPasswordToSave)) {
            CommsManager::sendEvent("PASS", "UPDATED");
            showDisplayMessage(1, "UPDATED!", "", 0);
        } else {
            CommsManager::sendError("PASS", "UPDATE_FAILED");
        }
    } else if (currentCommandState == STATE_AWAITING_FINGERPRINT_SHOW) {
        JsonDocument data;
        data["site"] = pendingWebsite;
        data["login"] = pendingLogin;
        data["password"] = pendingPasswordToTransmit;
        CommsManager::sendEvent("PASS", "DISPLAYED", &data);
        showDisplayMessage(1, "DISPLAYED!", "", 0);
    } else {
        JsonDocument data;
        data["password"] = pendingPasswordToTransmit;
        CommsManager::sendEvent("PASS", "TRANSMITTED", &data);
        showDisplayMessage(1, "TRANSMITTED!", "", 0);
    }
    cancelPendingRelease();
}

void updateFingerprintAsync() {
    fingerprintPowerIdleCheck();
    if (!awaitingRelease()) return;

    TouchSerialState state = touchSerialState();
    if (state != TOUCH_SERIAL_ACTIVE) {
        const char *reason = (state == TOUCH_SERIAL_CONFLICT) ? "TOUCH_CANCELLED" : "TOUCH_TIMEOUT";
        cancelPendingRelease();
        CommsManager::sendError("AUTH", reason);
        showDisplayMessage(1, reason, "", 0);
        return;
    }

    int failuresBefore = getFailedUvAttempts();
    if (!fidoVerifyFingerprint(false)) {
        if (getFailedUvAttempts() > failuresBefore) {
            CommsManager::sendError("AUTH", "UNKNOWN_FINGER");
            vTaskDelay(1000 / portTICK_PERIOD_MS);
        }
        return;
    }
    if (touchSerialState() != TOUCH_SERIAL_ACTIVE) return;
    completePendingRelease();
}

void deleteAllFingerprints() {
#if !AUTH_BUTTON_ONLY
    fingerprintPowerOn();
    xSemaphoreTake(fingerprintMutex, portMAX_DELAY);
    finger.emptyDatabase();
    xSemaphoreGive(fingerprintMutex);
    invalidateFingerprintCount();
    fingerprintKeepAlive();
#endif
}