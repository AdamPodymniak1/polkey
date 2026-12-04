#include <Arduino.h>
#include <ArduinoJson.h>
#include <sys/time.h>
#include "Globals.h"
#include "DisplayManager.h"
#include "CommsManager.h"
#include "FingerprintManager.h"
#include "CryptoManager.h"
#include "StorageManager.h"
#include "SelfTestManager.h"
#include "FIDO2Manager.h"
#include "BackupManager.h"
#include "soc/soc.h"
#include "soc/rtc_cntl_reg.h"
#include "bootloader_random.h"
#include "TouchControl.h"
#include "BleFido.h"
#include "NfcFido.h"
#include "CryptoWorker.h"
#include "esp_heap_caps.h"
#include "PinThrottle.h"
#include "LineAssembler.h"
#include "ManagementLink.h"
#include "CtapTunnelPort.h"
#include "esp_flash.h"
#include "USB.h"
#include "USBCDC.h"

extern bool isBatchAttestationAvailable();

#ifdef ALLOW_ATTESTATION_PROVISIONING_CMD
extern bool provisionAttestationFromHex(const String &privHex, const String &certHex, String &errorOut);
#endif

void fidoTask(void *pvParameters) {
    while (1) {
        FidoHID.poll();
        FidoHID.pollBle();
        FidoHID.pollNfc();
        FidoHID.pollTunnel();
        vTaskDelay(10 / portTICK_PERIOD_MS);
    }
}

static TaskHandle_t fidoTaskHandle = NULL;
static TaskHandle_t cliTaskHandle = NULL;

static void startFidoTask() {
    if (fidoTaskHandle != NULL) return;
    xTaskCreatePinnedToCore(fidoTask, "FidoTask", 32768, NULL, 2, &fidoTaskHandle, 0);
}

static const unsigned long SESSION_IDLE_MS = 300000UL;
static unsigned long sessionActivityMs = 0;
static volatile bool serialPortClosed = false;

static void onSerialPortEvent(void *arg, esp_event_base_t base, int32_t id, void *eventData) {
    arduino_usb_cdc_event_data_t *data = (arduino_usb_cdc_event_data_t *)eventData;
    if (id == ARDUINO_USB_CDC_DISCONNECTED_EVENT) {
        serialPortClosed = true;
    } else if (id == ARDUINO_USB_CDC_LINE_STATE_EVENT && data != NULL && !data->line_state.dtr) {
        serialPortClosed = true;
    }
}

static const size_t MAX_SERIAL_LINE = 12000;
static const unsigned long SERIAL_LINE_IDLE_MS = 2000;
static const unsigned long BLE_LINE_IDLE_MS = 5000;
static LineAssembler usbInput(MAX_SERIAL_LINE, SERIAL_LINE_IDLE_MS);
static LineAssembler bleInput(MAX_SERIAL_LINE, BLE_LINE_IDLE_MS);
static LineAssembler nfcInput(MAX_SERIAL_LINE, BLE_LINE_IDLE_MS);

static bool readSerialLine(String &lineOut) {
    if (!Serial.available()) usbInput.expire(millis());
    while (Serial.available()) {
        int next = Serial.read();
        if (next < 0) break;
        if (usbInput.push((char)next, millis())) {
            lineOut = usbInput.line().c_str();
            usbInput.release();
            return true;
        }
    }
    return false;
}

static bool readBleLine(String &lineOut) {
    static uint8_t chunk[256];
    static size_t used = 0;
    static size_t filled = 0;
    static uint32_t chunkGeneration = 0;
    uint32_t current = bleConnectionGeneration();
    if (current != chunkGeneration) {
        chunkGeneration = current;
        used = filled = 0;
        bleInput.reset();
    }
    while (true) {
        if (used == filled) {
            uint32_t generation = chunkGeneration;
            filled = bleManagementReceive(chunk, sizeof(chunk), generation);
            used = 0;
            if (filled == 0) {
                bleInput.expire(millis());
                return false;
            }
            if (generation != chunkGeneration) {
                chunkGeneration = generation;
                bleInput.reset();
            }
        }
        while (used < filled) {
            if (bleInput.push((char)chunk[used++], millis())) {
                lineOut = bleInput.line().c_str();
                bleInput.release();
                return true;
            }
        }
    }
}

static bool readNfcLine(String &lineOut) {
    static uint8_t chunk[256];
    static size_t used = 0;
    static size_t filled = 0;
    static uint32_t chunkGeneration = 0;
    while (true) {
        if (used == filled) {
            uint32_t generation = chunkGeneration;
            filled = nfcLinkReceive(chunk, sizeof(chunk), generation);
            used = 0;
            if (generation != chunkGeneration) {
                chunkGeneration = generation;
                nfcInput.reset();
            }
            if (filled == 0) {
                nfcInput.expire(millis());
                return false;
            }
        }
        while (used < filled) {
            if (nfcInput.push((char)chunk[used++], millis())) {
                lineOut = nfcInput.line().c_str();
                nfcInput.release();
                return true;
            }
        }
    }
}

static void endSerialSession(bool dropTunnel) {
    cancelPendingRelease();
    backupImportAbort();
    authenticated = false;
    clearStorageKey();
    currentCommandState = STATE_READY;
    if (dropTunnel) {
        closeTunnel();
        linkRelease();
    }
}

static String sessionLabel(const char *operation) {
    if (linkOwner() == LINK_NFC) return strstr(operation, "NFC") == NULL ? String("NFC ") + operation : String(operation);
    bool prefix = linkOwner() == LINK_BLE && strstr(operation, "BLE") == NULL;
    return prefix ? String("BLE ") + operation : String(operation);
}

static bool sessionLinkLost() {
    return linkOwner() == LINK_BLE || linkOwner() == LINK_NFC ? linkLost() : (bool)serialPortClosed;
}

enum SerialTouchMode { SERIAL_TOUCH_MATCH, SERIAL_TOUCH_PRESENCE };

static bool confirmSerialTouch(const char *operation, const String &detail, SerialTouchMode mode, bool local = false) {
    if (!touchBeginSerial()) {
        CommsManager::sendError("AUTH", "TOUCH_BUSY");
        return false;
    }
    JsonDocument data;
    data["operation"] = operation;
    CommsManager::sendEvent("AUTH", "TOUCH_REQUIRED", &data);
    showDisplayMessage(2, local ? String(operation) : sessionLabel(operation),
                       detail.length() > 0 ? detail : String(UI_PROMPT_TOUCH), 0);
    setFingerprintLed(true);

    const char *failure = NULL;
    while (true) {
        TouchSerialState state = touchSerialState();
        if (state != TOUCH_SERIAL_ACTIVE || (!local && sessionLinkLost())) {
            failure = (state == TOUCH_SERIAL_EXPIRED) ? "TOUCH_TIMEOUT" : "TOUCH_CANCELLED";
            break;
        }
        int failuresBefore = getFailedUvAttempts();
        bool touched = (mode == SERIAL_TOUCH_PRESENCE) ? fidoDetectPresence() : fidoVerifyFingerprint(true);
        if (touched && touchSerialState() == TOUCH_SERIAL_ACTIVE) break;
        vTaskDelay((getFailedUvAttempts() > failuresBefore ? 1000 : 50) / portTICK_PERIOD_MS);
    }
    touchEndSerial();
    setFingerprintLed(false);
    sessionActivityMs = millis();

    if (failure != NULL) {
        CommsManager::sendError("AUTH", failure);
        showDisplayMessage(1, failure, "", 0);
        return false;
    }
    CommsManager::sendEvent("AUTH", "TOUCH_ACCEPTED");
    showDisplayMessage(1, "CONFIRMED", "", 0);
    return true;
}

static bool pinAttemptAllowed() {
    int failures = getFailedPinAttempts();
    if (!pinAttemptNeedsTouch(failures)) return true;
    uint32_t waitMs = pinRetryDelayMs(failures);
    JsonDocument data;
    data["seconds"] = waitMs / 1000;
    CommsManager::sendEvent("AUTH", "PIN_DELAY", &data);
    showDisplayMessage(2, "PIN DELAY", String((unsigned)(waitMs / 1000)) + " s", 0);
    vTaskDelay(waitMs / portTICK_PERIOD_MS);
    if (pinAttemptCanWipe(failures)) {
        return confirmSerialTouch("LAST PIN TRY", "WRONG PIN WIPES", SERIAL_TOUCH_PRESENCE);
    }
    return confirmSerialTouch("PIN ATTEMPT", "", SERIAL_TOUCH_PRESENCE);
}

static void performFactoryReset() {
    factoryResetSystem();
    bleShutdownAfterReset();
    endSerialSession(false);
    CommsManager::sendEvent("SYS", "FACTORY_RESET_COMPLETE");
}

static void sendBleStatus() {
    BleStatus status;
    bleGetStatus(status);
    JsonDocument data;
    data["enabled"] = status.enabled;
    data["running"] = status.running;
    data["connected"] = status.connected;
    data["secured"] = status.secured;
    data["pairing"] = status.pairing;
    data["bonds"] = status.bonds;
    data["mtu"] = status.mtu;
    data["free_heap"] = heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    data["min_free_heap"] = heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    data["largest_block"] = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    data["crypto_stack_free"] = cryptoJobStackFree();
    data["cli_stack_free"] = cliTaskHandle != NULL ? uxTaskGetStackHighWaterMark(cliTaskHandle) : 0;
    CommsManager::sendEvent("BLE", "STATUS", &data);
}

static void restartForBleChange() {
    Serial.flush();
    showDisplayMessage(1, "RESTARTING...", "", 500);
    ESP.restart();
}

static void handleBleCommand(const String &cmd) {
#if FEATURE_BLE
    if (cmd == "BLE_STATUS") {
        sendBleStatus();
    } else if (cmd == "BLE_ENABLE") {
        if (!confirmSerialTouch("ENABLE BLE", "", SERIAL_TOUCH_MATCH)) return;
        if (!bleSaveEnabledSetting(true)) {
            CommsManager::sendError("BLE", "SAVE_FAILED");
            return;
        }
        CommsManager::sendEvent("BLE", "ENABLED");
        restartForBleChange();
    } else if (cmd == "BLE_DISABLE") {
        if (!confirmSerialTouch("DISABLE BLE", "", SERIAL_TOUCH_MATCH)) return;
        if (!bleSaveEnabledSetting(false)) {
            CommsManager::sendError("BLE", "SAVE_FAILED");
            return;
        }
        CommsManager::sendEvent("BLE", "DISABLED");
        vTaskDelay(200 / portTICK_PERIOD_MS);
        bleForgetAll();
        restartForBleChange();
    } else if (cmd == "BLE_PAIR") {
        if (!bleRunning()) {
            CommsManager::sendError("BLE", "NOT_RUNNING");
        } else if (confirmSerialTouch("BLE PAIRING", "", SERIAL_TOUCH_MATCH)) {
            CommsManager::sendEvent("BLE", "PAIRING_STARTED");
            vTaskDelay(200 / portTICK_PERIOD_MS);
            if (!bleStartPairing()) CommsManager::sendError("BLE", "NOT_RUNNING");
        }
    } else if (cmd == "BLE_FORGET") {
        if (!confirmSerialTouch("BLE FORGET", "", SERIAL_TOUCH_MATCH)) return;
        CommsManager::sendEvent("BLE", "FORGOTTEN");
        vTaskDelay(200 / portTICK_PERIOD_MS);
        bleForgetAll();
    }
#else
    (void)cmd;
    CommsManager::sendError("BLE", "NOT_SUPPORTED");
#endif
}

static void relayBleEvents() {
    BleEvent event;
    while (blePollEvent(event)) {
        bool listener = authenticated && encryptionActive;
        if (event.kind == BLE_EVENT_PASSKEY) {
            char code[7];
            snprintf(code, sizeof(code), "%06u", (unsigned)event.passkey);
            showDisplayMessage(2, "BLE PAIR CODE", code, 0, true);
            if (listener) {
                JsonDocument data;
                data["code"] = code;
                CommsManager::sendEvent("BLE", "PASSKEY", &data);
            }
        } else if (event.kind == BLE_EVENT_PAIRED) {
            showDisplayMessage(1, "BLE PAIRED", "", 0);
            if (listener) CommsManager::sendEvent("BLE", "PAIRED");
        } else if (event.kind == BLE_EVENT_PAIRING_FAILED) {
            showDisplayMessage(1, "BLE PAIR FAILED", "", 0);
            if (listener) CommsManager::sendEvent("BLE", "PAIRING_FAILED");
        } else {
            showDisplayMessage(1, "BLE PAIRING OFF", "", 0);
            if (listener) CommsManager::sendEvent("BLE", "PAIRING_ENDED");
        }
    }
}

#if FEATURE_BLE && FEATURE_OLED
static const unsigned long PAIRING_HOLD_MS = 3000;

static void pollPairingButton() {
    static unsigned long heldSince = 0;
    static bool handled = false;
    static bool seenReleased = false;
    if (digitalRead(BLE_BUTTON_PIN) != LOW) {
        seenReleased = true;
        heldSince = 0;
        handled = false;
        return;
    }
    if (!seenReleased) return;
    if (heldSince == 0) heldSince = millis();
    if (handled || millis() - heldSince < PAIRING_HOLD_MS) return;
    handled = true;
    if (isStorageTampered() || !isBatchAttestationAvailable()) return;
#if AUTH_BUTTON_ONLY
    bool needsSerial = isPinSet();
#else
    bool needsSerial = isPinSet() && getEnrolledFingerprintCount() <= 0;
#endif
    if (needsSerial) {
        showDisplayMessage(2, "BLE PAIRING", "USE SERIAL", 0);
        return;
    }
    if (!confirmSerialTouch("BLE PAIRING", "", SERIAL_TOUCH_MATCH, true)) return;
    if (bleRunning()) {
        bleStartPairing();
        showDisplayMessage(2, "BLE PAIRING", "WAITING", 0);
    } else if (bleSaveEnabledSetting(true) && bleRequestPairingAtBoot()) {
        showDisplayMessage(1, "RESTARTING...", "", 500);
        ESP.restart();
    }
}
#endif

static void openSession(LinkId from, const String &clientKey) {
    bool busy = currentCommandState != STATE_READY || ctapTunnelBusy();
    if (!managementMayClaim(from, linkOwner(), authenticated, busy, millis() - sessionActivityMs)) {
        linkSendError(from, "SESSION_BUSY");
        return;
    }
    LinkId previous = linkOwner();
    endSerialSession(true);
    if (previous != LINK_NONE && previous != from) linkSendError(previous, "SESSION_TAKEN");
    linkClaim(from);
    if (from == LINK_USB) serialPortClosed = false;
    sessionActivityMs = millis();
    if (!processHandshake(clientKey)) linkRelease();
}

static void handleSessionLine(LinkId from, String &rawInput) {
    rawInput.trim();

    if (rawInput.startsWith("DH_INIT:")) {
        openSession(from, rawInput.substring(8));
        return;
    }

    bool owned = from == linkOwner() && encryptionActive;
    if (!rawInput.startsWith("ENC:")) {
        if (!owned) linkSendError(from, "TUNNEL_REQUIRED");
        return;
    }
    if (!owned) return;
    String input = decryptMsg(rawInput);
    rawInput = String();
    if (input == "") return;
    sessionActivityMs = millis();

    JsonDocument req;
    DeserializationError err = deserializeJson(req, input);
    input = String();
    if (err) {
        CommsManager::sendError("SYS", "INVALID_JSON");
        return;
    }

    String cmd = req["cmd"] | "";

    if (!managementCommandAllowed(from, cmd.c_str())) {
        CommsManager::sendError("SYS", "USB_ONLY");
        return;
    }

    if (cmd == "RESTART_SYSTEM") {
        endSerialSession(false);
        if (isStorageTampered()) {
            showDisplayMessage(2, "STORAGE TAMPERED", "RESET REQUIRED", 0, true);
        } else {
            showDisplayMessage(1, "AWAITING AUTH", "", 0);
        }
        
        JsonDocument data;
        data["pin_set"] = isPinSet();
        data["storage_tampered"] = isStorageTampered();
        CommsManager::sendEvent("SYS", "BOOT", &data);
        return;
    }

    if (cmd == "DISCONNECT") {
        CommsManager::sendEvent("SYS", "DISCONNECTED");
        endSerialSession(true);
        showDisplayMessage(1, "DISCONNECTED", "", 0);
        return;
    }

    if (cmd == "CTAP" || cmd == "CTAP_CANCEL") {
        uint32_t id = req["id"] | 0u;
        if (!isBatchAttestationAvailable()) {
            CommsManager::sendError("CTAP", "UNAVAILABLE");
        } else if (cmd == "CTAP") {
            ctapTunnelSubmit(id, req["data"] | "");
        } else {
            ctapTunnelCancel(id);
        }
        return;
    }

    if (isStorageTampered()) {
        if (cmd == "FACTORY_RESET") {
            if (confirmSerialTouch("FACTORY RESET", "", SERIAL_TOUCH_MATCH)) performFactoryReset();
        } else {
            CommsManager::sendError("SYS", "STORAGE_TAMPERED");
        }
        return;
    }

    if (!isPinSet()) {
        if (cmd == "CREATE_PIN" || cmd == "set_pin") {
            if (createPin(req["pin"] | "")) {
                CommsManager::sendEvent("AUTH", "PIN_CREATED");
            } else {
                CommsManager::sendError("AUTH", "PIN_TOO_SHORT");
            }
        } else {
            CommsManager::sendError("AUTH", "NEW_PIN_REQ");
        }
        return;
    }

    if (!authenticated) {
        if (cmd == "VERIFY_PIN" || cmd == "verify_pin") {
            String pinInput = req["pin"] | "";
            if (!pinAttemptAllowed()) return;
            if (verifyPin(pinInput)) {
                authenticated = true;
                sessionActivityMs = millis();
                deriveStorageKey(pinInput);
                upgradeVaultKdf(pinInput);
                showDisplayMessage(1, "ACCESS GRANTED", "", 0);
                JsonDocument data;
                data["pin_change_required"] = getForcePinChange();
                CommsManager::sendEvent("SECURITY", "PIN_OK", &data);
            }
        } else {
            CommsManager::sendError("AUTH", "PIN_REQ");
        }
        return;
    }

    if (getForcePinChange() && cmd != "UPDATE_PIN" && cmd != "update_pin" && cmd != "FACTORY_RESET" && cmd != "help") {
        CommsManager::sendError("AUTH", "PIN_CHANGE_REQ");
        return;
    }

    if (cmd == "help") {
        JsonDocument data;
        JsonArray cmds = data["commands"].to<JsonArray>();
#if FEATURE_PASSWORD_MANAGER
        cmds.add("SAVE_PASS");
        cmds.add("GET_PASS");
        cmds.add("DELETE_PASS");
        cmds.add("LIST_PASS");
        cmds.add("SAVE_TOTP");
        cmds.add("GET_TOTP");
        cmds.add("DELETE_TOTP");
#endif
        cmds.add("LIST_FIDO");
        cmds.add("DELETE_FIDO");
        cmds.add("STORAGE_INFO");
        cmds.add("SECURITY_STATUS");
        cmds.add("PURGE_STORAGE");
        cmds.add("RUN_DIAGNOSTICS");
        cmds.add("UPDATE_SETTINGS");
#if FEATURE_PASSWORD_MANAGER
        cmds.add("UPDATE_PASS");
#endif
        cmds.add("SET_CRYPTO_ALG");
#if HAS_FINGERPRINT
        cmds.add("ENROLL_FINGER");
#endif
        cmds.add("FACTORY_RESET");
        cmds.add("UPDATE_PIN");
        cmds.add("CTAP");
        cmds.add("CTAP_CANCEL");
        cmds.add("BACKUP_EXPORT");
        cmds.add("BACKUP_IMPORT_BEGIN");
        cmds.add("BACKUP_IMPORT_CHUNK");
        cmds.add("BACKUP_IMPORT_COMMIT");
        cmds.add("BACKUP_IMPORT_ABORT");
#if FEATURE_BLE
        cmds.add("BLE_STATUS");
        cmds.add("BLE_ENABLE");
        cmds.add("BLE_DISABLE");
        cmds.add("BLE_PAIR");
        cmds.add("BLE_FORGET");
#endif
#if FEATURE_PASSWORD_MANAGER
        cmds.add("SHOW_PASS");
#endif
        data["features"]["password_manager"] = (bool)FEATURE_PASSWORD_MANAGER;
        data["features"]["oled"] = (bool)FEATURE_OLED;
        data["features"]["user_auth"] = AUTH_BUTTON_ONLY ? "button" : "fingerprint";
        CommsManager::sendEvent("SYS", "HELP_MENU", &data);
    } 
#if FEATURE_PASSWORD_MANAGER
    else if (cmd == "SAVE_PASS" || cmd == "create") {
        String website = req["site"] | req["website"] | "";
        String login = req["login"] | "";
        bool autogen = req["autogen"] | false;
        String pass = autogen ? generateRandomPassword(16) : (req["pass"] | req["password"] | "");

        if (website == "" || login == "") {
            CommsManager::sendError("PASS", "MISSING_ARGS");
            return;
        }

        if (savePassword(website, login, pass)) {
            JsonDocument data;
            if (autogen) data["generated_password"] = pass;
            CommsManager::sendEvent("PASS", "SAVED", autogen ? &data : nullptr);
        }
        
        secureWipe(website); secureWipe(login); secureWipe(pass);
    }
    else if (cmd == "GET_PASS" || cmd == "get") {
        String website = req["site"] | req["website"] | "";
        String login = req["login"] | "";
        String pw = getPasswordFromStorage(website, login);
        
        if (pw.length() > 0) {
            if (!touchBeginSerial()) {
                secureWipe(pw);
                CommsManager::sendError("AUTH", "TOUCH_BUSY");
                return;
            }
            pendingPasswordToTransmit = pw;
            showDisplayMessage(2, sessionLabel("GET PASS"), website, 0);
            currentCommandState = STATE_AWAITING_FINGERPRINT; 
            setFingerprintLed(true);
            CommsManager::sendEvent("PASS", "AWAITING_HARDWARE_APPROVAL");
        } else {
            CommsManager::sendError("PASS", "NOT_FOUND");
        }
    } 
    else if (cmd == "SHOW_PASS" || cmd == "show_pass" || cmd == "DISPLAY_PASS") {
        String website = req["site"] | req["website"] | "";
        String login = req["login"] | "";

        if (website == "" || login == "") {
            CommsManager::sendError("PASS", "MISSING_ARGS");
            return;
        }

        String pw = getPasswordFromStorage(website, login);
        if (pw.length() > 0) {
            if (!touchBeginSerial()) {
                secureWipe(pw);
                CommsManager::sendError("AUTH", "TOUCH_BUSY");
                return;
            }
            pendingPasswordToTransmit = pw;
            pendingWebsite = website;
            pendingLogin = login;
            showDisplayMessage(2, sessionLabel("SHOW PASS:"), website, 0);
            currentCommandState = STATE_AWAITING_FINGERPRINT_SHOW;
            setFingerprintLed(true);
            CommsManager::sendEvent("PASS", "AWAITING_HARDWARE_APPROVAL");
        } else {
            CommsManager::sendError("PASS", "NOT_FOUND");
        }
    } 
    else if (cmd == "DELETE_PASS" || cmd == "delete") {
        String website = req["site"] | req["website"] | "";
        String login = req["login"] | "";
        if (!isPasswordExists(website, login)) {
            CommsManager::sendError("PASS", "NOT_FOUND");
        } else if (confirmSerialTouch("DELETE PASS", website, SERIAL_TOUCH_MATCH)) {
            if (deletePassword(website, login)) {
                CommsManager::sendEvent("PASS", "DELETED");
            } else {
                CommsManager::sendError("PASS", "NOT_FOUND");
            }
        }
    }
    else if (cmd == "LIST_PASS" || cmd == "list") {
        listPasswords(); 
    }
    else if (cmd == "SAVE_TOTP") {
        String name = req["name"] | "";
        String secret = req["secret"] | "";
        if (name != "" && secret != "") {
            if (getTotpSecret(name).length() > 0 && !confirmSerialTouch("REPLACE TOTP", name, SERIAL_TOUCH_MATCH)) {
                secureWipe(secret);
                return;
            }
            saveTotpSecret(name, secret);
            secureWipe(secret);
        } else {
            CommsManager::sendError("TOTP", "MISSING_ARGS");
        }
    }
    else if (cmd == "GET_TOTP") {
        uint32_t epoch = req["epoch"] | 0;
        handleTotpGetAll(epoch);
    }
    else if (cmd == "DELETE_TOTP") {
        String name = req["name"] | "";
        if (getTotpSecret(name).length() == 0) {
            CommsManager::sendError("TOTP", "NOT_FOUND");
        } else if (confirmSerialTouch("DELETE TOTP", name, SERIAL_TOUCH_MATCH)) {
            if (deleteTotpSecret(name)) {
                CommsManager::sendEvent("TOTP", "DELETED");
            } else {
                CommsManager::sendError("TOTP", "NOT_FOUND");
            }
        }
    }
#endif
    else if (cmd == "LIST_FIDO") {
        listFidoWebsites();
    }
    else if (cmd == "DELETE_FIDO") {
        String site = req["site"] | req["rpId"] | "";
        if (!confirmSerialTouch("DELETE PASSKEY", site, SERIAL_TOUCH_MATCH)) return;
        if (deleteFidoWebsite(site)) {
            CommsManager::sendEvent("FIDO2", "DELETED");
        } else {
            CommsManager::sendError("FIDO2", "NOT_FOUND");
        }
    }
    else if (cmd == "SECURITY_STATUS") {
        bool flashEnc, secBoot, hmacKey;
        getFidoSecurityStatus(flashEnc, secBoot, hmacKey);
        JsonDocument data;
        data["flash_encryption"] = flashEnc;
        data["secure_boot"] = secBoot;
        data["efuse_hmac_key"] = hmacKey;
        data["passkey_key_source"] = hmacKey ? "efuse_hmac" : "nvs_secret";
        CommsManager::sendEvent("SECURITY", "STATUS", &data);
    }
    else if (cmd == "STORAGE_INFO") {
        showStorageInfo();
    }
    else if (cmd == "PURGE_STORAGE") {
        if (confirmSerialTouch("PURGE VAULT", "", SERIAL_TOUCH_MATCH)) clearAllStoredPasswords();
    }
    else if (cmd == "RUN_DIAGNOSTICS") {
        int passed = runFullSystemDiagnostics();
        JsonDocument data;
        data["passed"] = passed;
        data["total"] = DIAGNOSTIC_SUITE_COUNT;
        CommsManager::sendEvent("SYS", "DIAGNOSTICS_COMPLETE", &data);
    }
    else if (cmd == "UPDATE_SETTINGS" || cmd == "SET_CRYPTO_ALG") {
        int algId = req["algId"] | -7;
        
        saveDefaultCryptoAlg(algId);
        defaultCryptoAlg = algId;

        JsonDocument data;
        data["algId"] = defaultCryptoAlg;
        CommsManager::sendEvent("SYS", "SETTINGS_UPDATED", &data);
    }
#if FEATURE_PASSWORD_MANAGER
    else if (cmd == "UPDATE_PASS" || cmd == "update") {
        String website = req["site"] | req["website"] | "";
        String login = req["login"] | "";
        bool autogen = req["autogen"] | false;
        String pass = autogen ? generateRandomPassword(16) : (req["pass"] | req["password"] | "");

        if (website == "" || login == "") {
            CommsManager::sendError("PASS", "MISSING_ARGS");
            return;
        }

        if (!isPasswordExists(website, login)) {
            CommsManager::sendError("PASS", "NOT_FOUND");
            secureWipe(pass);
            return;
        }

        if (!touchBeginSerial()) {
            secureWipe(pass);
            CommsManager::sendError("AUTH", "TOUCH_BUSY");
            return;
        }

        pendingWebsite = website;
        pendingLogin = login;
        pendingPasswordToSave = pass;
        currentCommandState = STATE_AWAITING_FINGERPRINT_UPDATE;
        setFingerprintLed(true);

        showDisplayMessage(2, sessionLabel("AUTH TO UPDATE:"), website, 0);
        CommsManager::sendEvent("PASS", "AWAITING_HARDWARE_APPROVAL");
    }
#endif
#if HAS_FINGERPRINT
    else if (cmd == "ENROLL_FINGER") {
        if (getEnrolledFingerprintCount() > 0 && !confirmSerialTouch("ADD FINGER", "", SERIAL_TOUCH_MATCH)) return;
        String err;
        if (enrollFingerprint(err)) {
            CommsManager::sendEvent("AUTH", "FINGERPRINT_ENROLLED");
        } else {
            CommsManager::sendError("AUTH", "ENROLL_FAILED", err);
        }
    }
#endif
#ifdef ALLOW_ATTESTATION_PROVISIONING_CMD
    else if (cmd == "PROVISION_ATTESTATION") {
        String privHex = req["privkey"] | "";
        String certHex = req["cert"] | "";
        String err;
        if (provisionAttestationFromHex(privHex, certHex, err)) {
            startFidoTask();
            showDisplayMessage(1, "PROVISIONED", "", 0);
            CommsManager::sendEvent("FIDO2", "ATTESTATION_PROVISIONED");
        } else {
            CommsManager::sendError("FIDO2", "PROVISION_FAILED", err);
        }
    }
#endif
    else if (cmd == "BACKUP_EXPORT") {
        String passphrase = req["passphrase"] | "";
        String err;

        if (!confirmSerialTouch("EXPORT VAULT", "", SERIAL_TOUCH_MATCH)) {
            secureWipe(passphrase);
            return;
        }
        showDisplayMessage(1, "EXPORTING...", "", 0);
        if (!backupExport(passphrase, err)) {
            CommsManager::sendError("BACKUP", "EXPORT_FAILED", err);
        }
        secureWipe(passphrase);
        showDisplayMessage(1, "Logged In", "", 0);
    }
    else if (cmd == "BACKUP_IMPORT_BEGIN") {
        uint32_t totalLen = req["total_len"] | 0;
        String sha256 = req["sha256"] | "";
        String err;

        if (backupImportBegin(totalLen, sha256, err)) {
            CommsManager::sendEvent("BACKUP", "IMPORT_READY");
        } else {
            CommsManager::sendError("BACKUP", "IMPORT_BEGIN_FAILED", err);
        }
    }
    else if (cmd == "BACKUP_IMPORT_CHUNK") {
        String data = req["data"] | "";
        String err;

        if (!backupImportChunk(data, err)) {
            CommsManager::sendError("BACKUP", "IMPORT_CHUNK_FAILED", err);
        }
    }
    else if (cmd == "BACKUP_IMPORT_COMMIT") {
        String passphrase = req["passphrase"] | "";
        bool overwrite = req["overwrite"] | false;
        String err;

        if (!confirmSerialTouch("IMPORT BACKUP", "", SERIAL_TOUCH_MATCH)) {
            secureWipe(passphrase);
            backupImportAbort();
            return;
        }
        showDisplayMessage(1, "RESTORING...", "", 0);
        if (!backupImportCommit(passphrase, overwrite, err)) {
            CommsManager::sendError("BACKUP", "IMPORT_FAILED", err);
        }
        secureWipe(passphrase);
        showDisplayMessage(1, "Logged In", "", 0);
    }
    else if (cmd == "BACKUP_IMPORT_ABORT") {
        backupImportAbort();
        CommsManager::sendEvent("BACKUP", "IMPORT_ABORTED");
    }
    else if (cmd.startsWith("BLE_")) {
        handleBleCommand(cmd);
    }
    else if (cmd == "FACTORY_RESET") {
        if (confirmSerialTouch("FACTORY RESET", "", SERIAL_TOUCH_MATCH)) performFactoryReset();
    }
    else if (cmd == "UPDATE_PIN" || cmd == "update_pin") {
        String currentPin = req["current_pin"] | "";
        String newPin = req["new_pin"] | "";

        if (currentPin == "" || newPin == "") {
            CommsManager::sendError("AUTH", "MISSING_ARGS");
            return;
        }

        if (!pinAttemptAllowed()) return;
        if (verifyPin(currentPin)) {
            if (newPin.length() < getMinPinLength()) {
                CommsManager::sendError("AUTH", "PIN_TOO_SHORT");
            } else if (getForcePinChange() && newPin == currentPin) {
                CommsManager::sendError("AUTH", "PIN_UNCHANGED");
            } else if (!confirmSerialTouch("CHANGE PIN", "", SERIAL_TOUCH_MATCH)) {
                return;
            } else if (rekeyVaultForNewPin(newPin)) {
                CommsManager::sendEvent("AUTH", "PIN_UPDATED");
            } else {
                CommsManager::sendError("AUTH", "REKEY_FAILED");
            }
        }
    }
    else {
        CommsManager::sendError("SYS", "UNKNOWN_CMD");
    }
}

void cliTask(void *pvParameters) {
    while (1) {
        if (serialPortClosed) {
            serialPortClosed = false;
            if (linkOwner() == LINK_USB && (authenticated || encryptionActive)) {
                usbInput.reset();
                endSerialSession(true);
                showDisplayMessage(1, "DISCONNECTED", "", 0);
            }
        }
        if (linkLost()) {
            bool nfcLinkSessionEnded = linkOwner() == LINK_NFC;
            endSerialSession(true);
            showDisplayMessage(1, nfcLinkSessionEnded ? "NFC SESSION END" : "BLE SESSION END", "", 0);
        }
        if (authenticated && currentCommandState == STATE_READY && millis() - sessionActivityMs > SESSION_IDLE_MS) {
            endSerialSession(false);
            CommsManager::sendEvent("SECURITY", "SESSION_EXPIRED");
            showDisplayMessage(1, "SESSION EXPIRED", "", 0);
        }
        if (!authenticated && ctapTunnelBusy()) sessionActivityMs = millis();
        updateFingerprintAsync();
        relayBleEvents();
#if FEATURE_BLE && FEATURE_OLED
        pollPairingButton();
#endif

        bool handled = false;
        String line;
        if (readSerialLine(line)) {
            handled = true;
            handleSessionLine(LINK_USB, line);
        }
        if (readBleLine(line)) {
            handled = true;
            handleSessionLine(LINK_BLE, line);
        }
        if (readNfcLine(line)) {
            handled = true;
            handleSessionLine(LINK_NFC, line);
        }
        vTaskDelay((handled ? 10 : 50) / portTICK_PERIOD_MS);
    }
}

#ifndef FACTORY_PROVISIONING_BUILD
static void eraseResidualCoreDump() {
    const uint32_t offset = 0x7F0000;
    const uint32_t size = 0x10000;
    uint32_t header = 0xFFFFFFFF;
    if (esp_flash_read(NULL, &header, offset, sizeof(header)) == ESP_OK && header != 0xFFFFFFFF) {
        esp_flash_erase_region(NULL, offset, size);
    }
}

void setup() {
#ifdef POLKEY_DISABLE_BROWNOUT
    WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);
#endif

    bootloader_random_enable();
    eraseResidualCoreDump();

    displayMutex = xSemaphoreCreateMutex();
    fingerprintMutex = xSemaphoreCreateMutex();
    storageMutex = xSemaphoreCreateMutex();

#if FEATURE_OLED
    xSemaphoreTake(displayMutex, portMAX_DELAY);
    u8g2.begin();
    xSemaphoreGive(displayMutex);
#endif

    showDisplayMessage(1, "BOOTING...", "", 0);

    Serial.setRxBufferSize(16384);
    Serial.begin(115200);
    Serial.onEvent(ARDUINO_USB_CDC_LINE_STATE_EVENT, onSerialPortEvent);
    Serial.onEvent(ARDUINO_USB_CDC_DISCONNECTED_EVENT, onSerialPortEvent);
    FidoHID.begin();

    bool provisioned = isBatchAttestationAvailable();
#ifndef ALLOW_ATTESTATION_PROVISIONING_CMD
    if (!provisioned) {
        Serial.println("[SYS:FATAL] No FIDO2 attestation identity provisioned. Refusing to boot.");
        showDisplayMessage(2, "PROVISIONING", "REQUIRED", 0, true);
        while (1) {
            vTaskDelay(1000 / portTICK_PERIOD_MS);
        }
    }
#endif

    USB.begin();

    initCrypto();
    if (!initStorage()) {
        showDisplayMessage(1, "SPIFFS FAILED", "", 0, true);
        return;
    }
    initFingerprintSensor();
    if (isStorageTampered()) {
        showDisplayMessage(2, "STORAGE TAMPERED", "RESET REQUIRED", 0, true);
    } else if (provisioned) {
        showDisplayMessage(1, "AWAITING AUTH", "", 0);
    } else {
        showDisplayMessage(2, "PROVISIONING", "REQUIRED", 0, true);
    }

    defaultCryptoAlg = loadDefaultCryptoAlg();

#if FEATURE_BLE && FEATURE_OLED
    pinMode(BLE_BUTTON_PIN, INPUT_PULLUP);
#endif

    if (provisioned) startFidoTask();
    xTaskCreatePinnedToCore(cliTask, "CliTask", bleEnabledSetting() ? 12288 : 8192, NULL, 1, &cliTaskHandle, 1);

    if (provisioned && !isStorageTampered()) {
        bleStart();
        if (bleTakeBootPairingRequest()) bleStartPairing();
        nfcStart();
    }
}

void loop() {
    vTaskDelete(NULL);
}
#endif