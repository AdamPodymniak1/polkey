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
        vTaskDelay(10 / portTICK_PERIOD_MS);
    }
}

static TaskHandle_t fidoTaskHandle = NULL;

static void startFidoTask() {
    if (fidoTaskHandle != NULL) return;
    xTaskCreatePinnedToCore(fidoTask, "FidoTask", 32768, NULL, 2, &fidoTaskHandle, 0);
}

void cliTask(void *pvParameters) {
    while (1) {
        updateFingerprintAsync();

        if (Serial.available()) {
            String rawInput = Serial.readStringUntil('\n');
            rawInput.trim();
            String input = rawInput;

            if (rawInput.startsWith("DH_INIT:")) {
                processHandshake(rawInput.substring(8));
                authenticated = false;
                currentCommandState = STATE_READY;
                Terminal.flush();
                continue;
            }

            if (rawInput.startsWith("ENC:")) {
                input = decryptMsg(rawInput);
                if (input == "") continue;
            } else if (encryptionActive) {
                continue;
            }

            JsonDocument req;
            DeserializationError err = deserializeJson(req, input);
            if (err) {
                CommsManager::sendError("SYS", "INVALID_JSON");
                continue;
            }

            String cmd = req["cmd"] | "";

            if (cmd == "RESTART_SYSTEM") {
                authenticated = false;
                clearStorageKey();
                currentCommandState = STATE_READY;
                showDisplayMessage(1, "AWAITING AUTH", "", 0);
                
                JsonDocument data;
                data["pin_set"] = isPinSet();
                CommsManager::sendEvent("SYS", "BOOT", &data);
                continue;
            }

            if (cmd == "DISCONNECT") {
                authenticated = false;
                encryptionActive = false;
                clearStorageKey();
                currentCommandState = STATE_READY;
                showDisplayMessage(1, "DISCONNECTED", "", 0);
                CommsManager::sendEvent("SYS", "DISCONNECTED");
                continue;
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
                continue;
            }

            if (!authenticated) {
                if (cmd == "VERIFY_PIN" || cmd == "verify_pin") {
                    String pinInput = req["pin"] | "";
                    if (verifyPin(pinInput)) {
                        authenticated = true;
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
                continue;
            }

            if (getForcePinChange() && cmd != "UPDATE_PIN" && cmd != "update_pin" && cmd != "FACTORY_RESET" && cmd != "help") {
                CommsManager::sendError("AUTH", "PIN_CHANGE_REQ");
                continue;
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
                cmds.add("BACKUP_EXPORT");
                cmds.add("BACKUP_IMPORT_BEGIN");
                cmds.add("BACKUP_IMPORT_CHUNK");
                cmds.add("BACKUP_IMPORT_COMMIT");
                cmds.add("BACKUP_IMPORT_ABORT");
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
                    continue;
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
                    pendingPasswordToTransmit = pw;
                    showDisplayMessage(2, "GETTING:", website, 0);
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
                    continue;
                }

                String pw = getPasswordFromStorage(website, login);
                if (pw.length() > 0) {
                    pendingPasswordToTransmit = pw;
                    pendingWebsite = website;
                    pendingLogin = login;
                    showDisplayMessage(2, "SHOW PASS:", website, 0);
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
                if (deletePassword(website, login)) {
                    CommsManager::sendEvent("PASS", "DELETED");
                } else {
                    CommsManager::sendError("PASS", "NOT_FOUND");
                }
            }
            else if (cmd == "LIST_PASS" || cmd == "list") {
                listPasswords(); 
            }
            else if (cmd == "SAVE_TOTP") {
                String name = req["name"] | "";
                String secret = req["secret"] | "";
                if (name != "" && secret != "") {
                    saveTotpSecret(name, secret);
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
                if (deleteTotpSecret(name)) {
                    CommsManager::sendEvent("TOTP", "DELETED");
                } else {
                    CommsManager::sendError("TOTP", "NOT_FOUND");
                }
            }
#endif
            else if (cmd == "LIST_FIDO") {
                listFidoWebsites();
            }
            else if (cmd == "DELETE_FIDO") {
                String site = req["site"] | req["rpId"] | "";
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
                clearAllStoredPasswords();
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
                    continue;
                }

                if (!isPasswordExists(website, login)) {
                    CommsManager::sendError("PASS", "NOT_FOUND");
                    secureWipe(pass);
                    continue;
                }

                pendingWebsite = website;
                pendingLogin = login;
                pendingPasswordToSave = pass;
                currentCommandState = STATE_AWAITING_FINGERPRINT_UPDATE;
                setFingerprintLed(true);

                showDisplayMessage(2, "AUTH TO UPDATE:", website, 0);
                CommsManager::sendEvent("PASS", "AWAITING_HARDWARE_APPROVAL");
            }
#endif
#if HAS_FINGERPRINT
            else if (cmd == "ENROLL_FINGER") {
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
            else if (cmd == "FACTORY_RESET") {
                factoryResetSystem();
                clearStorageKey();
                authenticated = false;
                currentCommandState = STATE_READY;
                CommsManager::sendEvent("SYS", "FACTORY_RESET_COMPLETE");
            }
            else if (cmd == "UPDATE_PIN" || cmd == "update_pin") {
                String currentPin = req["current_pin"] | "";
                String newPin = req["new_pin"] | "";

                if (currentPin == "" || newPin == "") {
                    CommsManager::sendError("AUTH", "MISSING_ARGS");
                    continue;
                }

                if (verifyPin(currentPin)) {
                    if (newPin.length() < getMinPinLength()) {
                        CommsManager::sendError("AUTH", "PIN_TOO_SHORT");
                    } else if (getForcePinChange() && newPin == currentPin) {
                        CommsManager::sendError("AUTH", "PIN_UNCHANGED");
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
        vTaskDelay(50 / portTICK_PERIOD_MS);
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
    WRITE_PERI_REG(RTC_CNTL_BROWN_OUT_REG, 0);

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

    Serial.setRxBufferSize(4096);
    Serial.begin(115200);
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
    if (provisioned) {
        showDisplayMessage(1, "AWAITING AUTH", "", 0);
    } else {
        showDisplayMessage(2, "PROVISIONING", "REQUIRED", 0, true);
    }

    defaultCryptoAlg = loadDefaultCryptoAlg();

    if (provisioned) startFidoTask();
    xTaskCreatePinnedToCore(cliTask, "CliTask", 8192, NULL, 1, NULL, 1);
}

void loop() {
    vTaskDelete(NULL);
}
#endif