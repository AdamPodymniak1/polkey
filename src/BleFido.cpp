#include "BleFido.h"
#include <Arduino.h>
#include <nvs.h>

static bool readSettingByte(const char *key) {
    nvs_handle_t handle;
    if (nvs_open("storage", NVS_READONLY, &handle) != ESP_OK) return false;
    uint8_t value = 0;
    bool set = nvs_get_u8(handle, key, &value) == ESP_OK && value == 1;
    nvs_close(handle);
    return set;
}

static uint8_t readCounter(const char *key) {
    nvs_handle_t handle;
    if (nvs_open("storage", NVS_READONLY, &handle) != ESP_OK) return 0;
    uint8_t value = 0;
    if (nvs_get_u8(handle, key, &value) != ESP_OK) value = 0;
    nvs_close(handle);
    return value;
}

static bool writeSettingByte(const char *key, uint8_t value) {
    nvs_handle_t handle;
    if (nvs_open("storage", NVS_READWRITE, &handle) != ESP_OK) return false;
    bool ok = nvs_set_u8(handle, key, value) == ESP_OK && nvs_commit(handle) == ESP_OK;
    nvs_close(handle);
    return ok;
}

#if FEATURE_BLE

#include <esp_log.h>
#include <esp_random.h>
#include <freertos/stream_buffer.h>
#include <esp_heap_caps.h>
#include "bootloader_random.h"
#include "nimble/ble.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_store.h"
#include "host/util/util.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "CtapBle.h"
#include "FidoTransport.h"
#include "PasswordGenerator.h"

extern "C" void ble_store_config_init(void);
extern "C" int ble_hs_pvcy_set_our_irk(const uint8_t *ourIrk);
extern "C" void ble_hs_misc_restore_irks(void);

static const uint32_t PAIRING_WINDOW_MS = 60000;
static const uint32_t SECURE_LINK_DEADLINE_MS = 10000;
static const uint32_t IDLE_LINK_MS = 60000;
static const uint32_t MANAGEMENT_IDLE_MS = 330000;
static const size_t MANAGEMENT_INPUT_BYTES = 12288;
static const size_t MINIMUM_HEAP_BYTES = 110000;
static const uint8_t MAX_FAILED_STARTS = 2;
static const uint32_t STABLE_AFTER_MS = 5000;
static const uint32_t NOTIFY_RETRY_MS = 3000;
static const int MAX_PAIRING_FAILURES = 3;
static const int MAX_BONDS = 3;
static const char *DEVICE_NAME = "Polkey";
static const char *MANUFACTURER_NAME = "Polkey";
static const char *MODEL_NAME = "Polkey ESP32-S3";
static const char *FIRMWARE_NAME = "1.0";

enum Attribute { ATTR_CONTROL, ATTR_STATUS, ATTR_LENGTH, ATTR_REVISION, ATTR_MANUFACTURER, ATTR_MODEL, ATTR_FIRMWARE,
                 ATTR_MANAGEMENT_INPUT, ATTR_MANAGEMENT_OUTPUT };

struct Link {
    uint16_t handle = BLE_HS_CONN_HANDLE_NONE;
    bool secured = false;
    bool newPairing = false;
    bool responding = false;
    bool management = false;
    uint8_t revision = 0;
    uint8_t keepaliveStatus = FIDO_BLE_STATUS_PROCESSING;
    uint32_t connectedAt = 0;
    uint32_t lastActivity = 0;
    uint32_t lastKeepalive = 0;
};

struct PendingError {
    uint32_t generation;
    uint8_t code;
};

static SemaphoreHandle_t stateLock = nullptr;
static SemaphoreHandle_t sendLock = nullptr;
static QueueHandle_t errorQueue = nullptr;
static QueueHandle_t eventQueue = nullptr;
static FidoBleSession *session = nullptr;
static Link peer;
static uint32_t generation = 1;
static bool requestInFlight = false;
static volatile bool running = false;
static volatile bool synced = false;
static volatile bool radioAllowed = false;
static bool pairingActive = false;
static uint32_t pairingStartedAt = 0;
static int pairingFailures = 0;
static bool advertisingForPairing = false;
static uint8_t ownAddressType = 0;
static uint16_t statusHandle = 0;
static uint16_t managementHandle = 0;
static StreamBufferHandle_t managementInput = nullptr;

static ble_uuid16_t serviceUuid;
static ble_uuid128_t fidoUuids[4];
static ble_uuid16_t deviceInfoUuid;
static ble_uuid16_t deviceInfoUuids[3];
static ble_uuid128_t managementUuids[3];

static struct ble_gatt_chr_def fidoCharacteristics[5];
static struct ble_gatt_chr_def deviceInfoCharacteristics[4];
static struct ble_gatt_chr_def managementCharacteristics[3];
static struct ble_gatt_svc_def services[4];

static void lockState() { xSemaphoreTake(stateLock, portMAX_DELAY); }
static void unlockState() { xSemaphoreGive(stateLock); }

static uint32_t randomWord() { return esp_random(); }

static void pushEvent(BleEventKind kind, uint32_t passkey) {
    BleEvent event = {kind, passkey};
    xQueueSend(eventQueue, &event, 0);
}

static void queueError(uint32_t forGeneration, uint8_t code) {
    PendingError error = {forGeneration, code};
    xQueueSend(errorQueue, &error, 0);
}

static void dropConnection(uint16_t handle) {
    if (handle != BLE_HS_CONN_HANDLE_NONE) ble_gap_terminate(handle, BLE_ERR_REM_USER_CONN_TERM);
}

static bool linkTrusted(uint16_t handle) {
    struct ble_gap_conn_desc description;
    if (ble_gap_conn_find(handle, &description) != 0) return false;
    return description.sec_state.encrypted && description.sec_state.authenticated &&
           description.sec_state.bonded && description.sec_state.key_size >= 16;
}

static bool adoptLink(uint16_t handle) {
    struct ble_gap_conn_desc description;
    if (ble_gap_conn_find(handle, &description) != 0) return false;
    lockState();
    if (peer.handle == BLE_HS_CONN_HANDLE_NONE && radioAllowed) {
        xStreamBufferReset(managementInput);
        peer = Link();
        peer.handle = handle;
        peer.connectedAt = millis();
        peer.lastActivity = peer.connectedAt;
        generation++;
    }
    bool mine = peer.handle == handle;
    unlockState();
    return mine;
}

static bool sendFramesLocked(uint32_t forGeneration, uint8_t command, const uint8_t *data, size_t length) {
    static uint8_t frame[FIDO_BLE_MAX_FRAGMENT];
    lockState();
    uint16_t handle = peer.handle;
    bool current = forGeneration == generation && handle != BLE_HS_CONN_HANDLE_NONE;
    unlockState();
    if (!current || !linkTrusted(handle)) return false;

    FidoBleFragmenter fragmenter(command, data, length, fidoBleFragmentSize(ble_att_mtu(handle)));
    bool delivered = true;
    size_t size;
    while (delivered && (size = fragmenter.next(frame)) > 0) {
        uint32_t started = millis();
        while (true) {
            struct os_mbuf *buffer = ble_hs_mbuf_from_flat(frame, size);
            int result = buffer ? ble_gatts_notify_custom(handle, statusHandle, buffer) : BLE_HS_ENOMEM;
            if (result == 0) break;
            lockState();
            current = forGeneration == generation;
            unlockState();
            if (!current || (result != BLE_HS_ENOMEM && result != BLE_HS_EBUSY) || millis() - started > NOTIFY_RETRY_MS) {
                delivered = false;
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(10));
        }
    }
    memset(frame, 0, sizeof(frame));
    return delivered;
}

static void sendFrames(uint32_t forGeneration, uint8_t command, const uint8_t *data, size_t length) {
    xSemaphoreTake(sendLock, portMAX_DELAY);
    sendFramesLocked(forGeneration, command, data, length);
    xSemaphoreGive(sendLock);
}

static void handleFragment(uint16_t handle, const uint8_t *data, size_t length) {
    lockState();
    if (handle != peer.handle) {
        unlockState();
        return;
    }
    uint32_t now = millis();
    peer.lastActivity = now;
    FidoBleResult result = session->write(data, length, now);
    if (result.action == FIDO_BLE_REQUEST_READY) {
        FidoTouchClass touch = FIDO_TOUCH_NONE;
        if (session->command() == FIDO_BLE_CMD_MSG) {
            touch = fidoBleCarriesU2f(peer.revision, session->data(), session->length())
                        ? fidoClassifyU2f(session->data(), session->length())
                        : fidoClassifyCtap2(session->data(), session->length());
        }
        if (!fidoTransportAdmit(FIDO_TRANSPORT_BLE, touch)) {
            session->finish();
            queueError(generation, FIDO_BLE_ERROR_BUSY);
        } else {
            peer.keepaliveStatus = FIDO_BLE_STATUS_PROCESSING;
            peer.lastKeepalive = now;
        }
    } else if (result.action == FIDO_BLE_SEND_ERROR) {
        queueError(generation, result.error);
    }
    unlockState();
}

static int storeManagementInput(uint16_t handle, const uint8_t *data, size_t length) {
    lockState();
    int result = 0;
    if (handle != peer.handle) {
        result = BLE_ATT_ERR_UNLIKELY;
    } else if (xStreamBufferSpacesAvailable(managementInput) < length) {
        result = BLE_ATT_ERR_INSUFFICIENT_RES;
    } else {
        xStreamBufferSend(managementInput, data, length, 0);
        peer.management = true;
        peer.lastActivity = millis();
    }
    unlockState();
    return result;
}

static int appendValue(struct ble_gatt_access_ctxt *context, const void *value, size_t length) {
    return os_mbuf_append(context->om, value, length) == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static int onAccess(uint16_t handle, uint16_t attributeHandle, struct ble_gatt_access_ctxt *context, void *argument) {
    (void)attributeHandle;
    int attribute = (int)(intptr_t)argument;
    if (attribute == ATTR_MANUFACTURER) return appendValue(context, MANUFACTURER_NAME, strlen(MANUFACTURER_NAME));
    if (attribute == ATTR_MODEL) return appendValue(context, MODEL_NAME, strlen(MODEL_NAME));
    if (attribute == ATTR_FIRMWARE) return appendValue(context, FIRMWARE_NAME, strlen(FIRMWARE_NAME));

    if (!linkTrusted(handle) || !adoptLink(handle)) return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;

    static uint8_t incoming[FIDO_BLE_MAX_FRAGMENT];
    uint16_t received = 0;
    bool writing = context->op == BLE_GATT_ACCESS_OP_WRITE_CHR;
    if (writing) {
        if (OS_MBUF_PKTLEN(context->om) > sizeof(incoming)) return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        if (ble_hs_mbuf_to_flat(context->om, incoming, sizeof(incoming), &received) != 0) return BLE_ATT_ERR_UNLIKELY;
    }

    if (attribute == ATTR_CONTROL) {
        if (!writing) return BLE_ATT_ERR_READ_NOT_PERMITTED;
        handleFragment(handle, incoming, received);
        memset(incoming, 0, received);
        return 0;
    }
    if (attribute == ATTR_MANAGEMENT_INPUT) {
        if (!writing) return BLE_ATT_ERR_READ_NOT_PERMITTED;
        int result = storeManagementInput(handle, incoming, received);
        memset(incoming, 0, received);
        return result;
    }
    if (attribute == ATTR_LENGTH) {
        if (writing) return BLE_ATT_ERR_WRITE_NOT_PERMITTED;
        size_t size = fidoBleFragmentSize(ble_att_mtu(handle));
        uint8_t encoded[2] = {(uint8_t)(size >> 8), (uint8_t)size};
        return appendValue(context, encoded, sizeof(encoded));
    }
    if (attribute == ATTR_REVISION) {
        if (!writing) {
            uint8_t supported = FIDO_BLE_SUPPORTED_REVISIONS;
            return appendValue(context, &supported, 1);
        }
        uint8_t chosen = 0;
        if (!fidoBleChooseRevision(incoming, received, chosen)) return BLE_ATT_ERR_REQ_NOT_SUPPORTED;
        lockState();
        if (handle == peer.handle) peer.revision = chosen;
        unlockState();
        return 0;
    }
    return BLE_ATT_ERR_READ_NOT_PERMITTED;
}

static void dropLink(uint16_t handle) {
    lockState();
    if (handle != peer.handle) {
        unlockState();
        return;
    }
    session->reset();
    xStreamBufferReset(managementInput);
    generation++;
    peer = Link();
    if (!requestInFlight) fidoTransportFinish(FIDO_TRANSPORT_BLE);
    unlockState();
}

static void handlePasskeyRequest(uint16_t handle, uint8_t action) {
    adoptLink(handle);
    lockState();
    bool allowed = pairingActive && handle == peer.handle && action == BLE_SM_IOACT_DISP;
    if (allowed) peer.newPairing = true;
    unlockState();
    if (!allowed) {
        dropConnection(handle);
        return;
    }
    struct ble_sm_io io = {};
    io.action = BLE_SM_IOACT_DISP;
    io.passkey = uniformBelow(1000000, randomWord);
    if (ble_sm_inject_io(handle, &io) != 0) {
        dropConnection(handle);
        return;
    }
    pushEvent(BLE_EVENT_PASSKEY, io.passkey);
}

static void handleEncryption(uint16_t handle, int status) {
    struct ble_gap_conn_desc description;
    if (ble_gap_conn_find(handle, &description) != 0) return;
    adoptLink(handle);
    lockState();
    if (handle != peer.handle) {
        unlockState();
        return;
    }
    bool strong = status == 0 && description.sec_state.encrypted && description.sec_state.authenticated &&
                  description.sec_state.key_size >= 16;
    if (strong && !(peer.newPairing && !pairingActive)) {
        peer.secured = true;
        peer.lastActivity = millis();
        if (peer.newPairing) {
            peer.newPairing = false;
            pairingActive = false;
            pushEvent(BLE_EVENT_PAIRED, 0);
        }
        unlockState();
        return;
    }
    if (pairingActive) {
        pairingFailures++;
        pushEvent(BLE_EVENT_PAIRING_FAILED, 0);
        if (pairingFailures >= MAX_PAIRING_FAILURES) {
            pairingActive = false;
            pushEvent(BLE_EVENT_PAIRING_ENDED, 0);
        }
    }
    unlockState();
    if (status == 0) ble_store_util_delete_peer(&description.peer_id_addr);
    dropConnection(handle);
}

static int onGapEvent(struct ble_gap_event *event, void *argument) {
    (void)argument;
    switch (event->type) {
        case BLE_GAP_EVENT_CONNECT:
            if (!adoptLink(event->connect.conn_handle)) dropConnection(event->connect.conn_handle);
            return 0;
        case BLE_GAP_EVENT_DISCONNECT:
            dropLink(event->disconnect.conn.conn_handle);
            return 0;
        case BLE_GAP_EVENT_PASSKEY_ACTION:
            handlePasskeyRequest(event->passkey.conn_handle, event->passkey.params.action);
            return 0;
        case BLE_GAP_EVENT_ENC_CHANGE:
            handleEncryption(event->enc_change.conn_handle, event->enc_change.status);
            return 0;
        case BLE_GAP_EVENT_REPEAT_PAIRING: {
            struct ble_gap_conn_desc description;
            lockState();
            bool allowed = pairingActive;
            unlockState();
            if (!allowed || ble_gap_conn_find(event->repeat_pairing.conn_handle, &description) != 0) {
                return BLE_GAP_REPEAT_PAIRING_IGNORE;
            }
            ble_store_util_delete_peer(&description.peer_id_addr);
            return BLE_GAP_REPEAT_PAIRING_RETRY;
        }
        default:
            return 0;
    }
}

static int onStoreStatus(struct ble_store_status_event *event, void *argument) {
    lockState();
    bool allowed = pairingActive;
    unlockState();
    return allowed ? ble_store_util_status_rr(event, argument) : BLE_HS_ESTORE_CAP;
}

static void startAdvertising(bool pairing) {
    struct ble_hs_adv_fields fields = {};
    fields.flags = BLE_HS_ADV_F_BREDR_UNSUP | (pairing ? BLE_HS_ADV_F_DISC_GEN : 0);
    fields.uuids16 = &serviceUuid;
    fields.num_uuids16 = 1;
    fields.uuids16_is_complete = 1;
    if (pairing) {
        fields.name = (const uint8_t *)DEVICE_NAME;
        fields.name_len = strlen(DEVICE_NAME);
        fields.name_is_complete = 1;
    }
    if (ble_gap_adv_set_fields(&fields) != 0) return;

    static uint8_t serviceData[3];
    serviceData[0] = 0xFD;
    serviceData[1] = 0xFF;
    serviceData[2] = (uint8_t)(0x40 | (pairing ? 0x80 : 0x00));
    struct ble_hs_adv_fields response = {};
    response.uuids128 = &managementUuids[0];
    response.num_uuids128 = 1;
    response.uuids128_is_complete = 1;
    response.svc_data_uuid16 = serviceData;
    response.svc_data_uuid16_len = sizeof(serviceData);
    if (ble_gap_adv_rsp_set_fields(&response) != 0) return;

    struct ble_gap_adv_params parameters = {};
    parameters.conn_mode = BLE_GAP_CONN_MODE_UND;
    parameters.disc_mode = pairing ? BLE_GAP_DISC_MODE_GEN : BLE_GAP_DISC_MODE_NON;
    parameters.itvl_min = pairing ? 160 : 800;
    parameters.itvl_max = pairing ? 240 : 960;
    if (ble_gap_adv_start(ownAddressType, NULL, BLE_HS_FOREVER, &parameters, onGapEvent, NULL) == 0) {
        advertisingForPairing = pairing;
    }
}

static int bondedPeerCount() {
    ble_addr_t peers[MAX_BONDS];
    int count = 0;
    return ble_store_util_bonded_peers(peers, &count, MAX_BONDS) == 0 ? count : 0;
}

static void updateAdvertising() {
    if (!synced) return;
    lockState();
    bool wanted = radioAllowed && peer.handle == BLE_HS_CONN_HANDLE_NONE;
    bool pairing = pairingActive;
    unlockState();
    wanted = wanted && (pairing || bondedPeerCount() > 0);
    bool active = ble_gap_adv_active();
    if (active && (!wanted || pairing != advertisingForPairing)) {
        ble_gap_adv_stop();
        active = false;
    }
    if (wanted && !active) startAdvertising(pairing);
}

static void sendPendingKeepalive() {
    xSemaphoreTake(sendLock, portMAX_DELAY);
    lockState();
    bool due = session->busy() && !peer.responding && millis() - peer.lastKeepalive >= FIDO_BLE_KEEPALIVE_MS;
    uint8_t status = peer.keepaliveStatus;
    uint32_t current = generation;
    if (due) peer.lastKeepalive = millis();
    unlockState();
    if (due) sendFramesLocked(current, FIDO_BLE_CMD_KEEPALIVE, &status, 1);
    xSemaphoreGive(sendLock);
}

static void enforceTimeouts() {
    lockState();
    uint32_t now = millis();
    bool expired = session->expirePartial(now);
    uint32_t current = generation;
    uint16_t victim = BLE_HS_CONN_HANDLE_NONE;
    if (pairingActive && now - pairingStartedAt >= PAIRING_WINDOW_MS) {
        pairingActive = false;
        pushEvent(BLE_EVENT_PAIRING_ENDED, 0);
    }
    if (peer.handle != BLE_HS_CONN_HANDLE_NONE) {
        uint32_t deadline = (peer.newPairing || pairingActive) ? PAIRING_WINDOW_MS : SECURE_LINK_DEADLINE_MS;
        if (!peer.secured && now - peer.connectedAt >= deadline) victim = peer.handle;
        uint32_t idleLimit = peer.management ? MANAGEMENT_IDLE_MS : IDLE_LINK_MS;
        if (peer.secured && !session->busy() && !requestInFlight && now - peer.lastActivity >= idleLimit) victim = peer.handle;
    }
    unlockState();
    if (expired) queueError(current, FIDO_BLE_ERROR_TIMEOUT);
    dropConnection(victim);
}

static void pumpTask(void *unused) {
    (void)unused;
    uint32_t startedAt = millis();
    bool stable = false;
    while (true) {
        if (!stable && synced && millis() - startedAt >= STABLE_AFTER_MS) stable = writeSettingByte("ble_fail", 0);
        PendingError error;
        while (xQueueReceive(errorQueue, &error, 0) == pdTRUE) {
            sendFrames(error.generation, FIDO_BLE_CMD_ERROR, &error.code, 1);
        }
        enforceTimeouts();
        sendPendingKeepalive();
        updateAdvertising();
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static bool loadIdentityResolvingKey(uint8_t key[16]) {
    nvs_handle_t handle;
    if (nvs_open("storage", NVS_READWRITE, &handle) != ESP_OK) return false;
    size_t length = 16;
    bool ok = nvs_get_blob(handle, "ble_irk", key, &length) == ESP_OK && length == 16;
    if (!ok) {
        esp_fill_random(key, 16);
        ok = nvs_set_blob(handle, "ble_irk", key, 16) == ESP_OK && nvs_commit(handle) == ESP_OK;
    }
    nvs_close(handle);
    return ok;
}

static void onSync() {
    uint8_t key[16];
    if (ble_hs_util_ensure_addr(0) != 0 || !loadIdentityResolvingKey(key)) return;
    int result = ble_hs_pvcy_set_our_irk(key);
    memset(key, 0, sizeof(key));
    if (result != 0) return;
    ble_hs_misc_restore_irks();
    if (ble_hs_id_infer_auto(1, &ownAddressType) != 0) return;
    synced = true;
}

static void onReset(int reason) {
    (void)reason;
    synced = false;
}

static void hostTask(void *unused) {
    (void)unused;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

static void setShortUuid(ble_uuid16_t &uuid, uint16_t value) {
    uuid.u.type = BLE_UUID_TYPE_16;
    uuid.value = value;
}

static void setFidoUuid(ble_uuid128_t &uuid, uint8_t index) {
    static const uint8_t base[16] = {0xBB, 0x23, 0xD6, 0x7E, 0xBA, 0xC9, 0x2F, 0xB4,
                                     0xEE, 0xEC, 0xAA, 0xDE, 0x00, 0xFF, 0xD0, 0xF1};
    uuid.u.type = BLE_UUID_TYPE_128;
    memcpy(uuid.value, base, sizeof(base));
    uuid.value[12] = index;
}

static void setManagementUuid(ble_uuid128_t &uuid, uint8_t index) {
    static const uint8_t base[16] = {0xA4, 0x4D, 0xD4, 0x13, 0x91, 0x46, 0x84, 0x9A,
                                     0xAE, 0x4B, 0xED, 0x7C, 0xD8, 0xE6, 0x58, 0x1F};
    uuid.u.type = BLE_UUID_TYPE_128;
    memcpy(uuid.value, base, sizeof(base));
    uuid.value[12] = (uint8_t)(base[12] + index);
}

static void defineCharacteristic(struct ble_gatt_chr_def &definition, const ble_uuid_t *uuid, int attribute,
                                 ble_gatt_chr_flags flags, uint8_t keySize, uint16_t *valueHandle) {
    definition.uuid = uuid;
    definition.access_cb = onAccess;
    definition.arg = (void *)(intptr_t)attribute;
    definition.flags = flags;
    definition.min_key_size = keySize;
    definition.val_handle = valueHandle;
}

static void buildServices() {
    setShortUuid(serviceUuid, 0xFFFD);
    setShortUuid(deviceInfoUuid, 0x180A);
    setShortUuid(deviceInfoUuids[0], 0x2A29);
    setShortUuid(deviceInfoUuids[1], 0x2A24);
    setShortUuid(deviceInfoUuids[2], 0x2A26);
    for (uint8_t i = 0; i < 4; i++) setFidoUuid(fidoUuids[i], (uint8_t)(0xF1 + i));
    for (uint8_t i = 0; i < 3; i++) setManagementUuid(managementUuids[i], i);

    ble_gatt_chr_flags readSecure = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN;
    ble_gatt_chr_flags writeSecure = BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN;
    ble_gatt_chr_flags notifySecure = BLE_GATT_CHR_F_NOTIFY | BLE_GATT_CHR_F_NOTIFY_INDICATE_ENC |
                                      BLE_GATT_CHR_F_NOTIFY_INDICATE_AUTHEN;

    defineCharacteristic(fidoCharacteristics[0], &fidoUuids[0].u, ATTR_CONTROL, writeSecure, 16, nullptr);
    defineCharacteristic(fidoCharacteristics[1], &fidoUuids[1].u, ATTR_STATUS, notifySecure, 16, &statusHandle);
    defineCharacteristic(fidoCharacteristics[2], &fidoUuids[2].u, ATTR_LENGTH, readSecure, 16, nullptr);
    defineCharacteristic(fidoCharacteristics[3], &fidoUuids[3].u, ATTR_REVISION, readSecure | writeSecure, 16, nullptr);
    for (int i = 0; i < 3; i++) {
        defineCharacteristic(deviceInfoCharacteristics[i], &deviceInfoUuids[i].u, ATTR_MANUFACTURER + i,
                             BLE_GATT_CHR_F_READ, 0, nullptr);
    }

    defineCharacteristic(managementCharacteristics[0], &managementUuids[1].u, ATTR_MANAGEMENT_INPUT, writeSecure, 16, nullptr);
    defineCharacteristic(managementCharacteristics[1], &managementUuids[2].u, ATTR_MANAGEMENT_OUTPUT, notifySecure, 16,
                         &managementHandle);

    services[0].type = BLE_GATT_SVC_TYPE_PRIMARY;
    services[0].uuid = &serviceUuid.u;
    services[0].characteristics = fidoCharacteristics;
    services[1].type = BLE_GATT_SVC_TYPE_PRIMARY;
    services[1].uuid = &deviceInfoUuid.u;
    services[1].characteristics = deviceInfoCharacteristics;
    services[2].type = BLE_GATT_SVC_TYPE_PRIMARY;
    services[2].uuid = &managementUuids[0].u;
    services[2].characteristics = managementCharacteristics;
}

bool bleEnabledSetting() {
    return readSettingByte("ble_on");
}

extern "C" bool bleInUse(void) {
    return bleEnabledSetting();
}

void bleStart() {
    if (running || !bleEnabledSetting()) return;
    uint8_t failedStarts = readCounter("ble_fail");
    if (failedStarts >= MAX_FAILED_STARTS) {
        writeSettingByte("ble_on", 0);
        writeSettingByte("ble_fail", 0);
        return;
    }
    if (heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT) < MINIMUM_HEAP_BYTES) return;
    if (!writeSettingByte("ble_fail", failedStarts + 1)) return;
    stateLock = xSemaphoreCreateMutex();
    sendLock = xSemaphoreCreateMutex();
    errorQueue = xQueueCreate(4, sizeof(PendingError));
    eventQueue = xQueueCreate(8, sizeof(BleEvent));
    uint8_t *storage = (uint8_t *)malloc(FIDO_BLE_MAX_MESSAGE);
    managementInput = xStreamBufferCreate(MANAGEMENT_INPUT_BYTES, 1);
    if (!stateLock || !sendLock || !errorQueue || !eventQueue || !storage || !managementInput) return;
    static FidoBleSession instance(storage, FIDO_BLE_MAX_MESSAGE);
    session = &instance;

    bootloader_random_disable();
    if (nimble_port_init() != ESP_OK) {
        bootloader_random_enable();
        return;
    }
    esp_log_level_set("NimBLE", ESP_LOG_NONE);

    ble_hs_cfg.reset_cb = onReset;
    ble_hs_cfg.sync_cb = onSync;
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_DISP_ONLY;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_sc_only = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_att_set_preferred_mtu(FIDO_BLE_MAX_FRAGMENT + 3);

    ble_svc_gap_init();
    ble_svc_gatt_init();
    buildServices();
    if (ble_gatts_count_cfg(services) != 0 || ble_gatts_add_svcs(services) != 0) return;
    ble_svc_gap_device_name_set(DEVICE_NAME);
    ble_svc_gap_device_appearance_set(0);
    ble_store_config_init();
    ble_hs_cfg.store_status_cb = onStoreStatus;

    radioAllowed = true;
    running = true;
    nimble_port_freertos_init(hostTask);
    xTaskCreatePinnedToCore(pumpTask, "BlePump", 6144, NULL, 3, NULL, 0);
}

bool bleRunning() {
    return running && radioAllowed;
}

bool bleStartPairing() {
    if (!running) return false;
    lockState();
    bool allowed = radioAllowed;
    uint16_t handle = peer.handle;
    if (allowed) {
        pairingActive = true;
        pairingStartedAt = millis();
        pairingFailures = 0;
    }
    unlockState();
    if (allowed) dropConnection(handle);
    return allowed;
}

static void clearBondsAndDisconnect() {
    lockState();
    pairingActive = false;
    uint16_t handle = peer.handle;
    unlockState();
    ble_store_clear();
    dropConnection(handle);
}

void bleForgetAll() {
    if (running) {
        clearBondsAndDisconnect();
        return;
    }
    nvs_handle_t handle;
    if (nvs_open("nimble_bond", NVS_READWRITE, &handle) != ESP_OK) return;
    nvs_erase_all(handle);
    nvs_commit(handle);
    nvs_close(handle);
}

void bleShutdownAfterReset() {
    if (!running) return;
    lockState();
    radioAllowed = false;
    unlockState();
    clearBondsAndDisconnect();
}

void bleGetStatus(BleStatus &status) {
    status = {};
    status.enabled = bleEnabledSetting();
    status.running = bleRunning();
    if (!running) return;
    lockState();
    uint16_t handle = peer.handle;
    status.connected = handle != BLE_HS_CONN_HANDLE_NONE;
    status.secured = peer.secured;
    status.pairing = pairingActive;
    unlockState();
    if (status.connected) status.mtu = ble_att_mtu(handle);
    status.bonds = bondedPeerCount();
}

bool blePollEvent(BleEvent &event) {
    return running && xQueueReceive(eventQueue, &event, 0) == pdTRUE;
}

bool bleTakeRequest(BleRequest &request) {
    if (!running) return false;
    lockState();
    if (!session->take()) {
        unlockState();
        return false;
    }
    size_t length = session->length();
    uint8_t *copy = (uint8_t *)malloc(length > 0 ? length : 1);
    if (copy == nullptr) {
        uint32_t current = generation;
        session->finish();
        fidoTransportFinish(FIDO_TRANSPORT_BLE);
        unlockState();
        queueError(current, FIDO_BLE_ERROR_OTHER);
        return false;
    }
    if (length > 0) memcpy(copy, session->data(), length);
    request.command = session->command();
    request.revision = peer.revision;
    request.generation = generation;
    request.data = copy;
    request.length = (uint16_t)length;
    requestInFlight = true;
    unlockState();
    return true;
}

void bleSendResponse(uint32_t forGeneration, uint8_t command, const uint8_t *data, size_t length) {
    if (!running) return;
    xSemaphoreTake(sendLock, portMAX_DELAY);
    lockState();
    bool current = forGeneration == generation && session->processing();
    if (current) {
        peer.responding = true;
        session->finish();
    }
    unlockState();
    if (current) {
        sendFramesLocked(forGeneration, command, data, length);
        lockState();
        if (forGeneration == generation) {
            peer.responding = false;
            peer.lastActivity = millis();
        }
        unlockState();
    }
    xSemaphoreGive(sendLock);
}

void bleSetKeepaliveStatus(uint8_t status) {
    if (!running) return;
    lockState();
    if (peer.keepaliveStatus != status) {
        peer.keepaliveStatus = status;
        peer.lastKeepalive = millis() - FIDO_BLE_KEEPALIVE_MS;
    }
    unlockState();
}

bool bleCancelRequested(uint32_t forGeneration) {
    if (!running) return false;
    lockState();
    bool cancelled = forGeneration != generation || session->cancelled();
    unlockState();
    return cancelled;
}

void bleFinishRequest(uint32_t forGeneration) {
    if (!running) return;
    lockState();
    bool unanswered = forGeneration == generation && session->processing();
    unlockState();
    if (unanswered) {
        uint8_t code = FIDO_BLE_ERROR_OTHER;
        bleSendResponse(forGeneration, FIDO_BLE_CMD_ERROR, &code, 1);
    }
    lockState();
    requestInFlight = false;
    if (!session->waiting()) fidoTransportFinish(FIDO_TRANSPORT_BLE);
    unlockState();
}

uint32_t bleConnectionGeneration() {
    if (!running) return 0;
    lockState();
    uint32_t current = generation;
    unlockState();
    return current;
}

size_t bleManagementReceive(uint8_t *out, size_t capacity, uint32_t &forGeneration) {
    if (!running) return 0;
    lockState();
    forGeneration = generation;
    size_t received = xStreamBufferReceive(managementInput, out, capacity, 0);
    unlockState();
    return received;
}

bool bleManagementSendLine(uint32_t forGeneration, const char *data, size_t length) {
    if (!running) return false;
    uint8_t chunk[FIDO_BLE_MAX_FRAGMENT];
    size_t total = length + 1;
    size_t offset = 0;
    while (offset < total) {
        lockState();
        uint16_t handle = peer.handle;
        bool current = forGeneration == generation && handle != BLE_HS_CONN_HANDLE_NONE;
        unlockState();
        if (!current || !linkTrusted(handle)) return false;

        size_t size = fidoBleFragmentSize(ble_att_mtu(handle));
        if (size > total - offset) size = total - offset;
        for (size_t i = 0; i < size; i++) chunk[i] = offset + i < length ? (uint8_t)data[offset + i] : (uint8_t)'\n';

        uint32_t started = millis();
        while (true) {
            struct os_mbuf *buffer = ble_hs_mbuf_from_flat(chunk, size);
            int result = buffer ? ble_gatts_notify_custom(handle, managementHandle, buffer) : BLE_HS_ENOMEM;
            if (result == 0) break;
            if ((result != BLE_HS_ENOMEM && result != BLE_HS_EBUSY) || millis() - started > NOTIFY_RETRY_MS) {
                dropConnection(handle);
                return false;
            }
            vTaskDelay(pdMS_TO_TICKS(10));
        }
        offset += size;
    }
    lockState();
    if (forGeneration == generation) peer.lastActivity = millis();
    unlockState();
    return true;
}

#else

bool bleEnabledSetting() { return false; }
void bleStart() {}
bool bleRunning() { return false; }
bool bleStartPairing() { return false; }
void bleForgetAll() {}
void bleShutdownAfterReset() {}
void bleGetStatus(BleStatus &status) { status = {}; }
bool blePollEvent(BleEvent &event) { (void)event; return false; }
bool bleTakeRequest(BleRequest &request) { (void)request; return false; }
void bleSendResponse(uint32_t generation, uint8_t command, const uint8_t *data, size_t length) {
    (void)generation; (void)command; (void)data; (void)length;
}
void bleSetKeepaliveStatus(uint8_t status) { (void)status; }
bool bleCancelRequested(uint32_t generation) { (void)generation; return false; }
void bleFinishRequest(uint32_t generation) { (void)generation; }
uint32_t bleConnectionGeneration() { return 0; }
size_t bleManagementReceive(uint8_t *out, size_t capacity, uint32_t &generation) {
    (void)out; (void)capacity; (void)generation;
    return 0;
}
bool bleManagementSendLine(uint32_t generation, const char *data, size_t length) {
    (void)generation; (void)data; (void)length;
    return false;
}

#endif

bool bleSaveEnabledSetting(bool enabled) {
    return writeSettingByte("ble_on", enabled ? 1 : 0);
}

bool bleRequestPairingAtBoot() {
    return writeSettingByte("ble_pair", 1);
}

bool bleTakeBootPairingRequest() {
    if (!readSettingByte("ble_pair")) return false;
    return writeSettingByte("ble_pair", 0);
}
