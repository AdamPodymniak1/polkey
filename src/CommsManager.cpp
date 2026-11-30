#include "CommsManager.h"
#include "CryptoManager.h"

static void sendLine(const String &line) {
    if (terminalMutex != NULL) xSemaphoreTake(terminalMutex, portMAX_DELAY);
    Terminal.println(line);
    Terminal.flush();
    if (terminalMutex != NULL) xSemaphoreGive(terminalMutex);
}

static String eventLine(const String& module, const String& event, JsonDocument* data) {
    JsonDocument doc;
    doc["type"] = "event";
    doc["module"] = module;
    doc["event"] = event;
    if (data != nullptr && !data->isNull()) {
        doc["data"] = *data;
    }
    String output;
    serializeJson(doc, output);
    return output;
}

void CommsManager::sendEvent(const String& module, const String& event, JsonDocument* data) {
    sendLine(eventLine(module, event, data));
}

bool CommsManager::sendEventInTunnel(uint32_t epoch, const String& module, const String& event, JsonDocument* data) {
    String output = eventLine(module, event, data);
    if (terminalMutex != NULL) xSemaphoreTake(terminalMutex, portMAX_DELAY);
    bool current = encryptionActive && tunnelEpoch() == epoch;
    if (current) {
        Terminal.println(output);
        Terminal.flush();
    }
    if (terminalMutex != NULL) xSemaphoreGive(terminalMutex);
    return current;
}

void CommsManager::sendError(const String& module, const String& errCode, const String& message) {
    JsonDocument doc;
    doc["type"] = "error";
    doc["module"] = module;
    doc["error_code"] = errCode;
    if (message.length() > 0) {
        doc["message"] = message;
    }
    String output;
    serializeJson(doc, output);
    sendLine(output);
}