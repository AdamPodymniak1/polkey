#include "CryptoWorker.h"
#include <Arduino.h>

struct QueuedJob {
    CryptoJob job;
    void *context;
};

static volatile uint32_t lastStackFree = 0;

static void oneShotTask(void *parameter) {
    QueuedJob job = *(QueuedJob *)parameter;
    free(parameter);
    job.job(job.context);
    lastStackFree = uxTaskGetStackHighWaterMark(NULL);
    vTaskDelete(NULL);
}

bool cryptoJobStart(CryptoJob job, void *context, const char *name, uint32_t stackBytes) {
    QueuedJob *copy = (QueuedJob *)malloc(sizeof(QueuedJob));
    if (copy == nullptr) return false;
    copy->job = job;
    copy->context = context;
    if (xTaskCreatePinnedToCore(oneShotTask, name, stackBytes, copy, 1, NULL, 1) != pdPASS) {
        free(copy);
        return false;
    }
    return true;
}

uint32_t cryptoJobStackFree() {
    return lastStackFree;
}
