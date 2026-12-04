#include "Pn532.h"
#include <esp_random.h>
#include <string.h>

#ifdef FIDO_DEBUG_CDC
#define PN_LOG(...) Serial.printf("[DBG][PN532] " __VA_ARGS__)
#else
#define PN_LOG(...) do {} while (0)
#endif

static const uint32_t SPI_HZ = 1000000;
static const size_t FRAME_LIMIT = 320;
static const int RESPONSE_OK = 1;
static const int RESPONSE_EMPTY = 0;
static const int RESPONSE_BAD = -1;
static const int MAX_EMPTY_READS = 2000;
static const uint32_t TARGET_WAIT_MS = 10000;

static uint8_t reverseBits(uint8_t value) {
    value = (uint8_t)(((value & 0xF0) >> 4) | ((value & 0x0F) << 4));
    value = (uint8_t)(((value & 0xCC) >> 2) | ((value & 0x33) << 2));
    value = (uint8_t)(((value & 0xAA) >> 1) | ((value & 0x55) << 1));
    return value;
}

Pn532::Pn532(int sck, int miso, int mosi, int ss, int irq, int rst)
    : spi(FSPI), sckPin(sck), misoPin(miso), mosiPin(mosi), ssPin(ss), irqPin(irq), rstPin(rst) {}

uint8_t Pn532::transfer(uint8_t value) {
    return reverseBits(spi.transfer(reverseBits(value)));
}

void Pn532::begin_transaction() {
    spi.beginTransaction(SPISettings(SPI_HZ, MSBFIRST, SPI_MODE0));
    digitalWrite(ssPin, LOW);
    delayMicroseconds(100);
}

void Pn532::end_transaction() {
    digitalWrite(ssPin, HIGH);
    spi.endTransaction();
}

void Pn532::wake() {
    begin_transaction();
    delay(2);
    end_transaction();
    delay(2);
}

void Pn532::hardReset() {
    if (rstPin >= 0) {
        digitalWrite(rstPin, LOW);
        delay(20);
        digitalWrite(rstPin, HIGH);
        delay(60);
    }
    wake();
}

bool Pn532::begin() {
    pinMode(ssPin, OUTPUT);
    digitalWrite(ssPin, HIGH);
    if (rstPin >= 0) {
        pinMode(rstPin, OUTPUT);
        digitalWrite(rstPin, HIGH);
    }
    if (irqPin >= 0) pinMode(irqPin, INPUT_PULLUP);
    spi.begin(sckPin, misoPin, mosiPin, -1);
    for (int attempt = 0; attempt < 3; attempt++) {
        hardReset();
        uint8_t reply[16];
        size_t length = 0;
        bool answered = command(0x02, nullptr, 0, reply, sizeof(reply), length, 500);
        PN_LOG("attempt %d answered=%d len=%u ic=%02X\n", attempt, (int)answered, (unsigned)length, length > 0 ? reply[0] : 0);
        if (answered && length >= 4 && reply[0] == 0x32) {
            static const uint8_t sam[] = {0x01, 0x14, 0x01};
            if (command(0x14, sam, sizeof(sam), reply, sizeof(reply), length, 500)) return true;
        }
    }
    return false;
}

bool Pn532::configureTarget() {
    uint8_t reply[8];
    size_t length = 0;
    static const uint8_t flags[] = {0x34};
    return command(0x12, flags, sizeof(flags), reply, sizeof(reply), length, 500);
}

bool Pn532::writeFrame(uint8_t code, const uint8_t *params, size_t paramLength) {
    if (paramLength + 2 > 255) return false;
    uint8_t length = (uint8_t)(paramLength + 2);
    uint8_t sum = (uint8_t)(0xD4 + code);
    begin_transaction();
    transfer(0x01);
    transfer(0x00);
    transfer(0x00);
    transfer(0xFF);
    transfer(length);
    transfer((uint8_t)(0x100 - length));
    transfer(0xD4);
    transfer(code);
    for (size_t i = 0; i < paramLength; i++) {
        transfer(params[i]);
        sum = (uint8_t)(sum + params[i]);
    }
    transfer((uint8_t)(0x100 - sum));
    transfer(0x00);
    end_transaction();
    return true;
}

bool Pn532::waitReady(uint32_t timeoutMs) {
    uint32_t started = millis();
    for (;;) {
        begin_transaction();
        transfer(0x02);
        uint8_t raw = transfer(0x00);
        bool ready = (raw & 0x01) != 0;
        end_transaction();
        lastStatus = raw;
        if (ready) return true;
        if (timeoutMs != 0 && millis() - started >= timeoutMs) return false;
        vTaskDelay(1);
    }
}

bool Pn532::readAck() {
    static const uint8_t expected[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
    uint8_t got[6];
    begin_transaction();
    transfer(0x03);
    for (int i = 0; i < 6; i++) got[i] = transfer(0x00);
    end_transaction();
    bool same = memcmp(got, expected, sizeof(expected)) == 0;
    if (!same) PN_LOG("ack mismatch %02X %02X %02X %02X %02X %02X\n", got[0], got[1], got[2], got[3], got[4], got[5]);
    return same;
}

int Pn532::readResponse(uint8_t code, uint8_t *reply, size_t capacity, size_t &replyLength) {
    int result = RESPONSE_BAD;
    begin_transaction();
    transfer(0x03);
    do {
        uint8_t head[3] = {transfer(0x00), transfer(0x00), transfer(0x00)};
        if (head[0] != 0x00 || head[1] != 0x00 || head[2] != 0xFF) {
            PN_LOG("bad preamble %02X %02X %02X\n", head[0], head[1], head[2]);
            result = RESPONSE_EMPTY;
            break;
        }
        uint8_t length = transfer(0x00);
        uint8_t check = transfer(0x00);
        size_t total;
        if (length == 0xFF && check == 0xFF) {
            uint8_t high = transfer(0x00);
            uint8_t low = transfer(0x00);
            uint8_t extendedCheck = transfer(0x00);
            if ((uint8_t)(high + low + extendedCheck) != 0) break;
            total = ((size_t)high << 8) | low;
        } else {
            if ((uint8_t)(length + check) != 0) break;
            total = length;
        }
        if (total < 2 || total > FRAME_LIMIT) break;
        uint8_t tfi = transfer(0x00);
        uint8_t answer = transfer(0x00);
        uint8_t sum = (uint8_t)(tfi + answer);
        size_t payload = total - 2;
        bool fits = payload <= capacity;
        for (size_t i = 0; i < payload; i++) {
            uint8_t value = transfer(0x00);
            sum = (uint8_t)(sum + value);
            if (fits) reply[i] = value;
        }
        uint8_t dcs = transfer(0x00);
        transfer(0x00);
        if (!fits || tfi != 0xD5 || answer != (uint8_t)(code + 1) || (uint8_t)(sum + dcs) != 0) break;
        replyLength = payload;
        result = RESPONSE_OK;
    } while (false);
    end_transaction();
    return result;
}

void Pn532::flush() {
    for (int i = 0; i < 4; i++) {
        if (!waitReady(5)) return;
        begin_transaction();
        transfer(0x03);
        for (int j = 0; j < 32; j++) transfer(0x00);
        end_transaction();
        delay(2);
    }
}

void Pn532::abort() {
    static const uint8_t ack[6] = {0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00};
    begin_transaction();
    transfer(0x01);
    for (int i = 0; i < 6; i++) transfer(ack[i]);
    end_transaction();
    delay(10);
    flush();
}

bool Pn532::command(uint8_t code, const uint8_t *params, size_t paramLength, uint8_t *reply, size_t capacity, size_t &replyLength, uint32_t timeoutMs) {
    replyLength = 0;
    timedOut = false;
    if (!writeFrame(code, params, paramLength)) return false;
    if (!waitReady(200)) {
        PN_LOG("cmd %02X: no ack ready, status=%02X\n", code, lastStatus);
        return false;
    }
    if (!readAck()) {
        flush();
        return false;
    }
    delay(2);
    for (int empty = 0; empty < MAX_EMPTY_READS; empty++) {
        if (!waitReady(timeoutMs)) {
            timedOut = true;
            PN_LOG("cmd %02X: no response ready, status=%02X\n", code, lastStatus);
            return false;
        }
        int result = readResponse(code, reply, capacity, replyLength);
        if (result == RESPONSE_OK) return true;
        if (result == RESPONSE_BAD) {
            PN_LOG("cmd %02X: bad response\n", code);
            return false;
        }
        delay(2);
    }
    PN_LOG("cmd %02X: only empty reads\n", code);
    return false;
}

bool Pn532::targetInit(uint8_t *initiatorCommand, size_t capacity, size_t &length) {
    uint8_t params[1 + 6 + 18 + 10 + 2];
    size_t at = 0;
    params[at++] = 0x05;
    params[at++] = 0x04;
    params[at++] = 0x00;
    for (int i = 0; i < 3; i++) params[at++] = (uint8_t)esp_random();
    params[at++] = 0x20;
    memset(params + at, 0, 18);
    at += 18;
    memset(params + at, 0, 10);
    at += 10;
    params[at++] = 0x00;
    params[at++] = 0x00;
    static uint8_t reply[FRAME_LIMIT];
    size_t replyLength = 0;
    length = 0;
    idleTimeout = false;
    if (!command(0x8C, params, at, reply, sizeof(reply), replyLength, TARGET_WAIT_MS)) {
        idleTimeout = lastStatus == 0x00 && replyLength == 0 && timedOut;
        return false;
    }
    if (replyLength < 1) return false;
    size_t extra = replyLength - 1;
    if (extra > capacity) return false;
    if (extra > 0) memcpy(initiatorCommand, reply + 1, extra);
    length = extra;
    return true;
}

int Pn532::targetGetData(uint8_t *out, size_t capacity, uint32_t timeoutMs) {
    static uint8_t reply[FRAME_LIMIT];
    size_t replyLength = 0;
    if (!writeFrame(0x86, nullptr, 0)) return -1;
    if (!waitReady(200) || !readAck()) {
        flush();
        return -1;
    }
    if (!waitReady(timeoutMs)) {
        abort();
        return -1;
    }
    int result = RESPONSE_EMPTY;
    for (int empty = 0; empty < MAX_EMPTY_READS && result == RESPONSE_EMPTY; empty++) {
        result = readResponse(0x86, reply, sizeof(reply), replyLength);
        if (result == RESPONSE_EMPTY) {
            delay(2);
            if (!waitReady(timeoutMs)) {
                abort();
                return -1;
            }
        }
    }
    if (result != RESPONSE_OK || replyLength < 1 || (reply[0] & 0x3F) != 0) {
        PN_LOG("get data failed result=%d len=%u status=%02X\n", result, (unsigned)replyLength, replyLength > 0 ? reply[0] : 0xFF);
        return -1;
    }
    size_t length = replyLength - 1;
    if (length > capacity) return -1;
    if (length > 0) memcpy(out, reply + 1, length);
    return (int)length;
}

bool Pn532::targetSetData(const uint8_t *data, size_t length) {
    uint8_t reply[8];
    size_t replyLength = 0;
    if (!command(0x8E, data, length, reply, sizeof(reply), replyLength, 1000)) return false;
    return replyLength >= 1 && (reply[0] & 0x3F) == 0;
}
