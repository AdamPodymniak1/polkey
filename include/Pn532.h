#ifndef PN532_H
#define PN532_H

#include <Arduino.h>
#include <SPI.h>

class Pn532 {
public:
    Pn532(int sck, int miso, int mosi, int ss, int irq, int rst);

    bool begin();
    bool configureTarget();
    bool targetInit(uint8_t *initiatorCommand, size_t capacity, size_t &length);
    int targetGetData(uint8_t *out, size_t capacity, uint32_t timeoutMs);
    bool targetSetData(const uint8_t *data, size_t length);
    void abort();
    bool idleTimedOut() const { return idleTimeout; }
    void hardReset();

private:
    bool command(uint8_t code, const uint8_t *params, size_t paramLength, uint8_t *reply, size_t capacity, size_t &replyLength, uint32_t timeoutMs);
    bool writeFrame(uint8_t code, const uint8_t *params, size_t paramLength);
    bool waitReady(uint32_t timeoutMs);
    bool readAck();
    int readResponse(uint8_t code, uint8_t *reply, size_t capacity, size_t &replyLength);
    void flush();
    void wake();
    uint8_t transfer(uint8_t value);
    void begin_transaction();
    void end_transaction();

    SPIClass spi;
    uint8_t lastStatus = 0;
    bool idleTimeout = false;
    bool timedOut = false;
    int sckPin, misoPin, mosiPin, ssPin, irqPin, rstPin;
};

#endif
