#ifndef LINE_ASSEMBLER_H
#define LINE_ASSEMBLER_H

#include <stddef.h>
#include <stdint.h>
#include <string>

class LineAssembler {
public:
    LineAssembler(size_t maxLength, uint32_t idleMs) : maxLength(maxLength), idleMs(idleMs) {}
    bool push(char next, uint32_t now);
    void expire(uint32_t now);
    void reset();
    const std::string &line() const { return completed; }
    void release() { std::string().swap(completed); }

private:
    size_t maxLength;
    uint32_t idleMs;
    std::string partial;
    std::string completed;
    bool overflow = false;
    uint32_t lastByteMs = 0;
};

#endif
