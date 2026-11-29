#include "LineAssembler.h"

bool LineAssembler::push(char next, uint32_t now) {
    expire(now);
    lastByteMs = now;
    if (next == '\n') {
        bool complete = !overflow;
        if (complete) completed.swap(partial);
        std::string().swap(partial);
        overflow = false;
        return complete;
    }
    if (overflow) return false;
    if (partial.size() >= maxLength) {
        overflow = true;
        std::string().swap(partial);
        return false;
    }
    partial += next;
    return false;
}

void LineAssembler::expire(uint32_t now) {
    if ((overflow || !partial.empty()) && (uint32_t)(now - lastByteMs) > idleMs) {
        std::string().swap(partial);
        overflow = false;
    }
}

void LineAssembler::reset() {
    std::string().swap(partial);
    std::string().swap(completed);
    overflow = false;
}
