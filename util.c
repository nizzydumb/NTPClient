#include "util.h"

void util_write_u32_be(uint8_t *buffer, uint32_t value) {
    buffer[0] = (uint8_t) (value >> 24);
    buffer[1] = (uint8_t) (value >> 16);
    buffer[2] = (uint8_t) (value >> 8);
    buffer[3] = (uint8_t) value;
}

uint32_t util_read_u32_be(const uint8_t *buffer) {
    return ((uint32_t) buffer[0] << 24) |
           ((uint32_t) buffer[1] << 16) |
           ((uint32_t) buffer[2] << 8) |
           (uint32_t) buffer[3];
}
