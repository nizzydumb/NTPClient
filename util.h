#pragma once

#include <stdint.h>

void util_write_u32_be(uint8_t *buffer, uint32_t value);
uint32_t util_read_u32_be(const uint8_t *buffer);
