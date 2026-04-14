#pragma once

#include <stdint.h>

#define SNTP_PACKET_SIZE 48u

typedef enum {
    SNTP_STATUS_OK = 0x00U,
    SNTP_STATUS_ERROR = 0x01U,
    SNTP_STATUS_BUSY = 0x02U,
    SNTP_STATUS_TIMEOUT = 0x03U
} sntp_status_t;

typedef struct {
    uint16_t year;
    uint8_t month;
    uint8_t day;
    uint8_t hour;
    uint8_t minute;
    uint8_t second;
} datetime_t;

typedef struct {
    uint32_t seconds;
    uint32_t fraction;
} sntp_timestamp_t;

typedef struct {
    uint8_t leap_indicator;
    uint8_t version_number;
    uint8_t mode;
    uint8_t stratum;
    int8_t poll;
    int8_t precision;
    uint32_t root_delay;
    uint32_t root_dispersion;
    uint32_t reference_identifier;
    sntp_timestamp_t reference_timestamp;
    sntp_timestamp_t originate_timestamp;
    sntp_timestamp_t receive_timestamp;
    sntp_timestamp_t transmit_timestamp;
} sntp_header_t;

typedef sntp_header_t sntp_request_t;
typedef sntp_header_t sntp_response_t;

void sntp_datetime_to_request(const datetime_t *datetime, sntp_request_t *request);
sntp_status_t sntp_response_to_datetime(const sntp_response_t *response,
                                        const datetime_t *destination_receive_time,
                                        datetime_t *datetime);
void sntp_serialize_header(const sntp_header_t *header, uint8_t packet[SNTP_PACKET_SIZE]);
void sntp_deserialize_header(const uint8_t packet[SNTP_PACKET_SIZE], sntp_header_t *header);
