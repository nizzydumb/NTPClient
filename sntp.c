#include "sntp.h"
#include "util.h"

enum {
    SNTP_CLIENT_MODE = 3,
    SNTP_VERSION_4 = 4,
    SNTP_SERVER_MODE = 4,
    SNTP_BROADCAST_MODE = 5,
    SNTP_MAX_STRATUM = 15
};

static uint8_t datetime_is_leap_year(uint16_t year) {
    return (uint8_t) (((year % 4u) == 0u && (year % 100u) != 0u) || ((year % 400u) == 0u));
}

static uint16_t datetime_days_in_month(uint16_t year, uint8_t month) {
    static const uint8_t days_per_month[] = {
        31u, 28u, 31u, 30u, 31u, 30u, 31u, 31u, 30u, 31u, 30u, 31u
    };

    if (month == 2u && datetime_is_leap_year(year)) {
        return 29u;
    }

    return days_per_month[month - 1u];
}

static uint32_t datetime_days_since_ntp_epoch(const datetime_t *datetime) {
    uint32_t days = 0u;
    uint16_t year;
    uint8_t month;

    for (year = 1900u; year < datetime->year; ++year) {
        days += datetime_is_leap_year(year) ? 366u : 365u;
    }

    for (month = 1u; month < datetime->month; ++month) {
        days += datetime_days_in_month(datetime->year, month);
    }

    days += (uint32_t) (datetime->day - 1u);

    return days;
}

static uint32_t datetime_to_ntp_seconds(const datetime_t *datetime) {
    uint32_t days = datetime_days_since_ntp_epoch(datetime);
    uint32_t seconds_in_day = ((uint32_t) datetime->hour * 3600u) +
                              ((uint32_t) datetime->minute * 60u) +
                              (uint32_t) datetime->second;

    return (days * 86400u) + seconds_in_day;
}

static uint64_t timestamp_to_ntp_fixed(const sntp_timestamp_t *timestamp) {
    return ((uint64_t) timestamp->seconds << 32) | (uint64_t) timestamp->fraction;
}

static int64_t timestamp_difference_fixed(const sntp_timestamp_t *left, const sntp_timestamp_t *right) {
    int64_t left_fixed = (int64_t) timestamp_to_ntp_fixed(left);
    int64_t right_fixed = (int64_t) timestamp_to_ntp_fixed(right);

    return left_fixed - right_fixed;
}

static sntp_status_t ntp_fixed_with_offset(uint64_t ntp_fixed,
                                           int64_t offset_fixed,
                                           uint64_t *corrected_time) {
    if (offset_fixed >= 0) {
        *corrected_time = ntp_fixed + (uint64_t) offset_fixed;
        return SNTP_STATUS_OK;
    }

    if ((uint64_t) (-offset_fixed) > ntp_fixed) {
        return SNTP_STATUS_ERROR;
    }

    *corrected_time = ntp_fixed - (uint64_t) (-offset_fixed);

    return SNTP_STATUS_OK;
}

static void ntp_seconds_to_datetime(uint32_t ntp_seconds, datetime_t *datetime) {
    uint32_t days = ntp_seconds / 86400u;
    uint32_t seconds_in_day = ntp_seconds % 86400u;
    uint16_t year = 1900u;
    uint8_t month = 1u;

    while (1) {
        uint16_t days_in_year = datetime_is_leap_year(year) ? 366u : 365u;
        if (days < days_in_year) {
            break;
        }
        days -= days_in_year;
        ++year;
    }

    while (1) {
        uint16_t days_in_month = datetime_days_in_month(year, month);
        if (days < days_in_month) {
            break;
        }
        days -= days_in_month;
        ++month;
    }

    datetime->year = year;
    datetime->month = month;
    datetime->day = (uint8_t) (days + 1u);
    datetime->hour = (uint8_t) (seconds_in_day / 3600u);
    seconds_in_day %= 3600u;
    datetime->minute = (uint8_t) (seconds_in_day / 60u);
    datetime->second = (uint8_t) (seconds_in_day % 60u);
}

static void ntp_fixed_to_datetime(uint64_t ntp_fixed, datetime_t *datetime) {
    uint32_t seconds = (uint32_t) (ntp_fixed >> 32);
    uint32_t fraction = (uint32_t) ntp_fixed;

    if (fraction >= 0x80000000u && seconds < UINT32_MAX) {
        ++seconds;
    }

    ntp_seconds_to_datetime(seconds, datetime);
}

static void sntp_write_timestamp(uint8_t *buffer, const sntp_timestamp_t *timestamp) {
    util_write_u32_be(buffer, timestamp->seconds);
    util_write_u32_be(buffer + 4, timestamp->fraction);
}

static void sntp_read_timestamp(const uint8_t *buffer, sntp_timestamp_t *timestamp) {
    timestamp->seconds = util_read_u32_be(buffer);
    timestamp->fraction = util_read_u32_be(buffer + 4);
}

void sntp_datetime_to_request(const datetime_t *datetime, sntp_request_t *request) {
    request->leap_indicator = 0u;
    request->version_number = SNTP_VERSION_4;
    request->mode = SNTP_CLIENT_MODE;
    request->stratum = 0u;
    request->poll = 0;
    request->precision = 0;
    request->root_delay = 0u;
    request->root_dispersion = 0u;
    request->reference_identifier = 0u;
    request->reference_timestamp.seconds = 0u;
    request->reference_timestamp.fraction = 0u;
    request->originate_timestamp.seconds = 0u;
    request->originate_timestamp.fraction = 0u;
    request->receive_timestamp.seconds = 0u;
    request->receive_timestamp.fraction = 0u;
    request->transmit_timestamp.seconds = datetime_to_ntp_seconds(datetime);
    request->transmit_timestamp.fraction = 0u;
}

sntp_status_t sntp_response_to_datetime(const sntp_response_t *response,
                                        const datetime_t *destination_receive_time,
                                        datetime_t *datetime) {
    sntp_timestamp_t destination_receive_timestamp;
    int64_t path_a;
    int64_t path_b;
    int64_t offset;
    uint64_t corrected_time;

    if (response == NULL || destination_receive_time == NULL || datetime == NULL) {
        return SNTP_STATUS_ERROR;
    }

    if ((response->mode != SNTP_SERVER_MODE && response->mode != SNTP_BROADCAST_MODE) ||
        response->leap_indicator == 3u ||
        response->stratum == 0u ||
        response->stratum > SNTP_MAX_STRATUM) {
        return SNTP_STATUS_ERROR;
    }

    destination_receive_timestamp.seconds = datetime_to_ntp_seconds(destination_receive_time);
    destination_receive_timestamp.fraction = 0u;

    path_a = timestamp_difference_fixed(&response->receive_timestamp,
                                        &response->originate_timestamp);
    path_b = timestamp_difference_fixed(&response->transmit_timestamp,
                                        &destination_receive_timestamp);
    offset = (path_a + path_b) / 2;

    if (ntp_fixed_with_offset(timestamp_to_ntp_fixed(&destination_receive_timestamp),
                              offset,
                              &corrected_time) != SNTP_STATUS_OK) {
        return SNTP_STATUS_ERROR;
    }

    ntp_fixed_to_datetime(corrected_time, datetime);

    return SNTP_STATUS_OK;
}

void sntp_serialize_header(const sntp_header_t *header, uint8_t packet[SNTP_PACKET_SIZE]) {
    packet[0] = (uint8_t) ((((header->leap_indicator & 0x03u) << 6) |
                            ((header->version_number & 0x07u) << 3) |
                            (header->mode & 0x07u)));
    packet[1] = header->stratum;
    packet[2] = (uint8_t) header->poll;
    packet[3] = (uint8_t) header->precision;

    util_write_u32_be(packet + 4, header->root_delay);
    util_write_u32_be(packet + 8, header->root_dispersion);
    util_write_u32_be(packet + 12, header->reference_identifier);
    sntp_write_timestamp(packet + 16, &header->reference_timestamp);
    sntp_write_timestamp(packet + 24, &header->originate_timestamp);
    sntp_write_timestamp(packet + 32, &header->receive_timestamp);
    sntp_write_timestamp(packet + 40, &header->transmit_timestamp);
}

void sntp_deserialize_header(const uint8_t packet[SNTP_PACKET_SIZE], sntp_header_t *header) {
    uint8_t li_vn_mode = packet[0];

    header->leap_indicator = (uint8_t) ((li_vn_mode >> 6) & 0x03u);
    header->version_number = (uint8_t) ((li_vn_mode >> 3) & 0x07u);
    header->mode = (uint8_t) (li_vn_mode & 0x07u);
    header->stratum = packet[1];
    header->poll = (int8_t) packet[2];
    header->precision = (int8_t) packet[3];

    header->root_delay = util_read_u32_be(packet + 4);
    header->root_dispersion = util_read_u32_be(packet + 8);
    header->reference_identifier = util_read_u32_be(packet + 12);
    sntp_read_timestamp(packet + 16, &header->reference_timestamp);
    sntp_read_timestamp(packet + 24, &header->originate_timestamp);
    sntp_read_timestamp(packet + 32, &header->receive_timestamp);
    sntp_read_timestamp(packet + 40, &header->transmit_timestamp);
}
