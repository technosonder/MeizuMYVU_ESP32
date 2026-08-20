#pragma once

#include <cstdint>
#include <cstddef>

namespace myvu {

// Control packet types
static const uint8_t TYPE_CMD              = 0;
static const uint8_t TYPE_ACK              = 1;
static const uint8_t TYPE_SINGLE_CMD       = 2;
static const uint8_t TYPE_SINGLE_ACK       = 3;
static const uint8_t TYPE_FAST_CTR         = 6;
static const uint8_t TYPE_FAST_ACK         = 7;
static const uint8_t TYPE_MIX_CTR          = 8;
static const uint8_t TYPE_SINGLE_CMD_NO_ACK = 9;

// Package types
static const uint8_t PKG_COMMON_DATA       = 0;
static const uint8_t PKG_STARRY_DATA       = 16;
static const uint8_t PKG_STARRY_DATA_INIT  = 17;

// ACK status
static const uint8_t ACK_SUCCESS = 0;
static const uint8_t ACK_READY   = 1;
static const uint8_t ACK_BUSY    = 2;
static const uint8_t ACK_TIMEOUT = 3;

// Maximum packet size
static const size_t MAX_PACKET_SIZE = 512;

struct ParsedPacket {
    uint16_t sn;
    uint8_t type;
    uint8_t command;
    uint8_t params[8];
    uint8_t param_count;
    uint8_t value[MAX_PACKET_SIZE];
    size_t value_len;
    bool is_control() const { return sn == 0; }
};

// Encode: data fragment [seq:16LE][payload]
size_t packet_data(uint16_t seq, const uint8_t* payload, size_t payload_len,
                   uint8_t* out, size_t out_max);

// Encode: SinglePacket (type 2) — needs ACK
size_t packet_single(uint8_t pkg_type, const uint8_t* payload, size_t payload_len,
                     uint8_t* out, size_t out_max);

// Encode: SingleNoAck (type 9) — fire and forget
size_t packet_single_no_ack(uint8_t pkg_type, const uint8_t* payload, size_t payload_len,
                            uint8_t* out, size_t out_max);

// Encode: FastCTR (type 6) — back-to-back, no wait
size_t packet_fast_ctr(uint16_t frame_count, uint8_t pkg_type,
                       uint8_t* out, size_t out_max);

// Encode: MixCTR (type 8) — first chunk inline + data frames
size_t packet_mix_ctr(uint16_t frame_count, uint8_t pkg_type,
                      const uint8_t* first_chunk, size_t first_len,
                      uint8_t* out, size_t out_max);

// Encode: CTR (type 0) — multi-frame, waits for READY ACK
size_t packet_ctr(uint16_t frame_count, uint8_t pkg_type,
                  uint8_t* out, size_t out_max);

// Encode: ACK (type 1)
size_t packet_ack(uint8_t status, uint8_t* out, size_t out_max);

// Encode: SingleACK (type 3)
size_t packet_single_ack(uint8_t status, uint8_t* out, size_t out_max);

// Parse an inbound notification
bool packet_parse(const uint8_t* raw, size_t raw_len, ParsedPacket* result);

}  // namespace myvu
