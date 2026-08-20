#pragma once

#include <cstdint>
#include <cstddef>
#include "myvu_tlv.h"

namespace myvu {

static const uint8_t RELAY_FRAME_PREFIX = 0x01;
static const uint8_t RELAY_DEFAULT_CATEGORY = 3;

// Relay message parsed from a frame
struct RelayMessage {
    uint8_t category;
    uint8_t msg_type;
    int32_t msg_id;
    uint8_t need_callback;
    uint8_t app_unite_code;
    uint8_t msg_body[512];
    size_t msg_body_len;
};

// Relay sequencer state
struct RelaySequencer {
    int32_t out_id;       // last assigned outgoing msgId
    int32_t last_recv_id; // highest msgId seen from peer

    void init() { out_id = 0; last_recv_id = 0; }
    int32_t next_id() { return ++out_id; }
};

// Parse a 0x01-class routed frame
bool relay_parse_frame(const uint8_t* data, size_t len, RelayMessage* msg);

// Build a data frame (msgType=3) with the next msgId
size_t relay_data_frame(RelaySequencer* seq, uint8_t* out, size_t out_max,
                        const uint8_t* msg_body, size_t msg_body_len,
                        uint8_t category = RELAY_DEFAULT_CATEGORY,
                        uint8_t need_callback = 1,
                        uint8_t app_unite_code = 1);

// Build an ACK frame (msgType=4) echoing back the peer's msgId
size_t relay_ack_frame(const RelayMessage* received, uint8_t* out, size_t out_max);

}  // namespace myvu
