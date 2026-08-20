#pragma once

#include <cstdint>
#include <cstddef>

namespace myvu {

// StreamReq.StreamType values
static const uint8_t STREAM_AUTH         = 0;
static const uint8_t STREAM_AUTH_SUCCESS = 12;

static const uint8_t AUTH_CLASS_BYTE = 0x02;

// Build the AUTH ability message (StreamReq type=0)
// device_id_hex: 12-char hex string (our MAC as hex)
// device_name: human-readable device name
// session: short numeric session ID
size_t session_build_ability(uint8_t* out, size_t out_max,
                             const char* device_id_hex,
                             const char* device_name,
                             const char* session);

// Build AUTH_SUCCESS confirm (StreamReq type=12)
size_t session_build_auth_success(uint8_t* out, size_t out_max,
                                  const char* device_id_hex,
                                  const char* device_name,
                                  const char* session);

// Parse the glasses' ability reply
struct SessionReply {
    char device_id[32];
    bool has_auth_bean;
};

bool session_parse_reply(const uint8_t* payload, size_t len, SessionReply* reply);

}  // namespace myvu
