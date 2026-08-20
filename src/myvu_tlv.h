#pragma once

#include <cstdint>
#include <cstddef>

namespace myvu {

// TLV tag constants (TlvCodeConst)
static const uint8_t TAG_MSG_TYPE        = 100;  // 0x64
static const uint8_t TAG_MSG_ID          = 101;  // 0x65
static const uint8_t TAG_ERROR_CODE      = 102;  // 0x66
static const uint8_t TAG_NEED_CALLBACK   = 103;  // 0x67
static const uint8_t TAG_OPEN_TYPE       = 104;  // 0x68
static const uint8_t TAG_MSG_BODY        = 105;  // 0x69
static const uint8_t TAG_HOST            = 106;  // 0x6a
static const uint8_t TAG_VERSION         = 107;  // 0x6b
static const uint8_t TAG_DEST_ID         = 108;  // 0x6c
static const uint8_t TAG_APP_UNITE_CODE  = 109;  // 0x6d
static const uint8_t TAG_LISTENER_ID     = 110;  // 0x6e
static const uint8_t TAG_SELF_ID         = 111;  // 0x6f
static const uint8_t TAG_CATEGORY        = 112;  // 0x70
static const uint8_t TAG_PAYLOAD         = 113;  // 0x71

// msgType values
static const uint8_t MSG_SEND         = 3;   // data message
static const uint8_t MSG_SEND_SUCCESS = 4;   // ACK

// Maximum TLV box entries
static const size_t TLV_MAX_ENTRIES = 32;
static const size_t TLV_MAX_VALUE_SIZE = 576;

struct TlvEntry {
    uint8_t tag;
    uint16_t length;
    uint8_t value[TLV_MAX_VALUE_SIZE];
};

struct TlvBox {
    TlvEntry entries[TLV_MAX_ENTRIES];
    size_t count;

    void init();
    void put_byte(uint8_t tag, uint8_t val);
    void put_int(uint8_t tag, int32_t val);   // big-endian int32
    void put_bytes(uint8_t tag, const uint8_t* data, size_t len);
    void put_str(uint8_t tag, const char* str);
    void put_box(uint8_t tag, const TlvBox& nested);

    // Get helpers
    bool get_byte(uint8_t tag, uint8_t* val) const;
    bool get_int(uint8_t tag, int32_t* val) const;
    bool get_bytes(uint8_t tag, const uint8_t** data, uint16_t* len) const;

    // Serialize to buffer. Returns bytes written.
    size_t serialize(uint8_t* out, size_t out_max) const;

    // Parse from buffer
    bool parse(const uint8_t* data, size_t len);
};

}  // namespace myvu
