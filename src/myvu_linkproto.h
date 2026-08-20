#pragma once

#include <cstdint>
#include <cstddef>

namespace myvu {

// LinkProtocol commands
static const uint8_t CMD_INIT                    = 0;
static const uint8_t CMD_ENSURE                  = 1;
static const uint8_t CMD_UN_BONDED               = 2;
static const uint8_t CMD_READ_SWITCH_KEY          = 10;
static const uint8_t CMD_WRITE_SWITCH_KEY         = 11;
static const uint8_t CMD_READ_SWITCH_INFO         = 12;
static const uint8_t CMD_WRITE_SWITCH_INFO        = 13;
static const uint8_t CMD_BOND_MSG_CHANGE          = 14;
static const uint8_t CMD_AUTH_STATUE              = 18;
static const uint8_t CMD_AUTH_MESSAGE             = 19;
static const uint8_t CMD_SPP_SERVER_UUID_SYNC     = 70;
static const uint8_t CMD_SPP_SERVER_REQUEST_CONNECT = 71;

// BTSTATUS enum for DeviceInfo
static const uint8_t BTSTATUS_DEFAULT = 0;

// Max output buffer size for protobuf messages
static const size_t PB_MAX_SIZE = 1024;

// ---- Minimal protobuf encoder ----

// Encode a varint into out buffer. Returns bytes written.
size_t pb_varint(uint8_t* out, size_t out_max, int field, uint32_t val);

// Encode length-delimited bytes field
size_t pb_bytes_field(uint8_t* out, size_t out_max, int field,
                      const uint8_t* data, size_t len);

// Encode UTF-8 string field
size_t pb_string_field(uint8_t* out, size_t out_max, int field, const char* str);

// ---- Protobuf decoder ----

struct PbField {
    int number;
    uint8_t wire_type;
    uint8_t data[256];
    uint16_t data_len;
    int32_t varint_val;
};

struct PbMessage {
    PbField fields[16];
    size_t count;
};

bool pb_parse(const uint8_t* data, size_t len, PbMessage* msg);

// Find first field by number. Returns true if found.
bool pb_find_field(const PbMessage* msg, int number, const PbField** result);

// ---- LinkProtocol ----

// dealDeviceId: reverse bytes + bitwise NOT each byte
void deal_device_id(const uint8_t* mac, size_t mac_len, uint8_t* out);

// Build LinkProtocol message: {device_id=dealDeviceId(id), cmd, data}
size_t link_protocol(uint8_t* out, size_t out_max,
                     const uint8_t* device_id, size_t device_id_len,
                     uint8_t cmd,
                     const uint8_t* data, size_t data_len);

// Build WriteSwitchKey{key, info}
size_t write_switch_key(uint8_t* out, size_t out_max,
                        const uint8_t* key, size_t key_len,
                        const uint8_t* info, size_t info_len);

// Parse WriteSwitchKey → key, info
bool parse_write_switch_key(const uint8_t* data, size_t len,
                            const uint8_t** key, size_t* key_len,
                            const uint8_t** info, size_t* info_len);

// Build WriteSwitchInfo{info}
size_t write_switch_info(uint8_t* out, size_t out_max,
                         const uint8_t* info, size_t info_len);

// Parse WriteSwitchInfo → info bytes
bool parse_write_switch_info(const uint8_t* data, size_t len,
                             const uint8_t** info, size_t* info_len);

// Build DeviceInfo protobuf
size_t device_info(uint8_t* out, size_t out_max,
                   const char* bt_mac,
                   const char* category_id,
                   const char* name,
                   int battery,
                   uint8_t bt_status);

// Parse a LinkProtocol message
struct LinkMessage {
    uint8_t device_id[8];
    size_t device_id_len;
    uint8_t cmd;
    uint8_t data[512];
    size_t data_len;
};

bool parse_link_protocol(const uint8_t* raw, size_t len, LinkMessage* msg);

// Decode SPP_SERVER_UUID_SYNC payload (4-byte LITTLE-endian int) to UUID string
bool spp_uuid_from_sync(const uint8_t* data, size_t len, char* uuid_out, size_t uuid_out_max);

}  // namespace myvu
