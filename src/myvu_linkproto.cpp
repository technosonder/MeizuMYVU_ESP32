#include "myvu_linkproto.h"
#include <cstring>
#include <cstdio>

namespace myvu {

// ---- Protobuf helpers ----

static size_t encode_varint(uint8_t* out, size_t out_max, uint32_t val) {
    size_t pos = 0;
    while (pos < out_max) {
        uint8_t b = val & 0x7F;
        val >>= 7;
        if (val) b |= 0x80;
        out[pos++] = b;
        if (!val) break;
    }
    return pos;
}

static size_t encode_tag(uint8_t* out, size_t out_max, int field, int wire) {
    return encode_varint(out, out_max, (field << 3) | wire);
}

size_t pb_varint(uint8_t* out, size_t out_max, int field, uint32_t val) {
    size_t pos = 0;
    pos += encode_tag(out + pos, out_max - pos, field, 0);
    pos += encode_varint(out + pos, out_max - pos, val);
    return pos;
}

size_t pb_bytes_field(uint8_t* out, size_t out_max, int field,
                      const uint8_t* data, size_t len) {
    size_t pos = 0;
    pos += encode_tag(out + pos, out_max - pos, field, 2);
    pos += encode_varint(out + pos, out_max - pos, (uint32_t)len);
    if (pos + len > out_max) return pos;
    memcpy(out + pos, data, len);
    pos += len;
    return pos;
}

size_t pb_string_field(uint8_t* out, size_t out_max, int field, const char* str) {
    return pb_bytes_field(out, out_max, field, (const uint8_t*)str, strlen(str));
}

// ---- Protobuf decoder ----

static size_t read_varint(const uint8_t* data, size_t len, size_t start, uint32_t* val) {
    *val = 0;
    size_t i = start;
    int shift = 0;
    while (i < len && shift < 32) {
        uint8_t b = data[i++];
        *val |= (uint32_t)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) break;
    }
    return i;
}

bool pb_parse(const uint8_t* data, size_t len, PbMessage* msg) {
    msg->count = 0;
    size_t i = 0;

    while (i < len && msg->count < 16) {
        if (i >= len) break;

        uint32_t key;
        i = read_varint(data, len, i, &key);
        if (i >= len) break;

        PbField& f = msg->fields[msg->count];
        f.number = key >> 3;
        f.wire_type = key & 0x07;
        f.data_len = 0;
        f.varint_val = 0;

        switch (f.wire_type) {
            case 0: {  // varint
                uint32_t v;
                i = read_varint(data, len, i, &v);
                f.varint_val = (int32_t)v;
                break;
            }
            case 2: {  // length-delimited
                uint32_t slen;
                i = read_varint(data, len, i, &slen);
                if (i + slen > len) return false;
                f.data_len = slen > 256 ? 256 : slen;
                memcpy(f.data, data + i, f.data_len);
                i += slen;
                break;
            }
            case 1: {  // 64-bit
                if (i + 8 > len) return false;
                memcpy(f.data, data + i, 8);
                f.data_len = 8;
                i += 8;
                break;
            }
            case 5: {  // 32-bit
                if (i + 4 > len) return false;
                memcpy(f.data, data + i, 4);
                f.data_len = 4;
                i += 4;
                break;
            }
            default:
                return false;
        }
        msg->count++;
    }
    return true;
}

bool pb_find_field(const PbMessage* msg, int number, const PbField** result) {
    for (size_t i = 0; i < msg->count; i++) {
        if (msg->fields[i].number == number) {
            *result = &msg->fields[i];
            return true;
        }
    }
    return false;
}

// ---- dealDeviceId ----

void deal_device_id(const uint8_t* mac, size_t mac_len, uint8_t* out) {
    // Reverse byte order + bitwise NOT each byte
    for (size_t i = 0; i < mac_len; i++) {
        out[i] = (~mac[mac_len - 1 - i]) & 0xFF;
    }
}

// ---- LinkProtocol ----

size_t link_protocol(uint8_t* out, size_t out_max,
                     const uint8_t* device_id, size_t device_id_len,
                     uint8_t cmd,
                     const uint8_t* data, size_t data_len) {
    size_t pos = 0;

    // field 1: device_id bytes (dealDeviceId already applied by caller)
    pos += pb_bytes_field(out + pos, out_max - pos, 1, device_id, device_id_len);

    // field 2: cmd (varint)
    pos += pb_varint(out + pos, out_max - pos, 2, cmd);

    // field 3: data bytes (optional)
    if (data && data_len > 0) {
        pos += pb_bytes_field(out + pos, out_max - pos, 3, data, data_len);
    }

    return pos;
}

// ---- WriteSwitchKey ----

size_t write_switch_key(uint8_t* out, size_t out_max,
                        const uint8_t* key, size_t key_len,
                        const uint8_t* info, size_t info_len) {
    size_t pos = 0;
    pos += pb_bytes_field(out + pos, out_max - pos, 1, key, key_len);
    pos += pb_bytes_field(out + pos, out_max - pos, 2, info, info_len);
    return pos;
}

bool parse_write_switch_key(const uint8_t* data, size_t len,
                            const uint8_t** key, size_t* key_len,
                            const uint8_t** info, size_t* info_len) {
    PbMessage msg;
    if (!pb_parse(data, len, &msg)) return false;

    const PbField* f1 = nullptr;
    const PbField* f2 = nullptr;
    bool ok = pb_find_field(&msg, 1, &f1) && pb_find_field(&msg, 2, &f2);
    if (ok) {
        *key = f1->data;
        *key_len = f1->data_len;
        *info = f2->data;
        *info_len = f2->data_len;
    }
    return ok;
}

// ---- WriteSwitchInfo ----

size_t write_switch_info(uint8_t* out, size_t out_max,
                         const uint8_t* info, size_t info_len) {
    // WriteSwitchInfo{info} — field 2 = info bytes (field 1 = code, omitted when 0)
    return pb_bytes_field(out, out_max, 2, info, info_len);
}

bool parse_write_switch_info(const uint8_t* data, size_t len,
                             const uint8_t** info, size_t* info_len) {
    PbMessage msg;
    if (!pb_parse(data, len, &msg)) return false;

    const PbField* f = nullptr;
    if (pb_find_field(&msg, 2, &f)) {
        *info = f->data;
        *info_len = f->data_len;
        return true;
    }
    return false;
}

// ---- DeviceInfo ----

size_t device_info(uint8_t* out, size_t out_max,
                   const char* bt_mac,
                   const char* category_id,
                   const char* name,
                   int battery,
                   uint8_t bt_status) {
    size_t pos = 0;

    if (bt_mac && bt_mac[0]) {
        pos += pb_string_field(out + pos, out_max - pos, 1, bt_mac);
    }
    // field 2 (companyId) — empty
    if (category_id && category_id[0]) {
        pos += pb_string_field(out + pos, out_max - pos, 3, category_id);
    }
    // field 4 (modelId) — empty
    if (name && name[0]) {
        pos += pb_bytes_field(out + pos, out_max - pos, 5,
                              (const uint8_t*)name, strlen(name));
    }
    if (battery > 0) {
        pos += pb_varint(out + pos, out_max - pos, 6, battery);
    }
    if (bt_status > 0) {
        pos += pb_varint(out + pos, out_max - pos, 7, bt_status);
    }

    return pos;
}

// ---- LinkProtocol parse ----

bool parse_link_protocol(const uint8_t* raw, size_t len, LinkMessage* msg) {
    PbMessage pb;
    if (!pb_parse(raw, len, &pb)) return false;

    memset(msg, 0, sizeof(LinkMessage));

    const PbField* f1 = nullptr;
    const PbField* f2 = nullptr;

    if (pb_find_field(&pb, 1, &f1) && f1->data_len <= 8) {
        memcpy(msg->device_id, f1->data, f1->data_len);
        msg->device_id_len = f1->data_len;
    }

    if (pb_find_field(&pb, 2, &f2)) {
        msg->cmd = (uint8_t)f2->varint_val;
    }

    const PbField* f3 = nullptr;
    if (pb_find_field(&pb, 3, &f3) && f3->data_len <= 512) {
        memcpy(msg->data, f3->data, f3->data_len);
        msg->data_len = f3->data_len;
    }

    return true;
}

// ---- SPP UUID sync ----

bool spp_uuid_from_sync(const uint8_t* data, size_t len, char* uuid_out, size_t uuid_out_max) {
    if (len < 4) return false;
    // 4-byte LITTLE-endian int → Bluetooth Base UUID
    uint16_t short_uuid = (uint16_t)data[0] | ((uint16_t)data[1] << 8);
    snprintf(uuid_out, uuid_out_max,
             "0000%04x-0000-1000-8000-00805f9b34fb", short_uuid);
    return true;
}

}  // namespace myvu
