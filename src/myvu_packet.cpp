#include "myvu_packet.h"
#include <cstring>

namespace myvu {

static void write_le16(uint8_t* buf, uint16_t val) {
    buf[0] = val & 0xFF;
    buf[1] = (val >> 8) & 0xFF;
}

static uint16_t read_le16(const uint8_t* buf) {
    return (uint16_t)buf[0] | ((uint16_t)buf[1] << 8);
}

size_t packet_data(uint16_t seq, const uint8_t* payload, size_t payload_len,
                   uint8_t* out, size_t out_max) {
    size_t need = 2 + payload_len;
    if (need > out_max) return 0;
    write_le16(out, seq);
    if (payload_len > 0) memcpy(out + 2, payload, payload_len);
    return need;
}

size_t packet_single(uint8_t pkg_type, const uint8_t* payload, size_t payload_len,
                     uint8_t* out, size_t out_max) {
    // [00 00] 02 <pkgType> <payload...>
    size_t need = 4 + payload_len;
    if (need > out_max) return 0;
    out[0] = 0; out[1] = 0;  // sn=0
    out[2] = TYPE_SINGLE_CMD;
    out[3] = pkg_type;
    if (payload_len > 0) memcpy(out + 4, payload, payload_len);
    return need;
}

size_t packet_single_no_ack(uint8_t pkg_type, const uint8_t* payload, size_t payload_len,
                            uint8_t* out, size_t out_max) {
    // [00 00] 09 <pkgType> <payload...>
    size_t need = 4 + payload_len;
    if (need > out_max) return 0;
    out[0] = 0; out[1] = 0;
    out[2] = TYPE_SINGLE_CMD_NO_ACK;
    out[3] = pkg_type;
    if (payload_len > 0) memcpy(out + 4, payload, payload_len);
    return need;
}

size_t packet_fast_ctr(uint16_t frame_count, uint8_t pkg_type,
                       uint8_t* out, size_t out_max) {
    // [00 00] 06 <pkgType> <frameCount:16LE>
    if (6 > out_max) return 0;
    out[0] = 0; out[1] = 0;
    out[2] = TYPE_FAST_CTR;
    out[3] = pkg_type;
    write_le16(out + 4, frame_count);
    return 6;
}

size_t packet_mix_ctr(uint16_t frame_count, uint8_t pkg_type,
                      const uint8_t* first_chunk, size_t first_len,
                      uint8_t* out, size_t out_max) {
    // [00 00] 08 <pkgType> <frameCount:16LE> <firstChunk...>
    size_t need = 6 + first_len;
    if (need > out_max) return 0;
    out[0] = 0; out[1] = 0;
    out[2] = TYPE_MIX_CTR;
    out[3] = pkg_type;
    write_le16(out + 4, frame_count);
    if (first_len > 0) memcpy(out + 6, first_chunk, first_len);
    return need;
}

size_t packet_ctr(uint16_t frame_count, uint8_t pkg_type,
                  uint8_t* out, size_t out_max) {
    // [00 00] 00 <pkgType> <frameCount:16LE>
    if (6 > out_max) return 0;
    out[0] = 0; out[1] = 0;
    out[2] = TYPE_CMD;
    out[3] = pkg_type;
    write_le16(out + 4, frame_count);
    return 6;
}

size_t packet_ack(uint8_t status, uint8_t* out, size_t out_max) {
    // [00 00] 01 <status>
    if (4 > out_max) return 0;
    out[0] = 0; out[1] = 0;
    out[2] = TYPE_ACK;
    out[3] = status;
    return 4;
}

size_t packet_single_ack(uint8_t status, uint8_t* out, size_t out_max) {
    // [00 00] 03 <status>
    if (4 > out_max) return 0;
    out[0] = 0; out[1] = 0;
    out[2] = TYPE_SINGLE_ACK;
    out[3] = status;
    return 4;
}

bool packet_parse(const uint8_t* raw, size_t raw_len, ParsedPacket* result) {
    memset(result, 0, sizeof(ParsedPacket));

    if (raw_len < 2) return false;

    result->sn = read_le16(raw);

    if (result->sn != 0) {
        // Data packet
        result->value_len = raw_len - 2;
        if (result->value_len > MAX_PACKET_SIZE)
            result->value_len = MAX_PACKET_SIZE;
        memcpy(result->value, raw + 2, result->value_len);
        return true;
    }

    // Control packet
    if (raw_len < 4) return false;

    result->type = raw[2];
    result->command = raw[3];

    if (result->type == TYPE_MIX_CTR) {
        if (raw_len >= 6) {
            result->params[0] = read_le16(raw + 4);
            result->param_count = 1;
            size_t val_len = raw_len - 6;
            if (val_len > MAX_PACKET_SIZE) val_len = MAX_PACKET_SIZE;
            result->value_len = val_len;
            memcpy(result->value, raw + 6, val_len);
        }
    } else if (result->type == TYPE_SINGLE_CMD || result->type == TYPE_SINGLE_CMD_NO_ACK) {
        // payload starts at offset 4
        size_t val_len = raw_len - 4;
        if (val_len > MAX_PACKET_SIZE) val_len = MAX_PACKET_SIZE;
        result->value_len = val_len;
        memcpy(result->value, raw + 4, val_len);
    } else {
        // Read trailing uint16 params (ACK, CTR, etc.)
        size_t off = 4;
        while (off + 2 <= raw_len && result->param_count < 8) {
            result->params[result->param_count++] = read_le16(raw + off);
            off += 2;
        }
    }

    return true;
}

}  // namespace myvu
